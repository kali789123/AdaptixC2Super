use adaptix_ipc::{IpcSession, STREAM_OP_CLOSE, STREAM_OP_DATA, STREAM_OP_PAUSE, STREAM_OP_RESUME};
use adaptix_protocol::TunnelData;
use bytes::Bytes;
use dashmap::DashMap;
use parking_lot::{Mutex, RwLock};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::{mpsc, watch, Notify};

pub const TUNNEL_BUFFER_SIZE: usize = 0x8000;
pub const TUNNEL_INGRESS_QUEUE_DEPTH: usize = 1024;
pub const TUNNEL_INGRESS_HI_WM: usize = 80;
pub const TUNNEL_INGRESS_LO_WM: usize = 20;

#[derive(Default)]
pub struct TunnelStats {
    pub active_tunnels: AtomicI64,
    pub active_channels: AtomicI64,
    pub total_bytes_sent: AtomicU64,
    pub total_bytes_recv: AtomicU64,
}

pub struct TunnelChannelState {
    pub tunnel_id: String,
    pub agent_id: String,
    pub channel_id: u32,
    pub tunnel_type: i32,
    pub is_udp: bool,
    pub is_ws: bool,
    pub is_direct: AtomicBool,
    pub resumed: AtomicBool,
    pub paused: AtomicBool,
    pub outbound_to_client: mpsc::Sender<Bytes>,
    pub resume_notify: Notify,
}

pub struct TunnelEntry {
    pub data: RwLock<TunnelData>,
    pub tunnel_type: i32,
    pub task_id: RwLock<String>,
    pub active: AtomicBool,
    pub channels: DashMap<u32, Arc<TunnelChannelState>>,
    pub stop_tx: Mutex<Option<watch::Sender<bool>>>,
}

pub struct TerminalEntry {
    pub terminal_id: String,
    pub agent_id: String,
    pub is_direct: AtomicBool,
    pub resumed: AtomicBool,
    pub to_client: mpsc::Sender<Bytes>,
    pub resume_notify: Notify,
}

/// Manages SOCKS/PortFwd tunnels and interactive terminal streams over UDS binary frames.
pub struct TunnelManager {
    pub tunnels: DashMap<String, Arc<TunnelEntry>>,
    pub channel_index: DashMap<u32, Arc<TunnelChannelState>>,
    pub terminals: DashMap<String, Arc<TerminalEntry>>,
    pub stats: TunnelStats,
    next_channel_id: AtomicU32,
}

impl TunnelManager {
    pub fn new() -> Self {
        Self {
            tunnels: DashMap::new(),
            channel_index: DashMap::new(),
            terminals: DashMap::new(),
            stats: TunnelStats::default(),
            next_channel_id: AtomicU32::new(1000),
        }
    }

    pub fn alloc_channel_id(&self) -> u32 {
        loop {
            // Keep strictly within positive signed 32-bit integer range (1 ..= 0x7FFF_FFFF)
            // for C implant compatibility (tasks_net.c rejects negative channel_id).
            let raw = self.next_channel_id.fetch_add(1, Ordering::Relaxed) & 0x7fff_ffff;
            let cid = if raw == 0 { 1 } else { raw };
            if !self.channel_index.contains_key(&cid) {
                return cid;
            }
        }
    }

    pub fn insert_tunnel(
        &self,
        data: TunnelData,
        tunnel_type: i32,
        active: bool,
        task_id: String,
    ) -> Arc<TunnelEntry> {
        let tid = data.tunnel_id.clone();
        if let Some(existing) = self.tunnels.get(&tid) {
            *existing.data.write() = data;
            *existing.task_id.write() = task_id;
            existing.active.store(active, Ordering::SeqCst);
            return existing.clone();
        }
        let entry = Arc::new(TunnelEntry {
            data: RwLock::new(data),
            tunnel_type,
            task_id: RwLock::new(task_id),
            active: AtomicBool::new(active),
            channels: DashMap::new(),
            stop_tx: Mutex::new(None),
        });
        self.tunnels.insert(tid, entry.clone());
        self.stats.active_tunnels.fetch_add(1, Ordering::Relaxed);
        entry
    }

    pub fn remove_tunnel(&self, tunnel_id: &str) -> Option<TunnelData> {
        let (_, entry) = self.tunnels.remove(tunnel_id)?;
        entry.active.store(false, Ordering::SeqCst);
        if let Some(tx) = entry.stop_tx.lock().take() {
            let _ = tx.send(true);
        }
        for ch in entry.channels.iter() {
            self.channel_index.remove(ch.key());
            self.stats.active_channels.fetch_sub(1, Ordering::Relaxed);
        }
        self.stats.active_tunnels.fetch_sub(1, Ordering::Relaxed);
        let data = entry.data.read().clone();
        Some(data)
    }

    pub fn stop_tunnel_listeners(&self, tunnel_id: &str) {
        if let Some(entry) = self.tunnels.get(tunnel_id) {
            entry.active.store(false, Ordering::SeqCst);
            if let Some(tx) = entry.stop_tx.lock().take() {
                let _ = tx.send(true);
            }
            let cids: Vec<u32> = entry.channels.iter().map(|c| *c.key()).collect();
            for cid in cids {
                entry.channels.remove(&cid);
                if self.channel_index.remove(&cid).is_some() {
                    self.stats.active_channels.fetch_sub(1, Ordering::Relaxed);
                }
            }
        }
    }

    pub fn list_tunnels(&self) -> Vec<TunnelData> {
        self.tunnels
            .iter()
            .map(|e| e.value().data.read().clone())
            .collect()
    }

    pub fn register_channel(
        &self,
        tunnel_id: &str,
        agent_id: &str,
        channel_id: u32,
        tunnel_type: i32,
        is_udp: bool,
        is_ws: bool,
    ) -> (Arc<TunnelChannelState>, mpsc::Receiver<Bytes>) {
        let (tx, rx) = mpsc::channel(TUNNEL_INGRESS_QUEUE_DEPTH);
        let ch = Arc::new(TunnelChannelState {
            tunnel_id: tunnel_id.to_string(),
            agent_id: agent_id.to_string(),
            channel_id,
            tunnel_type,
            is_udp,
            is_ws,
            is_direct: AtomicBool::new(false),
            resumed: AtomicBool::new(false),
            paused: AtomicBool::new(false),
            outbound_to_client: tx,
            resume_notify: Notify::new(),
        });
        if let Some(t) = self.tunnels.get(tunnel_id) {
            t.channels.insert(channel_id, ch.clone());
        }
        self.channel_index.insert(channel_id, ch.clone());
        self.stats.active_channels.fetch_add(1, Ordering::Relaxed);
        (ch, rx)
    }

    pub fn channel_exists(&self, channel_id: u32) -> bool {
        self.channel_index.contains_key(&channel_id)
    }

    pub fn mark_channel_resumed(&self, channel_id: u32, io_direct: bool) {
        if let Some(ch) = self.channel_index.get(&channel_id) {
            ch.is_direct.store(io_direct, Ordering::SeqCst);
            if !ch.resumed.swap(true, Ordering::SeqCst) {
                ch.resume_notify.notify_waiters();
            }
        }
    }

    /// Invoked when binary tunnel data arrives from Go Sidecar -> forward to client WS/TCP.
    pub fn on_sidecar_tunnel_frame(
        &self,
        sidecar: Option<Arc<IpcSession>>,
        channel_id: u32,
        op: u32,
        payload: Bytes,
    ) {
        match op {
            STREAM_OP_DATA => {
                if let Some(ch) = self.channel_index.get(&channel_id) {
                    self.stats
                        .total_bytes_recv
                        .fetch_add(payload.len() as u64, Ordering::Relaxed);
                    let used = ch
                        .outbound_to_client
                        .max_capacity()
                        .saturating_sub(ch.outbound_to_client.capacity());
                    let pct = (used * 100) / TUNNEL_INGRESS_QUEUE_DEPTH.max(1);
                    if pct >= TUNNEL_INGRESS_HI_WM && !ch.paused.swap(true, Ordering::SeqCst) {
                        if let Some(sc) = sidecar {
                            tokio::spawn(async move {
                                let _ = sc
                                    .send_tunnel_frame(channel_id, STREAM_OP_PAUSE, Bytes::new())
                                    .await;
                            });
                        }
                    }
                    let _ = ch.outbound_to_client.try_send(payload);
                }
            }
            STREAM_OP_PAUSE => {
                if let Some(ch) = self.channel_index.get(&channel_id) {
                    ch.paused.store(true, Ordering::SeqCst);
                }
            }
            STREAM_OP_RESUME => {
                if let Some(ch) = self.channel_index.get(&channel_id) {
                    ch.paused.store(false, Ordering::SeqCst);
                    if !ch.resumed.swap(true, Ordering::SeqCst) {
                        ch.resume_notify.notify_waiters();
                    }
                }
            }
            STREAM_OP_CLOSE => {
                if let Some((_, ch)) = self.channel_index.remove(&channel_id) {
                    if let Some(t) = self.tunnels.get(&ch.tunnel_id) {
                        t.channels.remove(&channel_id);
                    }
                    ch.resume_notify.notify_waiters();
                    self.stats.active_channels.fetch_sub(1, Ordering::Relaxed);
                }
            }
            _ => {}
        }
    }

    pub async fn maybe_resume_channel(
        &self,
        sidecar: Option<Arc<IpcSession>>,
        channel_id: u32,
    ) {
        if let Some(ch) = self.channel_index.get(&channel_id) {
            let used = ch
                .outbound_to_client
                .max_capacity()
                .saturating_sub(ch.outbound_to_client.capacity());
            let pct = (used * 100) / TUNNEL_INGRESS_QUEUE_DEPTH.max(1);
            if pct <= TUNNEL_INGRESS_LO_WM && ch.paused.swap(false, Ordering::SeqCst) {
                if let Some(sc) = sidecar {
                    let _ = sc
                        .send_tunnel_frame(channel_id, STREAM_OP_RESUME, Bytes::new())
                        .await;
                }
            }
        }
    }

    pub fn register_terminal(
        &self,
        terminal_id: String,
        agent_id: String,
    ) -> (Arc<TerminalEntry>, mpsc::Receiver<Bytes>) {
        let (tx, rx) = mpsc::channel(512);
        let entry = Arc::new(TerminalEntry {
            terminal_id: terminal_id.clone(),
            agent_id,
            is_direct: AtomicBool::new(false),
            resumed: AtomicBool::new(false),
            to_client: tx,
            resume_notify: Notify::new(),
        });
        self.terminals.insert(terminal_id, entry.clone());
        (entry, rx)
    }

    pub fn mark_terminal_resumed(&self, terminal_id: &str, io_direct: bool) {
        if let Some(t) = self.terminals.get(terminal_id) {
            t.is_direct.store(io_direct, Ordering::SeqCst);
            if !t.resumed.swap(true, Ordering::SeqCst) {
                t.resume_notify.notify_waiters();
            }
        }
    }

    pub fn on_sidecar_terminal_frame(&self, terminal_id: &str, op: u32, payload: Bytes) {
        if op == STREAM_OP_CLOSE {
            if let Some((_, t)) = self.terminals.remove(terminal_id) {
                t.resume_notify.notify_waiters();
            }
            return;
        }
        if let Some(term) = self.terminals.get(terminal_id) {
            let _ = term.to_client.try_send(payload);
        }
    }
}

impl Default for TunnelManager {
    fn default() -> Self {
        Self::new()
    }
}
