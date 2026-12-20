use dashmap::DashMap;
use parking_lot::Mutex;
use serde::Serialize;
use serde_json::Value;
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc;
use tracing::warn;
use uuid::Uuid;

pub const PRIORITY_NORMAL: u8 = 0;
pub const PRIORITY_HIGH: u8 = 1;
pub const SEND_BUFFER_SIZE: usize = 4096;
pub const MAX_PRE_SYNC_EVENTS: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MsgKind {
    Event,
    State,
}

#[derive(Debug, Clone)]
pub struct BrokerMessage {
    pub data: String,
    pub target: Option<String>,
    pub exclude: Option<String>,
    pub priority: u8,
    pub category: String,
    pub kind: MsgKind,
}

pub struct ClientSession {
    pub conn_id: String,
    pub username: String,
    pub version: String,
    pub client_type: u8,
    pub console_team_mode: AtomicBool,
    pub synced: AtomicBool,
    pub subscriptions: Mutex<HashSet<String>>,
    pub pre_sync_buf: Mutex<Vec<String>>,
    pub tx: mpsc::Sender<String>,
}

impl ClientSession {
    pub fn wants_category(&self, category: &str) -> bool {
        if category.is_empty() || category == "misc" {
            return true;
        }
        let subs = self.subscriptions.lock();
        if subs.is_empty() {
            return true;
        }
        subs.contains(category)
    }
}

/// Multi-priority WebSocket broker with pre-sync buffering and backpressure shedding.
pub struct MessageBroker {
    clients: DashMap<String, Arc<ClientSession>>,
}

impl MessageBroker {
    pub fn new() -> Self {
        Self {
            clients: DashMap::new(),
        }
    }

    pub fn register_client(
        &self,
        username: String,
        version: String,
        client_type: u8,
        console_team_mode: bool,
        subscriptions: Vec<String>,
    ) -> (Arc<ClientSession>, mpsc::Receiver<String>) {
        let conn_id = Uuid::new_v4().to_string();
        let (tx, rx) = mpsc::channel(SEND_BUFFER_SIZE);
        let session = Arc::new(ClientSession {
            conn_id: conn_id.clone(),
            username,
            version,
            client_type,
            console_team_mode: AtomicBool::new(console_team_mode),
            synced: AtomicBool::new(false),
            subscriptions: Mutex::new(subscriptions.into_iter().collect()),
            pre_sync_buf: Mutex::new(Vec::new()),
            tx,
        });
        self.clients.insert(conn_id, session.clone());
        (session, rx)
    }

    pub fn unregister_conn(&self, conn_id: &str) {
        self.clients.remove(conn_id);
    }

    pub fn unregister_user(&self, username: &str) {
        let to_remove: Vec<String> = self
            .clients
            .iter()
            .filter(|e| e.value().username == username)
            .map(|e| e.key().clone())
            .collect();
        for id in to_remove {
            self.clients.remove(&id);
        }
    }

    pub fn client_exists(&self, username: &str) -> bool {
        self.clients.iter().any(|e| e.value().username == username)
    }

    pub fn update_subscriptions(
        &self,
        username: &str,
        categories: Vec<String>,
        console_team_mode: Option<bool>,
    ) {
        for entry in self.clients.iter() {
            if entry.value().username == username {
                let mut subs = entry.value().subscriptions.lock();
                *subs = categories.iter().cloned().collect();
                if let Some(mode) = console_team_mode {
                    entry.value().console_team_mode.store(mode, Ordering::SeqCst);
                }
            }
        }
    }

    pub fn mark_synced(&self, username: &str) {
        for entry in self.clients.iter() {
            if entry.value().username == username {
                let pending = {
                    let mut buf = entry.value().pre_sync_buf.lock();
                    std::mem::take(&mut *buf)
                };
                for msg in pending {
                    let _ = entry.value().tx.try_send(msg);
                }
                entry.value().synced.store(true, Ordering::SeqCst);
            }
        }
    }

    pub fn send_direct_json<T: Serialize>(&self, username: &str, packet: &T) {
        let Ok(data) = serde_json::to_string(packet) else {
            return;
        };
        for entry in self.clients.iter() {
            if entry.value().username == username {
                let _ = entry.value().tx.try_send(data.clone());
            }
        }
    }

    pub fn publish_all<T: Serialize>(&self, packet: &T, category: &str, kind: MsgKind) {
        let Ok(data) = serde_json::to_string(packet) else {
            return;
        };
        self.publish(BrokerMessage {
            data,
            target: None,
            exclude: None,
            priority: if kind == MsgKind::Event {
                PRIORITY_HIGH
            } else {
                PRIORITY_NORMAL
            },
            category: category.to_string(),
            kind,
        });
    }

    pub fn publish_raw_value(&self, val: &Value, category: &str, target: Option<String>) {
        let Ok(data) = serde_json::to_string(val) else {
            return;
        };
        self.publish(BrokerMessage {
            data,
            target,
            exclude: None,
            priority: PRIORITY_NORMAL,
            category: category.to_string(),
            kind: MsgKind::Event,
        });
    }

    pub fn publish(&self, msg: BrokerMessage) {
        let mut stuck_conns = Vec::new();
        for entry in self.clients.iter() {
            let client = entry.value();
            if let Some(ref target) = msg.target {
                if &client.username != target {
                    continue;
                }
            }
            if let Some(ref exclude) = msg.exclude {
                if &client.username == exclude {
                    continue;
                }
            }
            if !client.wants_category(&msg.category) {
                continue;
            }

            if !client.synced.load(Ordering::SeqCst) {
                let mut buf = client.pre_sync_buf.lock();
                if buf.len() >= MAX_PRE_SYNC_EVENTS {
                    warn!(
                        "disconnecting stuck pre-sync client {} ({})",
                        client.username, client.conn_id
                    );
                    stuck_conns.push(client.conn_id.clone());
                } else {
                    buf.push(msg.data.clone());
                }
                continue;
            }

            let cap = client.tx.max_capacity();
            let used = cap.saturating_sub(client.tx.capacity());
            let fill_ratio = (used as f64) / (cap.max(1) as f64);

            // Mirror mgr_broker.go backpressure thresholds: 95% drop normal state, 100% disconnect
            if fill_ratio >= 0.95 && msg.priority == PRIORITY_NORMAL && msg.kind == MsgKind::State {
                continue;
            }
            if client.tx.try_send(msg.data.clone()).is_err() {
                warn!(
                    "broker send buffer full for client {}, disconnecting",
                    client.username
                );
                stuck_conns.push(client.conn_id.clone());
            }
        }
        for id in stuck_conns {
            self.clients.remove(&id);
        }
    }
}

impl Default for MessageBroker {
    fn default() -> Self {
        Self::new()
    }
}
