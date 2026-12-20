use crate::broker::MsgKind;
use crate::socks::{
    detect_addr_type, handshake_socks4, handshake_socks5, socks4_reply_bytes, socks5_reply_bytes,
};
use crate::teamserver::Teamserver;
use crate::tunnel::{TunnelChannelState, TUNNEL_BUFFER_SIZE};
use adaptix_ipc::{STREAM_OP_CLOSE, STREAM_OP_DATA};
use adaptix_protocol::*;
use adaptix_utils::krypt::rand_hex;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use bytes::Bytes;
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tracing::{debug, error, warn};

impl Teamserver {
    pub fn tunnel_list_json(&self) -> Result<String, String> {
        let list = self.tunnels.list_tunnels();
        serde_json::to_string(&list).map_err(|e| e.to_string())
    }

    pub fn tunnel_create(
        &self,
        agent_id: &str,
        tunnel_type: i32,
        info: &str,
        lhost: &str,
        lport: i32,
        client: &str,
        thost: &str,
        tport: i32,
        auth_user: &str,
        auth_pass: &str,
    ) -> Result<String, String> {
        let agent = self
            .agents
            .get(agent_id)
            .ok_or_else(|| format!("agent '{}' does not exist", agent_id))?;
        let ad = agent.snapshot();
        let mut final_info = info.to_string();
        if final_info.is_empty() && tunnel_type == TUNNEL_TYPE_SOCKS5_AUTH {
            final_info = format!("Creds {}:{}", auth_user, auth_pass);
        }

        let lport_s = lport.to_string();
        let tport_s = tport.to_string();
        let (type_label, seed) = match tunnel_type {
            TUNNEL_TYPE_SOCKS4 => ("SOCKS4 proxy", format!("{}{}socks{}", client, ad.id, lport_s)),
            TUNNEL_TYPE_SOCKS5 => ("SOCKS5 proxy", format!("{}{}socks{}", client, ad.id, lport_s)),
            TUNNEL_TYPE_SOCKS5_AUTH => (
                "SOCKS5 Auth proxy",
                format!("{}{}socks{}", client, ad.id, lport_s),
            ),
            TUNNEL_TYPE_LOCAL_PORT => (
                "Local port forward",
                format!("{}{}lportfwd{}", client, ad.id, lport_s),
            ),
            TUNNEL_TYPE_REVERSE => (
                "Reverse port forward",
                format!("{}{}rportfwd{}", client, ad.id, lport_s),
            ),
            _ => return Err("invalid tunnel type".into()),
        };

        let tunnel_id = format!("{:08x}", crc32_bytes(seed.as_bytes()));
        if let Some(existing) = self.tunnels.tunnels.get(&tunnel_id) {
            if existing.active.load(Ordering::SeqCst) {
                return Err("tunnel already active".into());
            }
        }

        let data = TunnelData {
            tunnel_id: tunnel_id.clone(),
            agent_id: ad.id,
            computer: ad.computer,
            username: ad.username,
            process: ad.process,
            tunnel_type: type_label.to_string(),
            info: final_info,
            interface: if tunnel_type == TUNNEL_TYPE_REVERSE {
                String::new()
            } else {
                lhost.to_string()
            },
            port: lport_s,
            client: client.to_string(),
            fhost: thost.to_string(),
            fport: tport_s,
            auth_user: auth_user.to_string(),
            auth_pass: auth_pass.to_string(),
        };
        self.tunnels
            .insert_tunnel(data, tunnel_type, false, String::new());
        Ok(tunnel_id)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn tunnel_client_start(
        self: &Arc<Self>,
        agent_id: &str,
        listen: bool,
        tunnel_type: i32,
        info: &str,
        lhost: &str,
        lport: i32,
        client: &str,
        thost: &str,
        tport: i32,
        auth_user: &str,
        auth_pass: &str,
    ) -> Result<String, String> {
        let agent = self
            .agents
            .get(agent_id)
            .ok_or_else(|| format!("agent '{}' does not exist", agent_id))?;
        if !agent.active.load(Ordering::SeqCst) {
            return Err(format!("agent '{}' not active", agent_id));
        }

        let (cmdline, msg) = match tunnel_type {
            TUNNEL_TYPE_SOCKS4 => (
                format!("[from browser] socks4 start {}:{}", lhost, lport),
                format!("SOCKS4 server started on '{}:{}'", lhost, lport),
            ),
            TUNNEL_TYPE_SOCKS5 => (
                format!("[from browser] socks5 start {}:{}", lhost, lport),
                format!("SOCKS5 server started on '{}:{}'", lhost, lport),
            ),
            TUNNEL_TYPE_SOCKS5_AUTH => (
                format!("[from browser] socks5 start {}:{} -auth {} {}", lhost, lport, auth_user, auth_pass),
                format!("SOCKS5 (with Auth) server started on '{}:{}'", lhost, lport),
            ),
            TUNNEL_TYPE_LOCAL_PORT => (
                format!("[from browser] local_port_fwd start {}:{} {}:{}", lhost, lport, thost, tport),
                format!("Started local port forwarding on {}:{} to {}:{}", lhost, lport, thost, tport),
            ),
            TUNNEL_TYPE_REVERSE => (
                format!("[from browser] reverse_port_fwd start {} {}:{}", lport, thost, tport),
                format!("Starting reverse port forwarding {} to {}:{}", lport, thost, tport),
            ),
            _ => return Err("unknown tunnel type".into()),
        };

        let effective_client = if listen { "" } else { client };
        let tunnel_id = self.tunnel_create(
            agent_id,
            tunnel_type,
            info,
            lhost,
            lport,
            effective_client,
            thost,
            tport,
            auth_user,
            auth_pass,
        )?;

        let task_id = if listen {
            self.tunnel_start(&tunnel_id).await?
        } else {
            let tid = rand_hex(4);
            if let Some(entry) = self.tunnels.tunnels.get(&tunnel_id) {
                entry.active.store(true, Ordering::SeqCst);
                *entry.task_id.write() = tid.clone();
                let data = entry.data.read().clone();
                let pkt = create_sp_tunnel_create(&data);
                self.broker
                    .publish_all(&pkt, SYNC_CATEGORY_TUNNELS, MsgKind::Event);
                self.push_notification(
                    NOTIFY_TUNNEL_START,
                    format!("Tunnel '{}' ({}) started", data.tunnel_id, data.tunnel_type),
                );
            }
            tid
        };

        self.task_create(
            agent_id,
            &cmdline,
            client,
            TaskData {
                task_id,
                task_type: TASK_TYPE_TUNNEL,
                sync: true,
                message: msg,
                message_type: MESSAGE_SUCCESS,
                ..Default::default()
            },
        );
        Ok(tunnel_id)
    }

    pub async fn tunnel_start(self: &Arc<Self>, tunnel_id: &str) -> Result<String, String> {
        let entry = self
            .tunnels
            .tunnels
            .get(tunnel_id)
            .map(|e| e.value().clone())
            .ok_or_else(|| format!("tunnel '{}' not found", tunnel_id))?;

        let data = entry.data.read().clone();
        let ttype = entry.tunnel_type;

        if ttype == TUNNEL_TYPE_REVERSE {
            let agent = self
                .agents
                .get(&data.agent_id)
                .ok_or_else(|| format!("agent '{}' not found", data.agent_id))?;
            let ad = agent.snapshot();
            let tid_u32 = u32::from_str_radix(&data.tunnel_id, 16).unwrap_or(0) as i32;
            let lport = data.port.parse::<i32>().unwrap_or(0);
            let resp = self
                .call_sidecar(
                    "Extender.TunnelReverse",
                    json!({
                        "agent_data": ad,
                        "tunnel_id": tid_u32,
                        "port": lport,
                    }),
                    Some(Duration::from_secs(15)),
                )
                .await?;
            let mut task: TaskData = serde_json::from_value(
                resp.get("task_data").cloned().unwrap_or(Value::Null),
            )
            .map_err(|e| e.to_string())?;
            if task.task_id.is_empty() {
                task.task_id = rand_hex(4);
            }
            task.agent_id = data.agent_id.clone();
            let tid_str = task.task_id.clone();
            *entry.task_id.write() = tid_str.clone();
            entry.active.store(true, Ordering::SeqCst);
            agent.hosted_tunnel_tasks.lock().push_back(task);

            let pkt = create_sp_tunnel_create(&data);
            self.broker
                .publish_all(&pkt, SYNC_CATEGORY_TUNNELS, MsgKind::Event);
            return Ok(tid_str);
        }

        // Bind local TCP listener for SOCKS4 / SOCKS5 / Lportfwd
        let bind_addr = format!("{}:{}", data.interface, data.port);
        let listener = TcpListener::bind(&bind_addr)
            .await
            .map_err(|e| format!("bind {} failed: {}", bind_addr, e))?;
        let (stop_tx, mut stop_rx) = watch::channel(false);
        *entry.stop_tx.lock() = Some(stop_tx);
        entry.active.store(true, Ordering::SeqCst);
        let tid_str = rand_hex(4);
        *entry.task_id.write() = tid_str.clone();

        let ts = Arc::clone(self);
        let tid_owned = tunnel_id.to_string();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            break;
                        }
                    }
                    res = listener.accept() => {
                        match res {
                            Ok((stream, _)) => {
                                let ts_c = Arc::clone(&ts);
                                let tid_c = tid_owned.clone();
                                tokio::spawn(async move {
                                    ts_c.handle_tcp_tunnel_client(&tid_c, stream).await;
                                });
                            }
                            Err(e) => {
                                debug!("tunnel {} accept err: {}", tid_owned, e);
                                break;
                            }
                        }
                    }
                }
            }
        });

        let pkt = create_sp_tunnel_create(&data);
        self.broker
            .publish_all(&pkt, SYNC_CATEGORY_TUNNELS, MsgKind::Event);
        self.push_notification(
            NOTIFY_TUNNEL_START,
            format!("Tunnel '{}' ({}) listening on {}", data.tunnel_id, data.tunnel_type, bind_addr),
        );
        Ok(tid_str)
    }

    async fn handle_tcp_tunnel_client(self: &Arc<Self>, tunnel_id: &str, mut stream: TcpStream) {
        let Some(entry) = self.tunnels.tunnels.get(tunnel_id).map(|e| e.value().clone()) else {
            return;
        };
        let data = entry.data.read().clone();
        let ttype = entry.tunnel_type;

        let (socks_type, is_udp, addr_type, target_addr, target_port) = match ttype {
            TUNNEL_TYPE_SOCKS4 => match handshake_socks4(&mut stream).await {
                Ok(h) => (h.socks_type, false, h.address_type, h.address, h.port as i32),
                Err(_) => return,
            },
            TUNNEL_TYPE_SOCKS5 => match handshake_socks5(&mut stream, false, "", "").await {
                Ok(h) => (h.socks_type, h.is_udp, h.address_type, h.address, h.port as i32),
                Err(_) => return,
            },
            TUNNEL_TYPE_SOCKS5_AUTH => {
                match handshake_socks5(&mut stream, true, &data.auth_user, &data.auth_pass).await {
                    Ok(h) => (h.socks_type, h.is_udp, h.address_type, h.address, h.port as i32),
                    Err(_) => return,
                }
            }
            TUNNEL_TYPE_LOCAL_PORT => (
                TUNNEL_TYPE_LOCAL_PORT,
                false,
                ADDRESS_TYPE_IPV4,
                data.fhost.clone(),
                data.fport.parse::<i32>().unwrap_or(0),
            ),
            _ => return,
        };

        let channel_id = self.tunnels.alloc_channel_id();
        let (ch, rx) = self.tunnels.register_channel(
            tunnel_id,
            &data.agent_id,
            channel_id,
            ttype,
            is_udp,
            false,
        );

        let Some(agent) = self.agents.get(&data.agent_id).map(|e| e.value().clone()) else {
            self.tunnels
                .on_sidecar_tunnel_frame(None, channel_id, STREAM_OP_CLOSE, Bytes::new());
            return;
        };
        let ad = agent.snapshot();
        let method = if is_udp {
            "Extender.TunnelConnectUDP"
        } else {
            "Extender.TunnelConnectTCP"
        };
        match self
            .call_sidecar(
                method,
                json!({
                    "agent_data": ad,
                    "channel_id": channel_id as i32,
                    "tunnel_type": socks_type,
                    "address_type": addr_type,
                    "address": target_addr,
                    "port": target_port,
                }),
                Some(Duration::from_secs(15)),
            )
            .await
        {
            Ok(resp) => {
                if let Ok(mut task) = serde_json::from_value::<TaskData>(
                    resp.get("task_data").cloned().unwrap_or(Value::Null),
                ) {
                    if task.task_id.is_empty() {
                        task.task_id = rand_hex(4);
                    }
                    task.agent_id = data.agent_id.clone();
                    agent.hosted_tunnel_tasks.lock().push_back(task);
                }
            }
            Err(e) => {
                warn!("TunnelConnect failed: {}", e);
                self.tunnels
                    .on_sidecar_tunnel_frame(None, channel_id, STREAM_OP_CLOSE, Bytes::new());
                return;
            }
        }

        self.spawn_tcp_channel_relay(stream, ch, rx).await;
    }

    async fn spawn_tcp_channel_relay(
        self: &Arc<Self>,
        stream: TcpStream,
        ch: Arc<TunnelChannelState>,
        mut rx: mpsc::Receiver<Bytes>,
    ) {
        let (mut rd, mut wr) = stream.into_split();
        let channel_id = ch.channel_id;
        let agent_id = ch.agent_id.clone();
        let ttype = ch.tunnel_type;
        let is_udp = ch.is_udp;
        let ts_w = Arc::clone(self);
        let ch_w = Arc::clone(&ch);

        // Writer: forward frames from Sidecar -> TCP socket
        let writer_task = tokio::spawn(async move {
            let mut sent_socks_ok = false;
            while let Some(chunk) = rx.recv().await {
                if !sent_socks_ok && !ch_w.is_ws {
                    // If `halt` sent an explicit SOCKS error reply prefix or `resume` sent success:
                    sent_socks_ok = true;
                }
                if wr.write_all(&chunk).await.is_err() {
                    break;
                }
                ts_w.tunnels
                    .maybe_resume_channel(ts_w.sidecar.load_full(), channel_id)
                    .await;
            }
            let _ = wr.shutdown().await;
        });

        // Wait for Resume (or Close) before reading client payload (for SOCKS4/5 handshake timing)
        if ttype != TUNNEL_TYPE_REVERSE && !ch.resumed.load(Ordering::SeqCst) {
            ch.resume_notify.notified().await;
        }
        if !self.tunnels.channel_exists(channel_id) {
            writer_task.abort();
            return;
        }

        let mut buf = vec![0u8; TUNNEL_BUFFER_SIZE];
        loop {
            match rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let data = Bytes::copy_from_slice(&buf[..n]);
                    self.tunnels
                        .stats
                        .total_bytes_sent
                        .fetch_add(n as u64, Ordering::Relaxed);
                    if ch.is_direct.load(Ordering::SeqCst) {
                        if let Some(sc) = self.sidecar.load_full() {
                            if sc
                                .send_tunnel_frame(channel_id, STREAM_OP_DATA, data)
                                .await
                                .is_err()
                            {
                                break;
                            }
                        } else {
                            break;
                        }
                    } else if self
                        .send_tunnel_write_task(&agent_id, channel_id, is_udp, &data)
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }

        let _ = self.send_tunnel_close_task(&agent_id, channel_id).await;
        if let Some(sc) = self.sidecar.load_full() {
            let _ = sc
                .send_tunnel_frame(channel_id, STREAM_OP_CLOSE, Bytes::new())
                .await;
        }
        self.tunnels
            .on_sidecar_tunnel_frame(None, channel_id, STREAM_OP_CLOSE, Bytes::new());
        writer_task.abort();
    }

    pub async fn send_tunnel_write_task(
        &self,
        agent_id: &str,
        channel_id: u32,
        is_udp: bool,
        data: &[u8],
    ) -> Result<(), String> {
        let agent = self
            .agents
            .get(agent_id)
            .ok_or_else(|| format!("agent '{}' not found", agent_id))?;
        let ad = agent.snapshot();
        let method = if is_udp {
            "Extender.TunnelWriteUDP"
        } else {
            "Extender.TunnelWriteTCP"
        };
        let resp = self
            .call_sidecar(
                method,
                json!({
                    "agent_data": ad,
                    "channel_id": channel_id as i32,
                    "data": STANDARD.encode(data),
                }),
                Some(Duration::from_secs(10)),
            )
            .await?;
        if let Ok(mut task) = serde_json::from_value::<TaskData>(
            resp.get("task_data").cloned().unwrap_or(Value::Null),
        ) {
            if task.task_id.is_empty() {
                task.task_id = rand_hex(4);
            }
            task.agent_id = agent_id.to_string();
            agent.hosted_tunnel_data.lock().push_back(TaskDataTunnel {
                channel_id: channel_id as i32,
                data: task,
            });
        }
        Ok(())
    }

    pub async fn send_tunnel_close_task(&self, agent_id: &str, channel_id: u32) -> Result<(), String> {
        let Some(agent) = self.agents.get(agent_id) else {
            return Ok(());
        };
        let ad = agent.snapshot();
        let resp = self
            .call_sidecar(
                "Extender.TunnelClose",
                json!({ "agent_data": ad, "channel_id": channel_id as i32 }),
                Some(Duration::from_secs(10)),
            )
            .await?;
        if let Ok(mut task) = serde_json::from_value::<TaskData>(
            resp.get("task_data").cloned().unwrap_or(Value::Null),
        ) {
            if task.task_id.is_empty() {
                task.task_id = rand_hex(4);
            }
            task.agent_id = agent_id.to_string();
            agent.hosted_tunnel_tasks.lock().push_back(task);
        }
        Ok(())
    }

    pub fn tunnel_resume_channel(&self, channel_id: u32, io_direct: bool) {
        if let Some(ch) = self.tunnels.channel_index.get(&channel_id) {
            if !ch.resumed.load(Ordering::SeqCst) {
                match ch.tunnel_type {
                    TUNNEL_TYPE_SOCKS5 | TUNNEL_TYPE_SOCKS5_AUTH => {
                        let _ = ch
                            .outbound_to_client
                            .try_send(Bytes::copy_from_slice(&socks5_reply_bytes(SOCKS5_SUCCESS)));
                    }
                    TUNNEL_TYPE_SOCKS4 => {
                        let _ = ch
                            .outbound_to_client
                            .try_send(Bytes::from_static(socks4_reply_bytes(true)));
                    }
                    _ => {}
                }
            }
        }
        self.tunnels.mark_channel_resumed(channel_id, io_direct);
    }

    pub fn tunnel_halt_channel(&self, channel_id: u32, error_code: u8) {
        if let Some(ch) = self.tunnels.channel_index.get(&channel_id) {
            match ch.tunnel_type {
                TUNNEL_TYPE_SOCKS5 | TUNNEL_TYPE_SOCKS5_AUTH => {
                    let rep = if (1..=8).contains(&error_code) {
                        error_code
                    } else {
                        SOCKS5_CONNECTION_REFUSED
                    };
                    let _ = ch
                        .outbound_to_client
                        .try_send(Bytes::copy_from_slice(&socks5_reply_bytes(rep)));
                }
                TUNNEL_TYPE_SOCKS4 => {
                    let _ = ch
                        .outbound_to_client
                        .try_send(Bytes::from_static(socks4_reply_bytes(false)));
                }
                _ => {}
            }
        }
        self.tunnels
            .on_sidecar_tunnel_frame(None, channel_id, STREAM_OP_CLOSE, Bytes::new());
    }

    pub fn tunnel_accept_reverse(
        self: &Arc<Self>,
        tunnel_id_int: u32,
        channel_id: u32,
        io_direct: bool,
    ) {
        let tid = format!("{:08x}", tunnel_id_int);
        let Some(entry) = self.tunnels.tunnels.get(&tid).map(|e| e.value().clone()) else {
            return;
        };
        let data = entry.data.read().clone();
        let ts = Arc::clone(self);
        tokio::spawn(async move {
            let target = format!("{}:{}", data.fhost, data.fport);
            match TcpStream::connect(&target).await {
                Ok(stream) => {
                    let (ch, rx) = ts.tunnels.register_channel(
                        &tid,
                        &data.agent_id,
                        channel_id,
                        TUNNEL_TYPE_REVERSE,
                        false,
                        false,
                    );
                    ch.is_direct.store(io_direct, Ordering::SeqCst);
                    ch.resumed.store(true, Ordering::SeqCst);
                    ts.spawn_tcp_channel_relay(stream, ch, rx).await;
                }
                Err(e) => {
                    warn!("reverse accept connect {} failed: {}", target, e);
                    let _ = ts.send_tunnel_close_task(&data.agent_id, channel_id).await;
                }
            }
        });
    }

    pub async fn tunnel_stop(&self, tunnel_id: &str) -> Result<(), String> {
        let entry = self
            .tunnels
            .tunnels
            .get(tunnel_id)
            .map(|e| e.value().clone())
            .ok_or_else(|| format!("tunnel '{}' not found", tunnel_id))?;
        self.tunnels.stop_tunnel_listeners(tunnel_id);
        let data = entry.data.read().clone();
        let task_id = entry.task_id.read().clone();
        if !task_id.is_empty() {
            let _ = self.task_cancel(&data.agent_id, &task_id);
        }
        self.push_notification(
            NOTIFY_TUNNEL_STOP,
            format!("Tunnel '{}' stopped", tunnel_id),
        );
        Ok(())
    }

    pub async fn tunnel_enable(self: &Arc<Self>, tunnel_id: &str) -> Result<(), String> {
        let _ = self.tunnel_start(tunnel_id).await?;
        Ok(())
    }

    pub async fn tunnel_delete(&self, tunnel_id: &str) -> Result<(), String> {
        let _ = self.tunnel_stop(tunnel_id).await;
        self.tunnels.remove_tunnel(tunnel_id);
        let pkt = SyncPacketTunnelDelete {
            sp_type: TYPE_TUNNEL_DELETE,
            tunnel_id: tunnel_id.to_string(),
        };
        self.broker
            .publish_all(&pkt, SYNC_CATEGORY_TUNNELS, MsgKind::Event);
        Ok(())
    }

    pub fn tunnel_set_info(&self, tunnel_id: &str, info: &str) -> Result<(), String> {
        let entry = self
            .tunnels
            .tunnels
            .get(tunnel_id)
            .ok_or_else(|| format!("tunnel '{}' not found", tunnel_id))?;
        {
            let mut d = entry.data.write();
            d.info = info.to_string();
        }
        let pkt = SyncPacketTunnelEdit {
            sp_type: TYPE_TUNNEL_EDIT,
            tunnel_id: tunnel_id.to_string(),
            info: info.to_string(),
        };
        self.broker
            .publish_all(&pkt, SYNC_CATEGORY_TUNNELS, MsgKind::Event);
        Ok(())
    }

    pub async fn tunnel_open_ws_channel(
        &self,
        channel_data_json: &str,
    ) -> Result<(Arc<TunnelChannelState>, mpsc::Receiver<Bytes>), String> {
        let v: Value = serde_json::from_str(channel_data_json)
            .map_err(|_| "invalid tunnel data".to_string())?;
        let tunnel_id = v.get("tunnel_id").and_then(|x| x.as_str()).unwrap_or("");
        let cid_hex = v.get("channel_id").and_then(|x| x.as_str()).unwrap_or("");
        let mode = v.get("mode").and_then(|x| x.as_str()).unwrap_or("tcp");
        let host = v.get("host").and_then(|x| x.as_str()).unwrap_or("");
        let port_str = v.get("port").and_then(|x| x.as_str()).unwrap_or("0");

        let entry = self
            .tunnels
            .tunnels
            .get(tunnel_id)
            .map(|e| e.value().clone())
            .ok_or_else(|| format!("tunnel '{}' not found", tunnel_id))?;
        let data = entry.data.read().clone();
        let ttype = entry.tunnel_type;
        let cid = u32::from_str_radix(cid_hex.trim(), 16)
            .map_err(|_| "channelId not supported".to_string())?;
        let is_udp = mode == "udp";

        let (target_host, target_port) = if ttype == TUNNEL_TYPE_LOCAL_PORT {
            (data.fhost.clone(), data.fport.parse::<i32>().unwrap_or(0))
        } else {
            let p = port_str
                .parse::<i32>()
                .map_err(|_| "Invalid port number".to_string())?;
            if !(1..=65535).contains(&p) || host.is_empty() {
                return Err("Invalid host or port".into());
            }
            (host.to_string(), p)
        };

        let agent = self
            .agents
            .get(&data.agent_id)
            .map(|e| e.value().clone())
            .ok_or_else(|| format!("agent '{}' not found", data.agent_id))?;
        let ad = agent.snapshot();

        let (ch, rx) = self.tunnels.register_channel(
            tunnel_id,
            &data.agent_id,
            cid,
            ttype,
            is_udp,
            true,
        );
        let addr_type = detect_addr_type(&target_host);
        let method = if is_udp {
            "Extender.TunnelConnectUDP"
        } else {
            "Extender.TunnelConnectTCP"
        };
        let resp = self
            .call_sidecar(
                method,
                json!({
                    "agent_data": ad,
                    "channel_id": cid as i32,
                    "tunnel_type": ttype,
                    "address_type": addr_type,
                    "address": target_host,
                    "port": target_port,
                }),
                Some(Duration::from_secs(15)),
            )
            .await?;
        if let Ok(mut task) = serde_json::from_value::<TaskData>(
            resp.get("task_data").cloned().unwrap_or(Value::Null),
        ) {
            if task.task_id.is_empty() {
                task.task_id = rand_hex(4);
            }
            task.agent_id = data.agent_id;
            agent.hosted_tunnel_tasks.lock().push_back(task);
        }
        Ok((ch, rx))
    }

    pub async fn terminal_open_ws_channel(
        &self,
        terminal_data_json: &str,
    ) -> Result<(String, String, i32, mpsc::Receiver<Bytes>), String> {
        let v: Value = serde_json::from_str(terminal_data_json)
            .map_err(|_| "invalid terminal data".to_string())?;
        let agent_id = v.get("agent_id").and_then(|x| x.as_str()).unwrap_or("");
        let raw_tid = v.get("terminal_id").and_then(|x| x.as_str()).unwrap_or("");
        let program = v.get("program").and_then(|x| x.as_str()).unwrap_or("");
        let size_h = v.get("size_h").and_then(|x| x.as_i64()).unwrap_or(24) as i32;
        let size_w = v.get("size_w").and_then(|x| x.as_i64()).unwrap_or(80) as i32;
        let oem_cp = v.get("oem_cp").and_then(|x| x.as_i64()).unwrap_or(0) as i32;

        let term_num = i64::from_str_radix(raw_tid.trim(), 16)
            .map_err(|_| "TerminalId not supported".to_string())?;
        if !(0..=0x7fff_ffff).contains(&term_num) {
            return Err("TerminalId not supported".into());
        }
        let term_key = format!("{:08x}", term_num as u32);

        let agent = self
            .agents
            .get(agent_id)
            .map(|e| e.value().clone())
            .ok_or_else(|| format!("agent '{}' not found", agent_id))?;
        if !agent.active.load(Ordering::SeqCst) {
            return Err(format!("agent '{}' not active", agent_id));
        }
        let ad = agent.snapshot();

        let (_entry, rx) = self
            .tunnels
            .register_terminal(term_key.clone(), agent_id.to_string());

        let resp = self
            .call_sidecar(
                "Extender.TerminalStart",
                json!({
                    "agent_data": ad,
                    "terminal_id": term_num as i32,
                    "program": program,
                    "size_h": size_h,
                    "size_w": size_w,
                    "oem_cp": oem_cp,
                }),
                Some(Duration::from_secs(15)),
            )
            .await?;
        if let Ok(mut task) = serde_json::from_value::<TaskData>(
            resp.get("task_data").cloned().unwrap_or(Value::Null),
        ) {
            if task.task_id.is_empty() {
                task.task_id = rand_hex(4);
            }
            task.agent_id = agent_id.to_string();
            agent.hosted_tunnel_tasks.lock().push_back(task);
        }
        Ok((term_key, agent_id.to_string(), oem_cp, rx))
    }

    pub async fn terminal_write_to_agent(
        &self,
        agent_id: &str,
        term_key: &str,
        oem_cp: i32,
        data: &[u8],
    ) -> Result<(), String> {
        let is_direct = self
            .tunnels
            .terminals
            .get(term_key)
            .map(|t| t.is_direct.load(Ordering::SeqCst))
            .unwrap_or(false);
        if is_direct {
            if let Some(sc) = self.sidecar.load_full() {
                sc.send_terminal_frame(term_key, STREAM_OP_DATA, data)
                    .await
                    .map_err(|e| e.to_string())?;
                return Ok(());
            }
        }
        let Some(agent) = self.agents.get(agent_id) else {
            return Err("agent not found".into());
        };
        let ad = agent.snapshot();
        let term_num = i64::from_str_radix(term_key, 16).unwrap_or(0) as i32;
        let resp = self
            .call_sidecar(
                "Extender.TerminalWrite",
                json!({
                    "agent_data": ad,
                    "terminal_id": term_num,
                    "oem_cp": oem_cp,
                    "data": STANDARD.encode(data),
                }),
                Some(Duration::from_secs(10)),
            )
            .await?;
        if let Ok(mut task) = serde_json::from_value::<TaskData>(
            resp.get("task_data").cloned().unwrap_or(Value::Null),
        ) {
            if task.task_id.is_empty() {
                task.task_id = rand_hex(4);
            }
            task.agent_id = agent_id.to_string();
            agent.hosted_tunnel_tasks.lock().push_back(task);
        }
        Ok(())
    }

    pub async fn terminal_close_channel(&self, agent_id: &str, term_key: &str) {
        self.tunnels
            .on_sidecar_terminal_frame(term_key, STREAM_OP_CLOSE, Bytes::new());
        if let Some(sc) = self.sidecar.load_full() {
            let _ = sc
                .send_terminal_frame(term_key, STREAM_OP_CLOSE, &[])
                .await;
        }
        if let Some(agent) = self.agents.get(agent_id) {
            let ad = agent.snapshot();
            let term_num = i64::from_str_radix(term_key, 16).unwrap_or(0) as i32;
            if let Ok(resp) = self
                .call_sidecar(
                    "Extender.TerminalClose",
                    json!({ "agent_data": ad, "terminal_id": term_num }),
                    Some(Duration::from_secs(10)),
                )
                .await
            {
                if let Ok(mut task) = serde_json::from_value::<TaskData>(
                    resp.get("task_data").cloned().unwrap_or(Value::Null),
                ) {
                    if task.task_id.is_empty() {
                        task.task_id = rand_hex(4);
                    }
                    task.agent_id = agent_id.to_string();
                    agent.hosted_tunnel_tasks.lock().push_back(task);
                }
            }
        }
    }

    pub async fn agent_build_stream(
        &self,
        agent_name: &str,
        listeners_name: &[String],
        config: &str,
        log_tx: mpsc::Sender<Value>,
    ) -> Result<(Vec<u8>, String), String> {
        let _permit = self
            .build_semaphore
            .acquire()
            .await
            .map_err(|_| "build semaphore closed".to_string())?;
        let builder_id = rand_hex(4);
        self.build_log_channels.insert(builder_id.clone(), log_tx.clone());
        let _ = log_tx.try_send(json!({ "status": BUILD_LOG_INFO, "message": "Building agent..." }));

        let mut profiles = Vec::with_capacity(listeners_name.len());
        for lname in listeners_name {
            let wm = self
                .listeners
                .get(lname)
                .map(|l| l.watermark.clone())
                .ok_or_else(|| format!("listener not found: {}", lname))?;
            let prof_resp = self
                .call_sidecar(
                    "Extender.ListenerGetProfile",
                    json!({ "listener_name": lname }),
                    Some(Duration::from_secs(15)),
                )
                .await?;
            let prof_b64 = prof_resp
                .get("profile")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let prof_bytes = STANDARD.decode(prof_b64).unwrap_or_default();
            profiles.push(TransportProfile {
                watermark: wm,
                profile: prof_bytes,
            });
        }

        let build_profile = BuildProfile {
            builder_id: builder_id.clone(),
            agent_config: config.to_string(),
            listener_profiles: profiles,
        };
        let res = self
            .call_sidecar(
                "Extender.AgentGenerate",
                json!({ "agent_name": agent_name, "profile": build_profile }),
                Some(Duration::from_secs(300)),
            )
            .await;

        self.build_log_channels.remove(&builder_id);
        let resp = res.map_err(|e| {
            error!("build error: {}", e);
            e
        })?;
        let payload_b64 = resp.get("payload").and_then(|v| v.as_str()).unwrap_or("");
        let filename = resp
            .get("filename")
            .and_then(|v| v.as_str())
            .unwrap_or("payload.bin")
            .to_string();
        let payload = STANDARD
            .decode(payload_b64)
            .map_err(|e| format!("decode payload: {}", e))?;
        Ok((payload, filename))
    }
}

fn crc32_bytes(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}
