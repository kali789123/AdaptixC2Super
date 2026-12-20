use crate::broker::MsgKind;
use crate::teamserver::Teamserver;
use adaptix_ipc::{BoxFuture, RpcHandler};
use adaptix_protocol::*;
use adaptix_utils::krypt::rand_hex;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use bytes::Bytes;
use chrono::Utc;
use serde_json::{json, Value};
use std::sync::Arc;
use tracing::warn;

/// Dispatches all incoming Go Sidecar `Ts*` callbacks into Rust Core `Teamserver`.
pub struct SidecarRpcHandler {
    pub ts: Arc<Teamserver>,
}

impl SidecarRpcHandler {
    pub fn new(ts: Arc<Teamserver>) -> Arc<Self> {
        Arc::new(Self { ts })
    }
}

impl RpcHandler for SidecarRpcHandler {
    fn handle_rpc<'a>(
        &'a self,
        method: &'a str,
        params: Value,
    ) -> BoxFuture<'a, Result<Value, (i32, String)>> {
        Box::pin(async move {
            match method {
                // ---- Plugin registration ----
                "TsListenerReg" => {
                    let info: ListenerInfo =
                        serde_json::from_value(params).map_err(|e| (-32602, e.to_string()))?;
                    self.ts.reg_listener(info).map_err(|e| (-32000, e))?;
                    Ok(json!({ "ok": true }))
                }
                "TsListenerRegByName" => {
                    let name = str_field(&params, "listener_name");
                    let reg = self
                        .ts
                        .listeners
                        .get(&name)
                        .map(|l| l.reg_name.clone())
                        .ok_or_else(|| (-32004, format!("listener not found: {}", name)))?;
                    Ok(json!({ "reg_name": reg }))
                }
                "TsAgentReg" => {
                    let info: AgentInfo =
                        serde_json::from_value(params).map_err(|e| (-32602, e.to_string()))?;
                    self.ts.reg_agent(info).map_err(|e| (-32000, e))?;
                    Ok(json!({ "ok": true }))
                }
                "TsServiceReg" => {
                    let info: ServiceInfo =
                        serde_json::from_value(params).map_err(|e| (-32602, e.to_string()))?;
                    self.ts.reg_service(info).map_err(|e| (-32000, e))?;
                    Ok(json!({ "ok": true }))
                }
                "TsServiceUnreg" => {
                    let name = str_field(&params, "service_name");
                    self.ts.unreg_service(&name).map_err(|e| (-32000, e))?;
                    Ok(json!({ "ok": true }))
                }

                // ---- Agent lifecycle & data ----
                "TsAgentIsExists" => {
                    let id = str_field(&params, "agent_id");
                    Ok(json!({ "exists": self.ts.agents.contains_key(&id) }))
                }
                "TsAgentCreate" => {
                    let crc = str_field(&params, "agent_crc");
                    let id = str_field(&params, "agent_id");
                    let beat_b64 = str_field(&params, "beat");
                    let listener = str_field(&params, "listener_name");
                    let ext_ip = str_field(&params, "external_ip");
                    let is_async = params.get("async").and_then(|v| v.as_bool()).unwrap_or(true);
                    let beat = STANDARD.decode(beat_b64).unwrap_or_default();
                    let ad = self
                        .ts
                        .agent_create_from_beat(&crc, &id, &beat, &listener, &ext_ip, is_async)
                        .await
                        .map_err(|e| (-32000, e))?;
                    Ok(json!({ "agent_data": ad }))
                }
                "TsAgentProcessData" => {
                    let id = str_field(&params, "agent_id");
                    let body = STANDARD
                        .decode(str_field(&params, "body_data"))
                        .unwrap_or_default();
                    self.ts
                        .agent_process_data(&id, &body)
                        .await
                        .map_err(|e| (-32000, e))?;
                    Ok(json!({ "ok": true }))
                }
                "TsAgentSetTick" => {
                    let id = str_field(&params, "agent_id");
                    let listener = str_field(&params, "listener_name");
                    if let Some(agent) = self.ts.agents.get(&id) {
                        agent.tick_dirty.store(true, std::sync::atomic::Ordering::SeqCst);
                        if !listener.is_empty() {
                            let mut d = agent.data.write();
                            if d.listener != listener {
                                d.listener = listener;
                            }
                        }
                    }
                    Ok(json!({ "ok": true }))
                }
                "TsAgentGetHostedAll" | "TsAgentGetHostedTasks" => {
                    let id = str_field(&params, "agent_id");
                    let max_sz = params
                        .get("max_data_size")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0) as usize;
                    let data = self
                        .ts
                        .agent_get_hosted_all(&id, max_sz)
                        .await
                        .map_err(|e| (-32000, e))?;
                    Ok(json!({ "data": STANDARD.encode(&data) }))
                }
                "TsAgentUpdateData" => {
                    let new_data: AgentData = serde_json::from_value(
                        params.get("agent_data").cloned().unwrap_or(Value::Null),
                    )
                    .map_err(|e| (-32602, e.to_string()))?;
                    if let Some(agent) = self.ts.agents.get(&new_data.id) {
                        *agent.data.write() = new_data.clone();
                        let _ = self.ts.db.agent_upsert(&new_data);
                        let pkt = create_sp_agent_update(&new_data);
                        self.ts
                            .broker
                            .publish_all(&pkt, SYNC_CATEGORY_AGENTS, MsgKind::State);
                    }
                    Ok(json!({ "ok": true }))
                }
                "TsAgentUpdateDataPartial" => {
                    let id = str_field(&params, "agent_id");
                    let patch = params.get("update_data").cloned().unwrap_or(Value::Null);
                    if let Some(agent) = self.ts.agents.get(&id) {
                        let mut d = agent.data.write();
                        if let Some(obj) = patch.as_object() {
                            if let Some(s) = obj.get("sleep").and_then(|v| v.as_u64()) {
                                d.sleep = s as u32;
                            }
                            if let Some(j) = obj.get("jitter").and_then(|v| v.as_u64()) {
                                d.jitter = j as u32;
                            }
                            if let Some(m) = obj.get("mark").and_then(|v| v.as_str()) {
                                d.mark = m.to_string();
                            }
                            if let Some(t) = obj.get("tags").and_then(|v| v.as_str()) {
                                d.tags = t.to_string();
                            }
                            if let Some(i) = obj.get("impersonated").and_then(|v| v.as_str()) {
                                d.impersonated = i.to_string();
                            }
                        }
                        let snap = d.clone();
                        drop(d);
                        let _ = self.ts.db.agent_upsert(&snap);
                        let pkt = create_sp_agent_update(&snap);
                        self.ts
                            .broker
                            .publish_all(&pkt, SYNC_CATEGORY_AGENTS, MsgKind::State);
                    }
                    Ok(json!({ "ok": true }))
                }
                "TsAgentTerminate" => {
                    let id = str_field(&params, "agent_id");
                    if let Some(agent) = self.ts.agents.get(&id) {
                        agent.active.store(false, std::sync::atomic::Ordering::SeqCst);
                        let mut d = agent.data.write();
                        d.mark = "Terminated".into();
                        let snap = d.clone();
                        drop(d);
                        let _ = self.ts.db.agent_upsert(&snap);
                        let pkt = create_sp_agent_update(&snap);
                        self.ts
                            .broker
                            .publish_all(&pkt, SYNC_CATEGORY_AGENTS, MsgKind::Event);
                    }
                    Ok(json!({ "ok": true }))
                }
                "TsAgentConsoleOutput" => {
                    let id = str_field(&params, "agent_id");
                    let mtype = params.get("message_type").and_then(|v| v.as_i64()).unwrap_or(10) as i32;
                    let msg = str_field(&params, "message");
                    let text = str_field(&params, "clear_text");
                    let store = params.get("store").and_then(|v| v.as_bool()).unwrap_or(true);
                    self.ts.agent_console_output(&id, mtype, &msg, &text, store);
                    Ok(json!({ "ok": true }))
                }
                "TsAgentBuildLog" => {
                    let builder_id = str_field(&params, "builder_id");
                    if let Some(tx) = self.ts.build_log_channels.get(&builder_id) {
                        let _ = tx.try_send(params);
                    }
                    Ok(json!({ "ok": true }))
                }
                "TsAgentBuildSyncOnce" => {
                    let agent_name = str_field(&params, "agent_name");
                    let config = str_field(&params, "config");
                    let listeners: Vec<String> = params
                        .get("listeners")
                        .and_then(|v| serde_json::from_value(v.clone()).ok())
                        .unwrap_or_default();
                    let (payload, filename) = self
                        .ts
                        .agent_build_sync_once(&agent_name, &config, &listeners)
                        .await
                        .map_err(|e| (-32000, e))?;
                    Ok(json!({
                        "payload": STANDARD.encode(payload),
                        "filename": filename,
                    }))
                }
                "TsAxScriptDirs" => {
                    Ok(json!({ "dirs": self.ts.axscript_dirs() }))
                }
                "TsListenerInteralHandler" => {
                    let wm = str_field(&params, "watermark");
                    let data = STANDARD
                        .decode(str_field(&params, "data"))
                        .unwrap_or_default();
                    let result = self
                        .ts
                        .listener_internal_handler(&wm, &data)
                        .await
                        .map_err(|e| (-32000, e))?;
                    Ok(json!({ "result": result }))
                }

                // ---- Tasks & Browser GUI ----
                "TsTaskCreate" => {
                    let id = str_field(&params, "agent_id");
                    let cmdline = str_field(&params, "cmdline");
                    let client = str_field(&params, "client");
                    let task: TaskData = serde_json::from_value(
                        params.get("task_data").cloned().unwrap_or(Value::Null),
                    )
                    .map_err(|e| (-32602, e.to_string()))?;
                    self.ts.task_create(&id, &cmdline, &client, task);
                    Ok(json!({ "ok": true }))
                }
                "TsTaskUpdate" => {
                    let id = str_field(&params, "agent_id");
                    let task: TaskData = serde_json::from_value(
                        params.get("task_data").cloned().unwrap_or(Value::Null),
                    )
                    .map_err(|e| (-32602, e.to_string()))?;
                    self.ts.task_update(&id, task);
                    Ok(json!({ "ok": true }))
                }
                "TsTaskGetAvailableAll" => {
                    let id = str_field(&params, "agent_id");
                    let avail = params
                        .get("available_size")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0) as usize;
                    let tasks = if let Some(agent) = self.ts.agents.get(&id) {
                        self.ts.pop_available_tasks(agent.value(), avail)
                    } else {
                        Vec::new()
                    };
                    Ok(json!({ "tasks": tasks }))
                }
                "TsTaskRunningExists" => {
                    let id = str_field(&params, "agent_id");
                    let tid = str_field(&params, "task_id");
                    let exists = self
                        .ts
                        .agents
                        .get(&id)
                        .map(|a| a.running_tasks.contains_key(&tid))
                        .unwrap_or(false);
                    Ok(json!({ "exists": exists }))
                }
                "TsClientGuiDisksWindows"
                | "TsClientGuiFilesStatus"
                | "TsClientGuiFilesWindows"
                | "TsClientGuiFilesUnix"
                | "TsClientGuiProcessWindows"
                | "TsClientGuiProcessUnix" => {
                    self.handle_gui_browser_callback(method, &params);
                    Ok(json!({ "ok": true }))
                }

                // ---- Downloads / Screenshots / Pivots ----
                "TsDownloadAdd" => {
                    let agent_id = str_field(&params, "agent_id");
                    let file_id = str_field(&params, "file_id");
                    let file_name = str_field(&params, "file_name");
                    let file_size = params.get("file_size").and_then(|v| v.as_i64()).unwrap_or(0);
                    let (aname, user, comp) = self
                        .ts
                        .agents
                        .get(&agent_id)
                        .map(|a| {
                            let d = a.snapshot();
                            (d.name, d.username, d.computer)
                        })
                        .unwrap_or_default();
                    let local_path = self
                        .ts
                        .data_dir
                        .join("downloads")
                        .join(format!("{}_{}", file_id, sanitize_filename(&file_name)));
                    if let Some(p) = local_path.parent() {
                        let _ = std::fs::create_dir_all(p);
                    }
                    let dl = DownloadData {
                        file_id: file_id.clone(),
                        agent_id,
                        agent_name: aname,
                        user,
                        computer: comp,
                        remote_path: file_name,
                        local_path: local_path.to_string_lossy().into_owned(),
                        total_size: file_size,
                        recv_size: 0,
                        date: Utc::now().timestamp(),
                        state: DOWNLOAD_STATE_RUNNING,
                    };
                    self.ts.downloads.insert(file_id, dl.clone());
                    let _ = self.ts.db.download_upsert(&dl);
                    let pkt = SyncPacketDownloadCreate {
                        sp_type: TYPE_DOWNLOAD_CREATE,
                        file_id: dl.file_id,
                        agent_id: dl.agent_id,
                        agent_name: dl.agent_name,
                        user: dl.user,
                        computer: dl.computer,
                        file: dl.remote_path,
                        size: dl.total_size,
                        date: dl.date,
                    };
                    self.ts
                        .broker
                        .publish_all(&pkt, SYNC_CATEGORY_DOWNLOADS_REALTIME, MsgKind::Event);
                    Ok(json!({ "ok": true }))
                }
                "TsDownloadUpdate" => {
                    let file_id = str_field(&params, "file_id");
                    let state = params.get("state").and_then(|v| v.as_i64()).unwrap_or(1) as i32;
                    let chunk = STANDARD.decode(str_field(&params, "data")).unwrap_or_default();
                    if let Some(mut dl) = self.ts.downloads.get_mut(&file_id) {
                        if !chunk.is_empty() {
                            use std::io::Write;
                            if let Ok(mut f) = std::fs::OpenOptions::new()
                                .create(true)
                                .append(true)
                                .open(&dl.local_path)
                            {
                                let _ = f.write_all(&chunk);
                            }
                            dl.recv_size += chunk.len() as i64;
                        }
                        dl.state = state;
                        let _ = self.ts.db.download_upsert(&dl);
                        let pkt = SyncPacketDownloadUpdate {
                            sp_type: TYPE_DOWNLOAD_UPDATE,
                            file_id: dl.file_id.clone(),
                            recv_size: dl.recv_size,
                            state: dl.state,
                        };
                        self.ts
                            .broker
                            .publish_all(&pkt, SYNC_CATEGORY_DOWNLOADS_REALTIME, MsgKind::State);
                    }
                    Ok(json!({ "ok": true }))
                }
                "TsDownloadClose" => {
                    let file_id = str_field(&params, "file_id");
                    let reason = params
                        .get("reason")
                        .and_then(|v| v.as_i64())
                        .unwrap_or(DOWNLOAD_STATE_FINISHED as i64) as i32;
                    if let Some((_, mut dl)) = self.ts.downloads.remove(&file_id) {
                        dl.state = reason;
                        let _ = self.ts.db.download_upsert(&dl);
                        let pkt = SyncPacketDownloadUpdate {
                            sp_type: TYPE_DOWNLOAD_UPDATE,
                            file_id: dl.file_id,
                            recv_size: dl.recv_size,
                            state: dl.state,
                        };
                        self.ts
                            .broker
                            .publish_all(&pkt, SYNC_CATEGORY_DOWNLOADS_REALTIME, MsgKind::Event);
                    }
                    Ok(json!({ "ok": true }))
                }
                "TsDownloadSave" => {
                    let agent_id = str_field(&params, "agent_id");
                    let file_id = str_field(&params, "file_id");
                    let filename = str_field(&params, "filename");
                    let content = STANDARD
                        .decode(str_field(&params, "content"))
                        .unwrap_or_default();
                    let local_path = self
                        .ts
                        .data_dir
                        .join("downloads")
                        .join(format!("{}_{}", file_id, sanitize_filename(&filename)));
                    if let Some(p) = local_path.parent() {
                        let _ = std::fs::create_dir_all(p);
                    }
                    let _ = std::fs::write(&local_path, &content);
                    let (aname, user, comp) = self
                        .ts
                        .agents
                        .get(&agent_id)
                        .map(|a| {
                            let d = a.snapshot();
                            (d.name, d.username, d.computer)
                        })
                        .unwrap_or_default();
                    let dl = DownloadData {
                        file_id,
                        agent_id,
                        agent_name: aname,
                        user,
                        computer: comp,
                        remote_path: filename,
                        local_path: local_path.to_string_lossy().into_owned(),
                        total_size: content.len() as i64,
                        recv_size: content.len() as i64,
                        date: Utc::now().timestamp(),
                        state: DOWNLOAD_STATE_FINISHED,
                    };
                    let _ = self.ts.db.download_upsert(&dl);
                    let pkt = create_sp_download_actual(&dl);
                    self.ts
                        .broker
                        .publish_all(&pkt, SYNC_CATEGORY_DOWNLOADS_REALTIME, MsgKind::Event);
                    Ok(json!({ "ok": true }))
                }
                "TsScreenshotAdd" => {
                    let agent_id = str_field(&params, "agent_id");
                    let note = str_field(&params, "note");
                    let content = STANDARD
                        .decode(str_field(&params, "content"))
                        .unwrap_or_default();
                    let screen_id = rand_hex(4);
                    let (user, comp) = self
                        .ts
                        .agents
                        .get(&agent_id)
                        .map(|a| {
                            let d = a.snapshot();
                            (d.username, d.computer)
                        })
                        .unwrap_or_default();
                    let local_path = self
                        .ts
                        .data_dir
                        .join("screenshots")
                        .join(format!("{}.png", screen_id));
                    if let Some(p) = local_path.parent() {
                        let _ = std::fs::create_dir_all(p);
                    }
                    let _ = std::fs::write(&local_path, &content);
                    let sc = ScreenData {
                        screen_id,
                        user,
                        computer: comp,
                        local_path: local_path.to_string_lossy().into_owned(),
                        note,
                        date: Utc::now().timestamp(),
                        content,
                    };
                    let _ = self.ts.db.screenshot_insert(&sc);
                    let pkt = create_sp_screenshot_create(&sc);
                    self.ts
                        .broker
                        .publish_all(&pkt, SYNC_CATEGORY_SCREENSHOT_REALTIME, MsgKind::Event);
                    Ok(json!({ "ok": true }))
                }
                "TsPivotCreate" => {
                    let p = PivotData {
                        pivot_id: str_field(&params, "pivot_id"),
                        pivot_name: str_field(&params, "pivot_name"),
                        parent_agent_id: str_field(&params, "parent_agent_id"),
                        child_agent_id: str_field(&params, "child_agent_id"),
                    };
                    let is_restore = params
                        .get("is_restore")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    if !is_restore {
                        let _ = self.ts.db.pivot_insert(&p);
                    }
                    self.ts.pivots.lock().push(p.clone());
                    let pkt = create_sp_pivot_create(&p);
                    self.ts
                        .broker
                        .publish_all(&pkt, SYNC_CATEGORY_PIVOTS, MsgKind::Event);
                    Ok(json!({ "ok": true }))
                }
                "TsPivotDelete" => {
                    let pivot_id = str_field(&params, "pivot_id");
                    self.ts.pivots.lock().retain(|p| p.pivot_id != pivot_id);
                    let _ = self.ts.db.pivot_delete(&pivot_id);
                    let pkt = SyncPacketPivotDelete {
                        sp_type: TYPE_PIVOT_DELETE,
                        pivot_id,
                    };
                    self.ts
                        .broker
                        .publish_all(&pkt, SYNC_CATEGORY_PIVOTS, MsgKind::Event);
                    Ok(json!({ "ok": true }))
                }
                "TsGetPivotInfoByName" => {
                    let name = str_field(&params, "pivot_name");
                    let found = self
                        .ts
                        .pivots
                        .lock()
                        .iter()
                        .find(|p| p.pivot_name == name)
                        .cloned();
                    match found {
                        Some(p) => Ok(json!({
                            "pivot_id": p.pivot_id,
                            "parent_agent_id": p.parent_agent_id,
                            "child_agent_id": p.child_agent_id,
                        })),
                        None => Ok(json!({ "pivot_id": "", "parent_agent_id": "", "child_agent_id": "" })),
                    }
                }
                "TsGetPivotInfoById" => {
                    let id = str_field(&params, "pivot_id");
                    let found = self
                        .ts
                        .pivots
                        .lock()
                        .iter()
                        .find(|p| p.pivot_id == id)
                        .cloned();
                    match found {
                        Some(p) => Ok(json!({
                            "pivot_name": p.pivot_name,
                            "parent_agent_id": p.parent_agent_id,
                            "child_agent_id": p.child_agent_id,
                        })),
                        None => Ok(json!({ "pivot_name": "", "parent_agent_id": "", "child_agent_id": "" })),
                    }
                }

                // ---- ExtenderData KV & Service Data ----
                "TsExtenderDataSave" => {
                    let ext = str_field(&params, "extender_name");
                    let key = str_field(&params, "key");
                    let val = STANDARD.decode(str_field(&params, "value")).unwrap_or_default();
                    self.ts
                        .db
                        .extender_data_save(&ext, &key, &val)
                        .map_err(|e| (-32000, e.to_string()))?;
                    Ok(json!({ "ok": true }))
                }
                "TsExtenderDataLoad" => {
                    let ext = str_field(&params, "extender_name");
                    let key = str_field(&params, "key");
                    let val = self
                        .ts
                        .db
                        .extender_data_load(&ext, &key)
                        .map_err(|e| (-32000, e.to_string()))?;
                    match val {
                        Some(b) => Ok(json!({ "found": true, "value": STANDARD.encode(b) })),
                        None => Ok(json!({ "found": false, "value": "" })),
                    }
                }
                "TsExtenderDataDelete" => {
                    let ext = str_field(&params, "extender_name");
                    let key = str_field(&params, "key");
                    self.ts
                        .db
                        .extender_data_delete(&ext, &key)
                        .map_err(|e| (-32000, e.to_string()))?;
                    Ok(json!({ "ok": true }))
                }
                "TsExtenderDataKeys" => {
                    let ext = str_field(&params, "extender_name");
                    let keys = self
                        .ts
                        .db
                        .extender_data_keys(&ext)
                        .map_err(|e| (-32000, e.to_string()))?;
                    Ok(json!({ "keys": keys }))
                }
                "TsExtenderDataDeleteAll" => {
                    let ext = str_field(&params, "extender_name");
                    self.ts
                        .db
                        .extender_data_delete_all(&ext)
                        .map_err(|e| (-32000, e.to_string()))?;
                    Ok(json!({ "ok": true }))
                }
                "TsServiceSendDataAll" => {
                    let pkt = SyncPacketServiceData {
                        sp_type: TYPE_SERVICE_DATA,
                        service: str_field(&params, "service"),
                        data: str_field(&params, "data"),
                    };
                    self.ts.broker.publish_all(&pkt, "misc", MsgKind::Event);
                    Ok(json!({ "ok": true }))
                }
                "TsServiceSendDataClient" => {
                    let op = str_field(&params, "operator");
                    let pkt = SyncPacketServiceData {
                        sp_type: TYPE_SERVICE_DATA,
                        service: str_field(&params, "service"),
                        data: str_field(&params, "data"),
                    };
                    self.ts.broker.send_direct_json(&op, &pkt);
                    Ok(json!({ "ok": true }))
                }

                // ---- Dynamic HTTP Endpoints ----
                "TsEndpointRegister" => {
                    let m = str_field(&params, "method");
                    let p = str_field(&params, "path");
                    let raw = params.get("raw").and_then(|v| v.as_bool()).unwrap_or(false);
                    self.ts
                        .dynamic_routes
                        .register(&m, &p, false, raw)
                        .map_err(|e| (-32000, e))?;
                    Ok(json!({ "ok": true }))
                }
                "TsEndpointRegisterPublic" | "TsEndpointRegisterPublicRaw" => {
                    let m = str_field(&params, "method");
                    let p = str_field(&params, "path");
                    let raw = method == "TsEndpointRegisterPublicRaw"
                        || params.get("raw").and_then(|v| v.as_bool()).unwrap_or(false);
                    self.ts
                        .dynamic_routes
                        .register(&m, &p, true, raw)
                        .map_err(|e| (-32000, e))?;
                    Ok(json!({ "ok": true }))
                }
                "TsEndpointUnregister" => {
                    let m = str_field(&params, "method");
                    let p = str_field(&params, "path");
                    self.ts
                        .dynamic_routes
                        .unregister(&m, &p, false)
                        .map_err(|e| (-32000, e))?;
                    Ok(json!({ "ok": true }))
                }
                "TsEndpointUnregisterPublic" => {
                    let m = str_field(&params, "method");
                    let p = str_field(&params, "path");
                    self.ts
                        .dynamic_routes
                        .unregister(&m, &p, true)
                        .map_err(|e| (-32000, e))?;
                    Ok(json!({ "ok": true }))
                }
                "TsEndpointExists" => {
                    let m = str_field(&params, "method");
                    let p = str_field(&params, "path");
                    Ok(json!({ "exists": self.ts.dynamic_routes.exists(&m, &p, false) }))
                }
                "TsEndpointExistsPublic" => {
                    let m = str_field(&params, "method");
                    let p = str_field(&params, "path");
                    Ok(json!({ "exists": self.ts.dynamic_routes.exists(&m, &p, true) }))
                }

                // ---- Eventing Hooks ----
                "TsEventHookRegister" => {
                    let et = str_field(&params, "event_type");
                    let name = str_field(&params, "name");
                    let phase = params.get("phase").and_then(|v| v.as_i64()).unwrap_or(1) as i32;
                    let prio = params.get("priority").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
                    let id = self.ts.events.register(et, name, phase, prio);
                    Ok(json!({ "hook_id": id }))
                }
                "TsEventHookUnregisterByName" => {
                    let name = str_field(&params, "name");
                    let count = self.ts.events.unregister_by_name(&name);
                    Ok(json!({ "removed": count }))
                }

                // ---- Tunnel & Terminal Control ----
                "TsTunnelList" => {
                    let list = self.ts.tunnels.list_tunnels();
                    let encoded = serde_json::to_string(&list).unwrap_or_else(|_| "[]".into());
                    Ok(json!({ "data": encoded }))
                }
                "TsTunnelCreateSocks4" => {
                    let agent_id = str_field(&params, "agent_id");
                    let info = str_field(&params, "info");
                    let lhost = str_field(&params, "lhost");
                    let lport = params.get("lport").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
                    let tid = self
                        .ts
                        .tunnel_create(&agent_id, TUNNEL_TYPE_SOCKS4, &info, &lhost, lport, "", "", 0, "", "")
                        .map_err(|e| (-32000, e))?;
                    Ok(json!({ "tunnel_id": tid }))
                }
                "TsTunnelCreateSocks5" => {
                    let agent_id = str_field(&params, "agent_id");
                    let info = str_field(&params, "info");
                    let lhost = str_field(&params, "lhost");
                    let lport = params.get("lport").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
                    let use_auth = params.get("use_auth").and_then(|v| v.as_bool()).unwrap_or(false);
                    let username = str_field(&params, "username");
                    let password = str_field(&params, "password");
                    let ttype = if use_auth { TUNNEL_TYPE_SOCKS5_AUTH } else { TUNNEL_TYPE_SOCKS5 };
                    let tid = self
                        .ts
                        .tunnel_create(&agent_id, ttype, &info, &lhost, lport, "", "", 0, &username, &password)
                        .map_err(|e| (-32000, e))?;
                    Ok(json!({ "tunnel_id": tid }))
                }
                "TsTunnelCreateLportfwd" => {
                    let agent_id = str_field(&params, "agent_id");
                    let info = str_field(&params, "info");
                    let lhost = str_field(&params, "lhost");
                    let lport = params.get("lport").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
                    let thost = str_field(&params, "thost");
                    let tport = params.get("tport").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
                    let tid = self
                        .ts
                        .tunnel_create(&agent_id, TUNNEL_TYPE_LOCAL_PORT, &info, &lhost, lport, "", &thost, tport, "", "")
                        .map_err(|e| (-32000, e))?;
                    Ok(json!({ "tunnel_id": tid }))
                }
                "TsTunnelCreateRportfwd" => {
                    let agent_id = str_field(&params, "agent_id");
                    let info = str_field(&params, "info");
                    let lport = params.get("lport").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
                    let thost = str_field(&params, "thost");
                    let tport = params.get("tport").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
                    let tid = self
                        .ts
                        .tunnel_create(&agent_id, TUNNEL_TYPE_REVERSE, &info, "", lport, "", &thost, tport, "", "")
                        .map_err(|e| (-32000, e))?;
                    Ok(json!({ "tunnel_id": tid }))
                }
                "TsTunnelStart" => {
                    let tid = str_field(&params, "tunnel_id");
                    let task_id = self.ts.tunnel_start(&tid).await.map_err(|e| (-32000, e))?;
                    Ok(json!({ "task_id": task_id }))
                }
                "TsTunnelStop" => {
                    let tid = str_field(&params, "tunnel_id");
                    self.ts.tunnel_stop(&tid).await.map_err(|e| (-32000, e))?;
                    Ok(json!({ "ok": true }))
                }
                "TsTunnelUpdateRportfwd" => {
                    let tid_num = params.get("tunnel_id").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                    let result = params.get("result").and_then(|v| v.as_bool()).unwrap_or(false);
                    let tid = format!("{:08x}", tid_num);
                    if let Some(entry) = self.ts.tunnels.tunnels.get(&tid) {
                        let data = entry.data.read().clone();
                        let task_id = entry.task_id.read().clone();
                        if !result {
                            self.ts.tunnels.remove_tunnel(&tid);
                        } else {
                            let pkt = create_sp_tunnel_create(&data);
                            self.ts.broker.publish_all(&pkt, SYNC_CATEGORY_TUNNELS, MsgKind::Event);
                        }
                        Ok(json!({ "task_id": task_id, "message": if result { "Reverse port forward started" } else { "Reverse port forward failed" } }))
                    } else {
                        Err((-32004, format!("tunnel {} not found", tid)))
                    }
                }
                "TsTunnelStopSocks" | "TsTunnelStopLportfwd" | "TsTunnelStopRportfwd" => {
                    let agent_id = str_field(&params, "agent_id");
                    let port = params.get("port").and_then(|v| v.as_i64()).unwrap_or(0).to_string();
                    let matches: Vec<String> = self
                        .ts
                        .tunnels
                        .tunnels
                        .iter()
                        .filter(|e| {
                            let d = e.value().data.read();
                            d.agent_id == agent_id && d.port == port
                        })
                        .map(|e| e.key().clone())
                        .collect();
                    for tid in matches {
                        let _ = self.ts.tunnel_stop(&tid).await;
                    }
                    Ok(json!({ "ok": true }))
                }
                "TsTunnelChannelExists" => {
                    let cid = params.get("channel_id").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                    Ok(json!({ "exists": self.ts.tunnels.channel_exists(cid) }))
                }
                "TsTunnelPause" => {
                    let cid = params.get("channel_id").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                    self.ts.tunnels.on_sidecar_tunnel_frame(
                        self.ts.sidecar.load_full(),
                        cid,
                        adaptix_ipc::STREAM_OP_PAUSE,
                        Bytes::new(),
                    );
                    Ok(json!({ "ok": true }))
                }
                "TsTunnelResume" => {
                    let cid = params.get("channel_id").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                    self.ts.tunnels.on_sidecar_tunnel_frame(
                        self.ts.sidecar.load_full(),
                        cid,
                        adaptix_ipc::STREAM_OP_RESUME,
                        Bytes::new(),
                    );
                    Ok(json!({ "ok": true }))
                }
                "TsTunnelConnectionResume" => {
                    let cid = params.get("channel_id").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                    let io_direct = params.get("io_direct").and_then(|v| v.as_bool()).unwrap_or(false);
                    self.ts.tunnel_resume_channel(cid, io_direct);
                    Ok(json!({ "ok": true }))
                }
                "TsTunnelConnectionAccept" => {
                    let tid = params.get("tunnel_id").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                    let cid = params.get("channel_id").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                    self.ts.tunnel_accept_reverse(tid, cid, false);
                    Ok(json!({ "ok": true }))
                }
                "TsTunnelConnectionAcceptDirect" => {
                    let tid = params.get("tunnel_id").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                    let cid = params.get("channel_id").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                    self.ts.tunnel_accept_reverse(tid, cid, true);
                    Ok(json!({ "ok": true }))
                }
                "TsTunnelConnectionHalt" => {
                    let cid = params.get("channel_id").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                    let code = params.get("error_code").and_then(|v| v.as_u64()).unwrap_or(5) as u8;
                    self.ts.tunnel_halt_channel(cid, code);
                    Ok(json!({ "ok": true }))
                }
                "TsTunnelConnectionClose" => {
                    let cid = params.get("channel_id").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                    self.ts.tunnels.on_sidecar_tunnel_frame(
                        self.ts.sidecar.load_full(),
                        cid,
                        adaptix_ipc::STREAM_OP_CLOSE,
                        Bytes::new(),
                    );
                    Ok(json!({ "ok": true }))
                }
                "TsTerminalConnExists" => {
                    let tid = str_field(&params, "terminal_id");
                    Ok(json!({ "exists": self.ts.tunnels.terminals.contains_key(&tid) }))
                }
                "TsTerminalConnResume" => {
                    let tid = str_field(&params, "terminal_id");
                    let io_direct = params.get("io_direct").and_then(|v| v.as_bool()).unwrap_or(false);
                    self.ts.tunnels.mark_terminal_resumed(&tid, io_direct);
                    Ok(json!({ "ok": true }))
                }
                "TsTerminalConnClose" | "TsAgentTerminalCloseChannel" => {
                    let tid = str_field(&params, "terminal_id");
                    self.ts.tunnels.on_sidecar_terminal_frame(
                        &tid,
                        adaptix_ipc::STREAM_OP_CLOSE,
                        Bytes::new(),
                    );
                    Ok(json!({ "ok": true }))
                }

                other => {
                    warn!("unhandled Sidecar -> Core RPC method: {}", other);
                    Err((-32601, format!("unknown method: {}", other)))
                }
            }
        })
    }

    fn handle_tunnel_frame(&self, channel_id: u32, op: u32, payload: Bytes) {
        self.ts
            .tunnels
            .on_sidecar_tunnel_frame(self.ts.sidecar.load_full(), channel_id, op, payload);
    }

    fn handle_terminal_frame(&self, terminal_id: String, op: u32, payload: Bytes) {
        self.ts
            .tunnels
            .on_sidecar_terminal_frame(&terminal_id, op, payload);
    }
}

impl SidecarRpcHandler {
    fn handle_gui_browser_callback(&self, method: &str, params: &Value) {
        let task: TaskData =
            serde_json::from_value(params.get("task_data").cloned().unwrap_or(Value::Null))
                .unwrap_or_default();
        let now = Utc::now().timestamp();
        match method {
            "TsClientGuiDisksWindows" => {
                let data = serde_json::to_string(params.get("drives").unwrap_or(&Value::Null))
                    .unwrap_or_default();
                let pkt = SyncPacketBrowserDisks {
                    sp_type: TYPE_BROWSER_DISKS,
                    agent_id: task.agent_id,
                    time: now,
                    message_type: task.message_type,
                    message: task.message,
                    data,
                };
                self.ts.broker.publish_all(&pkt, "misc", MsgKind::Event);
            }
            "TsClientGuiFilesStatus" => {
                let pkt = SyncPacketBrowserFilesStatus {
                    sp_type: TYPE_BROWSER_FILES_STATUS,
                    agent_id: task.agent_id,
                    time: now,
                    message_type: task.message_type,
                    message: task.message,
                };
                self.ts.broker.publish_all(&pkt, "misc", MsgKind::Event);
            }
            "TsClientGuiFilesWindows" | "TsClientGuiFilesUnix" => {
                let path = str_field(params, "path");
                let data = serde_json::to_string(params.get("files").unwrap_or(&Value::Null))
                    .unwrap_or_default();
                let pkt = SyncPacketBrowserFiles {
                    sp_type: TYPE_BROWSER_FILES,
                    agent_id: task.agent_id,
                    time: now,
                    message_type: task.message_type,
                    message: task.message,
                    path,
                    data,
                };
                self.ts.broker.publish_all(&pkt, "misc", MsgKind::Event);
            }
            "TsClientGuiProcessWindows" | "TsClientGuiProcessUnix" => {
                let data = serde_json::to_string(params.get("process").unwrap_or(&Value::Null))
                    .unwrap_or_default();
                let pkt = SyncPacketBrowserProcess {
                    sp_type: TYPE_BROWSER_PROCESS,
                    agent_id: task.agent_id,
                    time: now,
                    message_type: task.message_type,
                    message: task.message,
                    data,
                };
                self.ts.broker.publish_all(&pkt, "misc", MsgKind::Event);
            }
            _ => {}
        }
    }
}

fn str_field(v: &Value, key: &str) -> String {
    v.get(key)
        .and_then(|x| x.as_str())
        .unwrap_or_default()
        .to_string()
}

fn sanitize_filename(name: &str) -> String {
    let base = std::path::Path::new(name)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file.bin");
    base.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect()
}
