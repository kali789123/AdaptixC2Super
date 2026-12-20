use crate::broker::MsgKind;
use crate::teamserver::Teamserver;
use adaptix_axscript::AgentContextInfo;
use adaptix_protocol::*;
use adaptix_utils::krypt::rand_hex;
use chrono::Utc;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;

pub struct PendingConnectEntry {
    pub count: usize,
    pub done: Arc<Notify>,
}

pub fn get_local_interfaces() -> Vec<String> {
    let mut addrs = Vec::new();
    if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("8.8.8.8:80").is_ok() {
            if let Ok(local) = sock.local_addr() {
                addrs.push(local.ip().to_string());
            }
        }
    }
    if !addrs.contains(&"127.0.0.1".to_string()) {
        addrs.push("127.0.0.1".to_string());
    }
    addrs
}

impl Teamserver {
    // ---- Pending connect race barrier (mirrors connector/tc_client.go) ----

    pub fn begin_pending_connect(&self, username: &str) {
        let mut map = self.pending_connects.lock();
        if let Some(entry) = map.get(username) {
            entry.lock().count += 1;
        } else {
            map.insert(
                username.to_string(),
                Arc::new(parking_lot::Mutex::new(PendingConnectEntry {
                    count: 1,
                    done: Arc::new(Notify::new()),
                })),
            );
        }
    }

    pub fn end_pending_connect(&self, username: &str) {
        let mut map = self.pending_connects.lock();
        if let Some(entry_arc) = map.get(username).cloned() {
            let mut entry = entry_arc.lock();
            entry.count = entry.count.saturating_sub(1);
            if entry.count == 0 {
                entry.done.notify_waiters();
                map.remove(username);
            }
        }
    }

    pub async fn wait_pending_connect(&self, username: &str) {
        let done = {
            let map = self.pending_connects.lock();
            map.get(username).map(|arc| arc.lock().done.clone())
        };
        if let Some(notify) = done {
            let _ = tokio::time::timeout(Duration::from_secs(5), notify.notified()).await;
        }
    }

    // ---- Agent operations ----

    pub fn agent_context(&self, agent_id: &str) -> Result<AgentContextInfo, String> {
        let agent = self
            .agents
            .get(agent_id)
            .ok_or_else(|| format!("agent not found: {}", agent_id))?;
        let ad = agent.snapshot();
        let listener_reg_name = self
            .listeners
            .get(&ad.listener)
            .map(|l| l.reg_name.clone())
            .unwrap_or_default();
        Ok(AgentContextInfo {
            agent_name: ad.name,
            listener_reg_name,
            os: ad.os,
        })
    }

    pub fn agent_remove(&self, agent_id: &str) -> Result<(), String> {
        if self.agents.remove(agent_id).is_none() {
            return Err(format!("agent '{}' does not exist", agent_id));
        }
        let _ = self.db.agent_delete(agent_id);
        let _ = self.db.console_delete_for_agent(agent_id);
        let pkt = SyncPacketAgentRemove {
            sp_type: TYPE_AGENT_REMOVE,
            agent_id: agent_id.to_string(),
        };
        self.broker
            .publish_all(&pkt, SYNC_CATEGORY_AGENTS, MsgKind::Event);
        Ok(())
    }

    pub fn agent_console_remove(&self, agent_id: &str) -> Result<(), String> {
        if !self.agents.contains_key(agent_id) {
            return Err(format!("agent '{}' does not exist", agent_id));
        }
        self.db
            .console_delete_for_agent(agent_id)
            .map_err(|e| e.to_string())
    }

    pub fn agent_set_tag(&self, agent_ids: &[String], tag: &str) -> Result<(), String> {
        for id in agent_ids {
            if let Some(agent) = self.agents.get(id) {
                let snap = {
                    let mut d = agent.data.write();
                    d.tags = tag.to_string();
                    d.clone()
                };
                let _ = self.db.agent_upsert(&snap);
                let pkt = create_sp_agent_update(&snap);
                self.broker
                    .publish_all(&pkt, SYNC_CATEGORY_AGENTS, MsgKind::Event);
            }
        }
        Ok(())
    }

    pub fn agent_set_mark(&self, agent_ids: &[String], mark: &str) -> Result<(), String> {
        for id in agent_ids {
            if let Some(agent) = self.agents.get(id) {
                let snap = {
                    let mut d = agent.data.write();
                    d.mark = mark.to_string();
                    d.clone()
                };
                agent
                    .active
                    .store(mark != "Terminated" && mark != "Inactive", std::sync::atomic::Ordering::SeqCst);
                let _ = self.db.agent_upsert(&snap);
                let pkt = create_sp_agent_update(&snap);
                self.broker
                    .publish_all(&pkt, SYNC_CATEGORY_AGENTS, MsgKind::Event);
            }
        }
        Ok(())
    }

    pub fn agent_set_color(
        &self,
        agent_ids: &[String],
        bg: &str,
        fg: &str,
        reset: bool,
    ) -> Result<(), String> {
        let color = if reset {
            String::new()
        } else {
            format!("{}-{}", bg, fg)
        };
        for id in agent_ids {
            if let Some(agent) = self.agents.get(id) {
                let snap = {
                    let mut d = agent.data.write();
                    d.color = color.clone();
                    d.clone()
                };
                let _ = self.db.agent_upsert(&snap);
                let pkt = create_sp_agent_update(&snap);
                self.broker
                    .publish_all(&pkt, SYNC_CATEGORY_AGENTS, MsgKind::Event);
            }
        }
        Ok(())
    }

    pub fn agent_update_data_partial(&self, agent_id: &str, patch: Value) -> Result<(), String> {
        let Some(agent) = self.agents.get(agent_id) else {
            return Err(format!("agent '{}' does not exist", agent_id));
        };
        let snap = {
            let mut d = agent.data.write();
            if let Some(obj) = patch.as_object() {
                if let Some(v) = obj.get("internal_ip").and_then(|x| x.as_str()) {
                    d.internal_ip = v.to_string();
                }
                if let Some(v) = obj.get("external_ip").and_then(|x| x.as_str()) {
                    d.external_ip = v.to_string();
                }
                if let Some(v) = obj.get("gmt_offset").and_then(|x| x.as_i64()) {
                    d.gmt_offset = v as i32;
                }
                if let Some(v) = obj.get("acp").and_then(|x| x.as_i64()) {
                    d.acp = v as i32;
                }
                if let Some(v) = obj.get("oemcp").and_then(|x| x.as_i64()) {
                    d.oem_cp = v as i32;
                }
                if let Some(v) = obj.get("pid").and_then(|x| x.as_str()) {
                    d.pid = v.to_string();
                }
                if let Some(v) = obj.get("tid").and_then(|x| x.as_str()) {
                    d.tid = v.to_string();
                }
                if let Some(v) = obj.get("arch").and_then(|x| x.as_str()) {
                    d.arch = v.to_string();
                }
                if let Some(v) = obj.get("elevated").and_then(|x| x.as_bool()) {
                    d.elevated = v;
                }
                if let Some(v) = obj.get("process").and_then(|x| x.as_str()) {
                    d.process = v.to_string();
                }
                if let Some(v) = obj.get("os").and_then(|x| x.as_i64()) {
                    d.os = v as i32;
                }
                if let Some(v) = obj.get("os_desc").and_then(|x| x.as_str()) {
                    d.os_desc = v.to_string();
                }
                if let Some(v) = obj.get("domain").and_then(|x| x.as_str()) {
                    d.domain = v.to_string();
                }
                if let Some(v) = obj.get("computer").and_then(|x| x.as_str()) {
                    d.computer = v.to_string();
                }
                if let Some(v) = obj.get("username").and_then(|x| x.as_str()) {
                    d.username = v.to_string();
                }
                if let Some(v) = obj.get("impersonated").and_then(|x| x.as_str()) {
                    d.impersonated = v.to_string();
                }
                if let Some(v) = obj.get("tags").and_then(|x| x.as_str()) {
                    d.tags = v.to_string();
                }
                if let Some(v) = obj.get("mark").and_then(|x| x.as_str()) {
                    d.mark = v.to_string();
                }
                if let Some(v) = obj.get("color").and_then(|x| x.as_str()) {
                    d.color = v.to_string();
                }
            }
            d.clone()
        };
        let _ = self.db.agent_upsert(&snap);
        let pkt = create_sp_agent_update(&snap);
        self.broker
            .publish_all(&pkt, SYNC_CATEGORY_AGENTS, MsgKind::Event);
        Ok(())
    }

    pub fn agent_console_error_command(
        &self,
        agent_id: &str,
        client: &str,
        cmdline: &str,
        message: &str,
        hook_id: &str,
        handler_id: &str,
    ) {
        let pkt = SyncPacketAgentErrorCommand {
            sp_type: TYPE_AGENT_CONSOLE_ERROR,
            agent_id: agent_id.to_string(),
            cmdline: cmdline.to_string(),
            message: message.to_string(),
            hook_id: hook_id.to_string(),
            handler_id: handler_id.to_string(),
        };
        if client.is_empty() {
            self.broker
                .publish_all(&pkt, SYNC_CATEGORY_CONSOLE_HISTORY, MsgKind::Event);
        } else {
            self.broker.send_direct_json(client, &pkt);
        }
    }

    pub fn agent_console_local_command(
        &self,
        agent_id: &str,
        client: &str,
        cmdline: &str,
        message: &str,
        clear_text: &str,
    ) {
        let pkt = SyncPacketAgentLocalCommand {
            time: Utc::now().timestamp(),
            sp_type: TYPE_AGENT_CONSOLE_LOCAL,
            agent_id: agent_id.to_string(),
            cmdline: cmdline.to_string(),
            message: message.to_string(),
            text: clear_text.to_string(),
        };
        if client.is_empty() {
            self.broker
                .publish_all(&pkt, SYNC_CATEGORY_CONSOLE_HISTORY, MsgKind::Event);
        } else {
            self.broker.send_direct_json(client, &pkt);
        }
    }

    // ---- Task operations ----

    pub fn task_cancel(&self, agent_id: &str, task_id: &str) -> Result<(), String> {
        let agent = self
            .agents
            .get(agent_id)
            .ok_or_else(|| format!("agent '{}' does not exist", agent_id))?;

        let mut removed_from_queue = false;
        {
            let mut q = agent.hosted_tasks.lock();
            if let Some(pos) = q.iter().position(|t| t.task_id == task_id) {
                q.remove(pos);
                removed_from_queue = true;
            }
        }
        if removed_from_queue {
            let pkt = SyncPacketAgentTaskRemove {
                sp_type: TYPE_AGENT_TASK_REMOVE,
                task_id: task_id.to_string(),
            };
            self.broker
                .publish_all(&pkt, SYNC_CATEGORY_TASKS_HISTORY, MsgKind::Event);
            let _ = self.db.task_delete(task_id);
            return Ok(());
        }

        if let Some((_, mut running)) = agent.running_tasks.remove(task_id) {
            running.completed = true;
            running.finish_date = Utc::now().timestamp();
            running.message_type = MESSAGE_INFO;
            running.message = "Task canceled".into();
            let _ = self.db.task_update(&running);
            let pkt = create_sp_agent_task_update(&running);
            self.broker
                .publish_all(&pkt, SYNC_CATEGORY_TASKS_HISTORY, MsgKind::Event);
            return Ok(());
        }
        Err(format!("task '{}' not found or already completed", task_id))
    }

    pub fn task_delete(&self, agent_id: &str, task_id: &str) -> Result<(), String> {
        if let Some(agent) = self.agents.get(agent_id) {
            agent.hosted_tasks.lock().retain(|t| t.task_id != task_id);
            agent.running_tasks.remove(task_id);
        }
        let _ = self.db.task_delete(task_id);
        let pkt = SyncPacketAgentTaskRemove {
            sp_type: TYPE_AGENT_TASK_REMOVE,
            task_id: task_id.to_string(),
        };
        self.broker
            .publish_all(&pkt, SYNC_CATEGORY_TASKS_HISTORY, MsgKind::Event);
        Ok(())
    }

    pub async fn task_post_hook(&self, mut hook_data: TaskData, job_index: i32) -> Result<(), String> {
        if !hook_data.hook_id.is_empty() && self.axscript_is_server_hook(&hook_data.hook_id) {
            let data = json!({
                "agent": hook_data.agent_id,
                "task_id": hook_data.task_id,
                "message": hook_data.message,
                "text": hook_data.clear_text,
                "type": hook_data.message_type,
                "completed": hook_data.completed,
            });
            if let Ok(updated) = self.axscript_exec_post_hook(&hook_data.hook_id, data).await {
                if let Some(m) = updated.get("message").and_then(|v| v.as_str()) {
                    hook_data.message = m.to_string();
                }
                if let Some(t) = updated.get("text").and_then(|v| v.as_str()) {
                    hook_data.clear_text = t.to_string();
                }
                if let Some(mt) = updated.get("type").and_then(|v| v.as_i64()) {
                    hook_data.message_type = mt as i32;
                }
            }
            if hook_data.completed {
                self.axscript_remove_post_hook(&hook_data.hook_id);
            }
        }
        if !hook_data.handler_id.is_empty() && self.axscript_is_server_hook(&hook_data.handler_id) {
            let data = json!({
                "agent": hook_data.agent_id,
                "task_id": hook_data.task_id,
                "message": hook_data.message,
                "text": hook_data.clear_text,
                "type": hook_data.message_type,
                "completed": hook_data.completed,
            });
            let _ = self.axscript_exec_handler(&hook_data.handler_id, data).await;
            if hook_data.completed {
                self.axscript_remove_handler(&hook_data.handler_id);
            }
        }

        let pkt = SyncPacketAgentTaskHook {
            sp_type: TYPE_AGENT_TASK_HOOK,
            agent_id: hook_data.agent_id.clone(),
            task_id: hook_data.task_id.clone(),
            hook_id: hook_data.hook_id.clone(),
            job_index,
            message_type: hook_data.message_type,
            message: hook_data.message.clone(),
            text: hook_data.clear_text.clone(),
            completed: hook_data.completed,
        };
        self.broker
            .publish_all(&pkt, SYNC_CATEGORY_TASKS_HISTORY, MsgKind::Event);
        Ok(())
    }

    pub fn task_save(&self, mut task: TaskData) -> Result<(), String> {
        let agent = self
            .agents
            .get(&task.agent_id)
            .ok_or_else(|| format!("agent '{}' does not exist", task.agent_id))?;
        let ad = agent.snapshot();
        if task.task_id.is_empty() {
            task.task_id = rand_hex(4);
        }
        task.user = ad.username;
        task.computer = ad.computer;
        task.start_date = Utc::now().timestamp();
        task.finish_date = task.start_date;
        task.completed = true;
        task.sync = true;
        self.db.task_insert(&task).map_err(|e| e.to_string())?;
        let pkt = create_sp_agent_task_sync(&task);
        self.broker
            .publish_all(&pkt, SYNC_CATEGORY_TASKS_HISTORY, MsgKind::Event);
        Ok(())
    }

    pub fn task_list_completed(
        &self,
        agent_id: &str,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<TaskData>, String> {
        self.db
            .task_completed_for_agent(agent_id, limit, offset)
            .map_err(|e| e.to_string())
    }

    // ---- Downloads & Temp Uploads ----

    pub fn download_list_json(&self) -> Result<String, String> {
        let list = self.db.download_all().map_err(|e| e.to_string())?;
        serde_json::to_string(&list).map_err(|e| e.to_string())
    }

    pub fn download_get_filepath(&self, file_id: &str) -> Result<PathBuf, String> {
        if let Some(d) = self.downloads.get(file_id) {
            return Ok(PathBuf::from(&d.local_path));
        }
        if let Ok(Some(d)) = self.db.download_get(file_id) {
            return Ok(PathBuf::from(&d.local_path));
        }
        Err(format!("download '{}' not found", file_id))
    }

    pub fn download_sync(&self, file_id: &str) -> Result<(String, Vec<u8>), String> {
        let path = self.download_get_filepath(file_id)?;
        let content = std::fs::read(&path).map_err(|e| format!("read file failed: {}", e))?;
        let filename = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("download.bin")
            .to_string();
        Ok((filename, content))
    }

    pub fn download_delete(&self, file_ids: &[String]) -> Result<(), String> {
        for fid in file_ids {
            if let Ok(path) = self.download_get_filepath(fid) {
                let _ = std::fs::remove_file(path);
            }
            self.downloads.remove(fid);
            let _ = self.db.download_delete(fid);
        }
        if !file_ids.is_empty() {
            let pkt = SyncPacketDownloadDelete {
                sp_type: TYPE_DOWNLOAD_DELETE,
                file_id: file_ids.to_vec(),
            };
            self.broker
                .publish_all(&pkt, SYNC_CATEGORY_DOWNLOADS_REALTIME, MsgKind::Event);
        }
        Ok(())
    }

    pub fn upload_get_filepath(&self, file_id: &str) -> Result<PathBuf, String> {
        if let Some(p) = self.tmp_uploads.get(file_id) {
            return Ok(p.clone());
        }
        let upload_dir = self.data_dir.join("tmp_uploads");
        let _ = std::fs::create_dir_all(&upload_dir);
        let safe_id: String = file_id
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
            .collect();
        let path = upload_dir.join(format!("{}.tmp", safe_id));
        self.tmp_uploads.insert(file_id.to_string(), path.clone());
        Ok(path)
    }

    pub fn upload_get_content(&self, file_id: &str) -> Result<Vec<u8>, String> {
        let path = self
            .tmp_uploads
            .get(file_id)
            .map(|p| p.clone())
            .unwrap_or_else(|| self.data_dir.join("tmp_uploads").join(format!("{}.tmp", file_id)));
        std::fs::read(&path).map_err(|e| format!("failed to read upload '{}': {}", file_id, e))
    }

    // ---- Screenshots ----

    pub fn screenshot_list_json(&self) -> Result<String, String> {
        let list = self.db.screenshot_all().map_err(|e| e.to_string())?;
        serde_json::to_string(&list).map_err(|e| e.to_string())
    }

    pub fn screenshot_get_image(&self, screen_id: &str) -> Result<Vec<u8>, String> {
        let s = self
            .db
            .screenshot_get(screen_id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("screenshot '{}' not found", screen_id))?;
        std::fs::read(&s.local_path).map_err(|e| format!("read screenshot failed: {}", e))
    }

    pub fn screenshot_note(&self, screen_id: &str, note: &str) -> Result<(), String> {
        self.db
            .screenshot_update_note(screen_id, note)
            .map_err(|e| e.to_string())?;
        let pkt = SyncPacketScreenshotUpdate {
            sp_type: TYPE_SCREEN_UPDATE,
            screen_id: screen_id.to_string(),
            note: note.to_string(),
        };
        self.broker
            .publish_all(&pkt, SYNC_CATEGORY_SCREENSHOT_REALTIME, MsgKind::Event);
        Ok(())
    }

    pub fn screenshot_delete(&self, screen_id: &str) -> Result<(), String> {
        if let Ok(Some(s)) = self.db.screenshot_get(screen_id) {
            let _ = std::fs::remove_file(s.local_path);
        }
        self.db
            .screenshot_delete(screen_id)
            .map_err(|e| e.to_string())?;
        let pkt = SyncPacketScreenshotDelete {
            sp_type: TYPE_SCREEN_DELETE,
            screen_id: screen_id.to_string(),
        };
        self.broker
            .publish_all(&pkt, SYNC_CATEGORY_SCREENSHOT_REALTIME, MsgKind::Event);
        Ok(())
    }

    // ---- Credentials & Targets ----

    pub fn creds_list_json(&self) -> Result<String, String> {
        let list = self.db.cred_all().map_err(|e| e.to_string())?;
        serde_json::to_string(&list).map_err(|e| e.to_string())
    }

    pub fn creds_add(&self, raw_creds: Vec<Value>) -> Result<(), String> {
        let mut added = Vec::new();
        let now = Utc::now().timestamp();
        for item in raw_creds {
            let c = CredsData {
                cred_id: str_opt(&item, "cred_id").unwrap_or_else(|| rand_hex(4)),
                username: str_any(&item, &["username", "c_username"]),
                password: str_any(&item, &["password", "c_password"]),
                realm: str_any(&item, &["realm", "c_realm"]),
                cred_type: str_any(&item, &["type", "c_type"]),
                tag: str_any(&item, &["tag", "c_tag"]),
                date: item.get("date").and_then(|v| v.as_i64()).unwrap_or(now),
                storage: str_any(&item, &["storage", "c_storage"]),
                agent_id: str_any(&item, &["agent_id", "c_agent_id"]),
                host: str_any(&item, &["host", "c_host"]),
            };
            self.db.cred_insert(&c).map_err(|e| e.to_string())?;
            added.push(c);
        }
        if !added.is_empty() {
            let pkt = SyncPacketCredentialsAdd {
                sp_type: TYPE_CREDS_CREATE,
                creds: added,
            };
            self.broker
                .publish_all(&pkt, SYNC_CATEGORY_CREDENTIALS_REALTIME, MsgKind::Event);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn creds_edit(
        &self,
        cred_id: &str,
        username: &str,
        password: &str,
        realm: &str,
        cred_type: &str,
        tag: &str,
        storage: &str,
        host: &str,
    ) -> Result<(), String> {
        let c = CredsData {
            cred_id: cred_id.to_string(),
            username: username.to_string(),
            password: password.to_string(),
            realm: realm.to_string(),
            cred_type: cred_type.to_string(),
            tag: tag.to_string(),
            date: Utc::now().timestamp(),
            storage: storage.to_string(),
            agent_id: String::new(),
            host: host.to_string(),
        };
        self.db.cred_update(&c).map_err(|e| e.to_string())?;
        let pkt = SyncPacketCredentialsUpdate {
            sp_type: TYPE_CREDS_EDIT,
            cred_id: c.cred_id,
            username: c.username,
            password: c.password,
            realm: c.realm,
            cred_type: c.cred_type,
            tag: c.tag,
            storage: c.storage,
            host: c.host,
        };
        self.broker
            .publish_all(&pkt, SYNC_CATEGORY_CREDENTIALS_REALTIME, MsgKind::Event);
        Ok(())
    }

    pub fn creds_delete(&self, ids: &[String]) -> Result<(), String> {
        for id in ids {
            self.db.cred_delete(id).map_err(|e| e.to_string())?;
        }
        let pkt = SyncPacketCredentialsDelete {
            sp_type: TYPE_CREDS_DELETE,
            creds_id: ids.to_vec(),
        };
        self.broker
            .publish_all(&pkt, SYNC_CATEGORY_CREDENTIALS_REALTIME, MsgKind::Event);
        Ok(())
    }

    pub fn creds_set_tag(&self, ids: &[String], tag: &str) -> Result<(), String> {
        for id in ids {
            self.db.cred_set_tag(id, tag).map_err(|e| e.to_string())?;
        }
        let pkt = SyncPacketCredentialsTag {
            sp_type: TYPE_CREDS_SET_TAG,
            creds_id: ids.to_vec(),
            tag: tag.to_string(),
        };
        self.broker
            .publish_all(&pkt, SYNC_CATEGORY_CREDENTIALS_REALTIME, MsgKind::Event);
        Ok(())
    }

    pub fn targets_list_json(&self) -> Result<String, String> {
        let list = self.db.target_all().map_err(|e| e.to_string())?;
        serde_json::to_string(&list).map_err(|e| e.to_string())
    }

    pub fn targets_add(&self, raw_targets: Vec<Value>) -> Result<(), String> {
        let mut added = Vec::new();
        let now = Utc::now().timestamp();
        for item in raw_targets {
            let t = TargetData {
                target_id: str_opt(&item, "target_id").unwrap_or_else(|| rand_hex(4)),
                computer: str_any(&item, &["computer", "t_computer"]),
                domain: str_any(&item, &["domain", "t_domain"]),
                address: str_any(&item, &["address", "t_address"]),
                os: item
                    .get("os")
                    .or_else(|| item.get("t_os"))
                    .and_then(|v| v.as_i64())
                    .unwrap_or(0) as i32,
                os_desk: str_any(&item, &["os_desk", "t_os_desk"]),
                tag: str_any(&item, &["tag", "t_tag"]),
                info: str_any(&item, &["info", "t_info"]),
                date: item.get("date").and_then(|v| v.as_i64()).unwrap_or(now),
                alive: item
                    .get("alive")
                    .or_else(|| item.get("t_alive"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true),
                agents: Vec::new(),
            };
            self.db.target_insert(&t).map_err(|e| e.to_string())?;
            added.push(t);
        }
        if !added.is_empty() {
            let pkt = SyncPacketTargetsAdd {
                sp_type: TYPE_TARGETS_CREATE,
                targets: added,
            };
            self.broker
                .publish_all(&pkt, SYNC_CATEGORY_TARGETS_REALTIME, MsgKind::Event);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn targets_edit(
        &self,
        target_id: &str,
        computer: &str,
        domain: &str,
        address: &str,
        os: i32,
        os_desk: &str,
        tag: &str,
        info: &str,
        alive: bool,
    ) -> Result<(), String> {
        let t = TargetData {
            target_id: target_id.to_string(),
            computer: computer.to_string(),
            domain: domain.to_string(),
            address: address.to_string(),
            os,
            os_desk: os_desk.to_string(),
            tag: tag.to_string(),
            info: info.to_string(),
            date: Utc::now().timestamp(),
            alive,
            agents: Vec::new(),
        };
        self.db.target_update(&t).map_err(|e| e.to_string())?;
        let pkt = SyncPacketTargetUpdate {
            sp_type: TYPE_TARGETS_EDIT,
            target: t,
        };
        self.broker
            .publish_all(&pkt, SYNC_CATEGORY_TARGETS_REALTIME, MsgKind::Event);
        Ok(())
    }

    pub fn targets_delete(&self, ids: &[String]) -> Result<(), String> {
        for id in ids {
            self.db.target_delete(id).map_err(|e| e.to_string())?;
        }
        let pkt = SyncPacketTargetDelete {
            sp_type: TYPE_TARGETS_DELETE,
            targets_id: ids.to_vec(),
        };
        self.broker
            .publish_all(&pkt, SYNC_CATEGORY_TARGETS_REALTIME, MsgKind::Event);
        Ok(())
    }

    pub fn targets_set_tag(&self, ids: &[String], tag: &str) -> Result<(), String> {
        for id in ids {
            self.db.target_set_tag(id, tag).map_err(|e| e.to_string())?;
        }
        let pkt = SyncPacketTargetTag {
            sp_type: TYPE_TARGETS_SET_TAG,
            targets_id: ids.to_vec(),
            tag: tag.to_string(),
        };
        self.broker
            .publish_all(&pkt, SYNC_CATEGORY_TARGETS_REALTIME, MsgKind::Event);
        Ok(())
    }

    // ---- Services & Listener internal ----

    pub fn service_list(&self) -> Vec<String> {
        self.service_configs
            .iter()
            .map(|e| e.key().clone())
            .collect()
    }

    pub async fn service_call(
        &self,
        service: &str,
        operator: &str,
        command: &str,
        args: &str,
    ) -> Result<(), String> {
        let _ = self
            .call_sidecar(
                "Extender.ServiceCall",
                json!({
                    "service": service,
                    "operator": operator,
                    "function": command,
                    "args": args,
                }),
                Some(Duration::from_secs(30)),
            )
            .await?;
        Ok(())
    }

    pub async fn service_load(&self, config_path: &str) -> Result<(), String> {
        let _ = self
            .call_sidecar(
                "Extender.ServiceLoad",
                json!({ "config_path": config_path }),
                Some(Duration::from_secs(30)),
            )
            .await?;
        Ok(())
    }

    pub async fn service_unload(&self, service: &str) -> Result<(), String> {
        let _ = self
            .call_sidecar(
                "Extender.ServiceUnload",
                json!({ "service": service }),
                Some(Duration::from_secs(15)),
            )
            .await?;
        self.service_configs.remove(service);
        Ok(())
    }

    pub async fn listener_internal_handler(
        &self,
        watermark: &str,
        data: &[u8],
    ) -> Result<String, String> {
        let (lname, _) = self
            .wm_listeners
            .get(watermark)
            .map(|e| e.value().clone())
            .ok_or_else(|| format!("unknown listener watermark: {}", watermark))?;
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;
        let resp = self
            .call_sidecar(
                "Extender.ListenerInternalHandler",
                json!({
                    "listener_name": lname,
                    "data": STANDARD.encode(data),
                }),
                Some(Duration::from_secs(30)),
            )
            .await?;
        Ok(resp
            .get("result")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string())
    }
}

fn str_opt(v: &Value, key: &str) -> Option<String> {
    v.get(key)
        .and_then(|x| x.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
}

fn str_any(v: &Value, keys: &[&str]) -> String {
    for k in keys {
        if let Some(s) = v.get(*k).and_then(|x| x.as_str()) {
            return s.to_string();
        }
    }
    String::new()
}
