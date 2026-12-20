use crate::broker::{MessageBroker, MsgKind};
use crate::dynamic_routes::DynamicRouteRegistry;
use crate::eventing::EventManager;
use crate::ts_ops::{get_local_interfaces, PendingConnectEntry};
use crate::tunnel::TunnelManager;
use adaptix_axscript::ScriptManager;
use adaptix_db::{Dbms, ListenerRow};
use adaptix_ipc::{IpcError, IpcSession};
use adaptix_profile::AdaptixProfile;
use adaptix_protocol::*;
use adaptix_utils::ipdb::IpDb;
use adaptix_utils::krypt::rand_hex;
use adaptix_utils::token::{JwtManager, OtpManager};
use adaptix_utils::valid::{valid_hex8, valid_sbn_string};
use arc_swap::ArcSwapOption;
use chrono::Utc;
use dashmap::DashMap;
use parking_lot::{Mutex, RwLock};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tracing::{error, info, warn};

pub const SMALL_VERSION: &str = "v1.2-rs";
pub const MAX_CONSOLE_ENTRIES_PER_AGENT: i64 = 500;
pub const MAX_TASKS_PER_AGENT: i64 = 500;

pub struct AgentState {
    pub data: RwLock<AgentData>,
    pub active: AtomicBool,
    pub tick_dirty: AtomicBool,
    pub hosted_tasks: Mutex<VecDeque<TaskData>>,
    pub hosted_tunnel_tasks: Mutex<VecDeque<TaskData>>,
    pub hosted_tunnel_data: Mutex<VecDeque<TaskDataTunnel>>,
    pub running_tasks: DashMap<String, TaskData>,
}

impl AgentState {
    pub fn new(data: AgentData) -> Self {
        let active = data.mark != "Terminated";
        Self {
            data: RwLock::new(data),
            active: AtomicBool::new(active),
            tick_dirty: AtomicBool::new(false),
            hosted_tasks: Mutex::new(VecDeque::with_capacity(256)),
            hosted_tunnel_tasks: Mutex::new(VecDeque::with_capacity(256)),
            hosted_tunnel_data: Mutex::new(VecDeque::with_capacity(1024)),
            running_tasks: DashMap::new(),
        }
    }

    pub fn snapshot(&self) -> AgentData {
        self.data.read().clone()
    }
}

pub struct Teamserver {
    pub profile: RwLock<AdaptixProfile>,
    pub db: Dbms,
    pub jwt: JwtManager,
    pub otp: OtpManager,
    pub ipdb: IpDb,
    pub broker: MessageBroker,
    pub tunnels: TunnelManager,
    pub events: EventManager,
    pub dynamic_routes: DynamicRouteRegistry,
    pub enable_web: AtomicBool,
    pub data_dir: PathBuf,

    pub sidecar: ArcSwapOption<IpcSession>,
    pub build_semaphore: Semaphore,
    pub scripts: RwLock<Option<Arc<ScriptManager>>>,
    pub async_rt: RwLock<Option<tokio::runtime::Handle>>,
    pub pending_connects: Mutex<HashMap<String, Arc<Mutex<PendingConnectEntry>>>>,

    pub listener_configs: DashMap<String, ListenerInfo>,
    pub agent_configs: DashMap<String, AgentInfo>,
    pub service_configs: DashMap<String, ServiceInfo>,

    pub wm_agent_types: DashMap<String, String>,
    pub wm_listeners: DashMap<String, (String, String)>,

    pub agents: DashMap<String, Arc<AgentState>>,
    pub listeners: DashMap<String, ListenerData>,
    pub downloads: DashMap<String, DownloadData>,
    pub tmp_uploads: DashMap<String, PathBuf>,
    pub pivots: Mutex<Vec<PivotData>>,
    pub notifications: Mutex<Vec<SpNotification>>,
    pub build_log_channels: DashMap<String, tokio::sync::mpsc::Sender<Value>>,
}

impl Teamserver {
    pub fn new(profile: AdaptixProfile, db: Dbms, data_dir: PathBuf, ipdb_path: PathBuf) -> Arc<Self> {
        let jwt = JwtManager::new(profile.server.a_token_live, profile.server.r_token_live);
        let otp = OtpManager::new(Duration::from_secs(60), Duration::from_secs(30));
        Arc::new(Self {
            profile: RwLock::new(profile),
            db,
            jwt,
            otp,
            ipdb: IpDb::new(ipdb_path),
            broker: MessageBroker::new(),
            tunnels: TunnelManager::new(),
            events: EventManager::new(),
            dynamic_routes: DynamicRouteRegistry::new(),
            enable_web: AtomicBool::new(false),
            data_dir,
            sidecar: ArcSwapOption::empty(),
            build_semaphore: Semaphore::new(1),
            scripts: RwLock::new(None),
            async_rt: RwLock::new(tokio::runtime::Handle::try_current().ok()),
            pending_connects: Mutex::new(HashMap::new()),
            listener_configs: DashMap::new(),
            agent_configs: DashMap::new(),
            service_configs: DashMap::new(),
            wm_agent_types: DashMap::new(),
            wm_listeners: DashMap::new(),
            agents: DashMap::new(),
            listeners: DashMap::new(),
            downloads: DashMap::new(),
            tmp_uploads: DashMap::new(),
            pivots: Mutex::new(Vec::new()),
            notifications: Mutex::new(Vec::new()),
            build_log_channels: DashMap::new(),
        })
    }

    pub fn attach_sidecar(&self, session: Arc<IpcSession>) {
        self.sidecar.store(Some(session));
    }

    pub fn get_sidecar(&self) -> Result<Arc<IpcSession>, String> {
        self.sidecar
            .load_full()
            .filter(|s| s.is_alive())
            .ok_or_else(|| "go extender sidecar not connected".to_string())
    }

    pub async fn call_sidecar(
        &self,
        method: &str,
        params: Value,
        timeout: Option<Duration>,
    ) -> Result<Value, String> {
        let sc = self.get_sidecar()?;
        sc.call_raw(method, params, timeout)
            .await
            .map_err(|e: IpcError| e.to_string())
    }

    pub fn start_background_tasks(self: &Arc<Self>) {
        if let Ok(h) = tokio::runtime::Handle::try_current() {
            *self.async_rt.write() = Some(h);
        }
        let ts = Arc::clone(self);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(1));
            loop {
                ticker.tick().await;
                ts.flush_agent_ticks();
            }
        });
    }

    fn flush_agent_ticks(&self) {
        let now = Utc::now().timestamp();
        let mut ticked = Vec::new();
        for entry in self.agents.iter() {
            if entry.value().tick_dirty.swap(false, Ordering::SeqCst) {
                {
                    let mut d = entry.value().data.write();
                    d.last_tick = now;
                }
                let _ = self.db.agent_update_tick(entry.key(), now);
                ticked.push(entry.key().clone());
            }
        }
        if !ticked.is_empty() {
            let pkt = SyncPacketAgentTick {
                sp_type: TYPE_AGENT_TICK,
                id: ticked,
                last_tick: Some(now),
            };
            self.broker
                .publish_all(&pkt, SYNC_CATEGORY_AGENTS, MsgKind::State);
        }
    }

    pub fn restore_state_from_db(&self) {
        info!("Restoring state from SQLite database...");
        match self.db.agent_all() {
            Ok(list) => {
                let count = list.len();
                for mut a in list {
                    if a.mark.is_empty() && !a.is_async {
                        a.mark = "Disconnect".into();
                    }
                    let id = a.id.clone();
                    self.agents.insert(id, Arc::new(AgentState::new(a)));
                }
                info!("Restored {} agents", count);
            }
            Err(e) => error!("Failed to restore agents: {}", e),
        }

        if let Ok(pivots) = self.db.pivot_all() {
            let count = pivots.len();
            *self.pivots.lock() = pivots;
            info!("Restored {} pivots", count);
        }
    }

    pub async fn restore_listeners_on_sidecar(&self) {
        let Ok(rows) = self.db.listener_all() else {
            return;
        };
        let count = rows.len();
        for row in rows {
            if let Err(e) = self
                .listener_start(
                    &row.listener_name,
                    &row.listener_reg_name,
                    &row.listener_config,
                    row.create_time,
                    &row.watermark,
                    row.custom_data,
                    true,
                )
                .await
            {
                error!("Failed to restore listener {}: {}", row.listener_name, e);
                continue;
            }
            if row.listener_status == "Paused" {
                let _ = self.listener_pause(&row.listener_name).await;
            }
        }
        info!("Replayed {} listeners onto Go Sidecar", count);
    }

    // ---- Registration (called by Sidecar on LoadPlugins) ----

    pub fn reg_listener(&self, info: ListenerInfo) -> Result<(), String> {
        if info.listener_type != "internal" && info.listener_type != "external" {
            return Err("invalid listener type: must be internal or external".into());
        }
        if !valid_sbn_string(&info.protocol) || !valid_sbn_string(&info.name) {
            return Err("invalid listener name or protocol".into());
        }
        self.listener_configs.insert(info.name.clone(), info);
        Ok(())
    }

    pub fn reg_agent(&self, info: AgentInfo) -> Result<(), String> {
        if !valid_hex8(&info.watermark) {
            return Err(format!("invalid watermark: {}", info.watermark));
        }
        self.wm_agent_types
            .insert(info.watermark.clone(), info.name.clone());
        self.axscript_load_agent(&info.name, &info.ax, &info.listeners);
        self.agent_configs.insert(info.name.clone(), info);
        Ok(())
    }

    pub fn reg_service(&self, info: ServiceInfo) -> Result<(), String> {
        if !valid_sbn_string(&info.name) {
            return Err("invalid service name".into());
        }
        self.service_configs.insert(info.name.clone(), info);
        Ok(())
    }

    pub fn unreg_service(&self, name: &str) -> Result<(), String> {
        self.service_configs
            .remove(name)
            .map(|_| ())
            .ok_or_else(|| format!("service {} not found", name))
    }

    // ---- Listeners ----

    #[allow(clippy::too_many_arguments)]
    pub async fn listener_start(
        &self,
        name: &str,
        config_type: &str,
        config: &str,
        create_time: i64,
        watermark: &str,
        custom_data: Vec<u8>,
        is_restore: bool,
    ) -> Result<(), String> {
        let wm = if watermark.is_empty() {
            rand_hex(4)
        } else {
            watermark.to_string()
        };
        let ct = if create_time == 0 {
            Utc::now().timestamp()
        } else {
            create_time
        };
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;

        let res = self
            .call_sidecar(
                "Extender.ListenerCreateAndStart",
                json!({
                    "listener_name": name,
                    "config_type": config_type,
                    "config": config,
                    "custom_data": STANDARD.encode(&custom_data),
                }),
                Some(Duration::from_secs(30)),
            )
            .await?;

        let mut ldata: ListenerData =
            serde_json::from_value(res.get("listener_data").cloned().unwrap_or(Value::Null))
                .map_err(|e| format!("bad listener_data: {}", e))?;
        let out_custom_b64 = res
            .get("custom_data")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let out_custom = STANDARD.decode(out_custom_b64).unwrap_or(custom_data);

        ldata.name = name.to_string();
        ldata.reg_name = config_type.to_string();
        if ldata.data.is_empty() {
            ldata.data = config.to_string();
        }
        ldata.create_time = ct;
        ldata.watermark = wm.clone();
        if ldata.status.is_empty() || ldata.status == "Stopped" {
            ldata.status = "Listen".into();
        }
        if let Some(cfg) = self.listener_configs.get(config_type) {
            if ldata.protocol.is_empty() {
                ldata.protocol = cfg.protocol.clone();
            }
            if ldata.listener_type.is_empty() {
                ldata.listener_type = cfg.listener_type.clone();
            }
        }

        self.wm_listeners
            .insert(wm.clone(), (name.to_string(), config_type.to_string()));
        self.listeners.insert(name.to_string(), ldata.clone());

        if !is_restore {
            let _ = self.db.listener_insert(&ListenerRow {
                listener_name: name.to_string(),
                listener_reg_name: config_type.to_string(),
                listener_config: config.to_string(),
                listener_status: ldata.status.clone(),
                create_time: ct,
                watermark: wm,
                custom_data: out_custom,
            });
        }

        let pkt = create_sp_listener_start(&ldata);
        self.broker
            .publish_all(&pkt, SYNC_CATEGORY_LISTENERS, MsgKind::Event);
        self.push_notification(
            NOTIFY_LISTENER_START,
            format!("Listener '{}' ({}) started", name, config_type),
        );
        Ok(())
    }

    pub async fn listener_edit(&self, name: &str, config: &str) -> Result<(), String> {
        let res = self
            .call_sidecar(
                "Extender.ListenerEdit",
                json!({ "listener_name": name, "config": config }),
                Some(Duration::from_secs(15)),
            )
            .await?;
        let mut updated: ListenerData =
            serde_json::from_value(res.get("listener_data").cloned().unwrap_or(Value::Null))
                .map_err(|e| format!("bad listener_data: {}", e))?;
        if let Some(mut entry) = self.listeners.get_mut(name) {
            updated.name = entry.name.clone();
            updated.reg_name = entry.reg_name.clone();
            updated.watermark = entry.watermark.clone();
            updated.create_time = entry.create_time;
            *entry = updated.clone();
        }
        let pkt = create_sp_listener_edit(&updated);
        self.broker
            .publish_all(&pkt, SYNC_CATEGORY_LISTENERS, MsgKind::Event);
        Ok(())
    }

    pub async fn listener_stop(&self, name: &str) -> Result<(), String> {
        let _ = self
            .call_sidecar(
                "Extender.ListenerStop",
                json!({ "listener_name": name }),
                Some(Duration::from_secs(15)),
            )
            .await?;
        self.listeners.remove(name);
        let _ = self.db.listener_delete(name);
        let pkt = SyncPacketListenerStop {
            sp_type: TYPE_LISTENER_STOP,
            listener_name: name.to_string(),
        };
        self.broker
            .publish_all(&pkt, SYNC_CATEGORY_LISTENERS, MsgKind::Event);
        self.push_notification(NOTIFY_LISTENER_STOP, format!("Listener '{}' stopped", name));
        Ok(())
    }

    pub async fn listener_pause(&self, name: &str) -> Result<(), String> {
        let _ = self
            .call_sidecar(
                "Extender.ListenerPause",
                json!({ "listener_name": name }),
                Some(Duration::from_secs(15)),
            )
            .await?;
        if let Some(mut entry) = self.listeners.get_mut(name) {
            entry.status = "Paused".into();
            let _ = self.db.listener_update_status(name, "Paused");
            let pkt = create_sp_listener_edit(&entry);
            self.broker
                .publish_all(&pkt, SYNC_CATEGORY_LISTENERS, MsgKind::Event);
        }
        Ok(())
    }

    pub async fn listener_resume(&self, name: &str) -> Result<(), String> {
        let _ = self
            .call_sidecar(
                "Extender.ListenerResume",
                json!({ "listener_name": name }),
                Some(Duration::from_secs(15)),
            )
            .await?;
        if let Some(mut entry) = self.listeners.get_mut(name) {
            entry.status = "Listen".into();
            let _ = self.db.listener_update_status(name, "Listen");
            let pkt = create_sp_listener_edit(&entry);
            self.broker
                .publish_all(&pkt, SYNC_CATEGORY_LISTENERS, MsgKind::Event);
        }
        Ok(())
    }

    pub fn listener_list(&self) -> Vec<ListenerData> {
        self.listeners.iter().map(|e| e.value().clone()).collect()
    }

    // ---- Agents & Tasks ----

    pub fn agent_list(&self) -> Vec<AgentData> {
        self.agents.iter().map(|e| e.value().snapshot()).collect()
    }

    pub async fn agent_build_sync_once(
        &self,
        agent_name: &str,
        config: &str,
        listeners_name: &[String],
    ) -> Result<(Vec<u8>, String), String> {
        let _permit = self
            .build_semaphore
            .acquire()
            .await
            .map_err(|_| "build semaphore closed".to_string())?;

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
            use base64::engine::general_purpose::STANDARD;
            use base64::Engine;
            let prof_bytes = STANDARD.decode(prof_b64).unwrap_or_default();
            profiles.push(TransportProfile {
                watermark: wm,
                profile: prof_bytes,
            });
        }

        let build_profile = BuildProfile {
            builder_id: String::new(),
            agent_config: config.to_string(),
            listener_profiles: profiles,
        };
        let resp = self
            .call_sidecar(
                "Extender.AgentGenerate",
                json!({ "agent_name": agent_name, "profile": build_profile }),
                Some(Duration::from_secs(300)),
            )
            .await?;

        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;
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

    pub async fn agent_create_from_beat(
        &self,
        agent_crc: &str,
        agent_id: &str,
        beat: &[u8],
        listener_name: &str,
        external_ip: &str,
        is_async: bool,
    ) -> Result<AgentData, String> {
        let agent_name = self
            .wm_agent_types
            .get(agent_crc)
            .map(|e| e.value().clone())
            .ok_or_else(|| format!("unknown agent watermark {}", agent_crc))?;

        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;
        let resp = self
            .call_sidecar(
                "Extender.AgentCreate",
                json!({
                    "agent_name": agent_name,
                    "agent_id": agent_id,
                    "beat": STANDARD.encode(beat),
                }),
                Some(Duration::from_secs(15)),
            )
            .await?;

        let mut agent_data: AgentData =
            serde_json::from_value(resp.get("agent_data").cloned().unwrap_or(Value::Null))
                .map_err(|e| format!("bad agent_data: {}", e))?;
        let now = Utc::now().timestamp();
        if agent_data.id.is_empty() {
            agent_data.id = agent_id.to_string();
        }
        agent_data.crc = agent_crc.to_string();
        agent_data.name = agent_name;
        agent_data.listener = listener_name.to_string();
        agent_data.external_ip = external_ip.to_string();
        agent_data.is_async = is_async;
        agent_data.create_time = now;
        agent_data.last_tick = now;

        self.agents
            .insert(agent_data.id.clone(), Arc::new(AgentState::new(agent_data.clone())));
        let _ = self.db.agent_upsert(&agent_data);

        let pkt = create_sp_agent_new(&agent_data);
        self.broker
            .publish_all(&pkt, SYNC_CATEGORY_AGENTS, MsgKind::Event);
        self.push_notification(
            NOTIFY_AGENT_NEW,
            format!(
                "New {} agent {} ({}@{})",
                agent_data.name, agent_data.id, agent_data.username, agent_data.computer
            ),
        );
        self.events.emit_post(
            self.sidecar.load_full(),
            "agent.new",
            serde_json::to_value(&agent_data).unwrap_or(Value::Null),
        );
        Ok(agent_data)
    }

    pub async fn agent_process_data(&self, agent_id: &str, body_data: &[u8]) -> Result<(), String> {
        let agent = self
            .agents
            .get(agent_id)
            .map(|e| e.value().clone())
            .ok_or_else(|| format!("agent not found: {}", agent_id))?;
        let data = agent.snapshot();
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;
        let _ = self
            .call_sidecar(
                "Extender.AgentProcessData",
                json!({
                    "agent_data": data,
                    "body_data": STANDARD.encode(body_data),
                }),
                Some(Duration::from_secs(30)),
            )
            .await?;
        Ok(())
    }

    pub async fn agent_get_hosted_all(
        &self,
        agent_id: &str,
        max_data_size: usize,
    ) -> Result<Vec<u8>, String> {
        let agent = self
            .agents
            .get(agent_id)
            .map(|e| e.value().clone())
            .ok_or_else(|| format!("agent not found: {}", agent_id))?;
        let tasks = self.pop_available_tasks(&agent, max_data_size);
        if tasks.is_empty() {
            return Ok(Vec::new());
        }
        let agent_data = agent.snapshot();
        let resp = self
            .call_sidecar(
                "Extender.AgentPackTasks",
                json!({ "agent_data": agent_data, "tasks": tasks }),
                Some(Duration::from_secs(15)),
            )
            .await?;
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;
        let packed_b64 = resp.get("data").and_then(|v| v.as_str()).unwrap_or("");
        STANDARD
            .decode(packed_b64)
            .map_err(|e| format!("decode packed tasks: {}", e))
    }

    pub fn pop_available_tasks(&self, agent: &AgentState, max_data_size: usize) -> Vec<TaskData> {
        let mut out = Vec::new();
        let mut size = 0usize;
        let limit = if max_data_size == 0 {
            usize::MAX
        } else {
            max_data_size
        };

        {
            let mut q = agent.hosted_tasks.lock();
            while let Some(front) = q.front() {
                if !out.is_empty() && size + front.data.len() > limit {
                    break;
                }
                let task = q.pop_front().unwrap();
                size += task.data.len();
                if !task.task_id.is_empty() {
                    agent.running_tasks.insert(task.task_id.clone(), task.clone());
                }
                out.push(task);
            }
        }

        {
            let mut q = agent.hosted_tunnel_tasks.lock();
            while let Some(front) = q.front() {
                if !out.is_empty() && size + front.data.len() > limit {
                    break;
                }
                let task = q.pop_front().unwrap();
                size += task.data.len();
                out.push(task);
            }
        }

        {
            let mut q = agent.hosted_tunnel_data.lock();
            while let Some(front) = q.front() {
                if !out.is_empty() && size + front.data.data.len() > limit {
                    break;
                }
                let item = q.pop_front().unwrap();
                size += item.data.data.len();
                out.push(item.data);
            }
        }

        out
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn agent_command_execute(
        &self,
        agent_name: &str,
        agent_id: &str,
        client_name: &str,
        hook_id: &str,
        handler_id: &str,
        cmdline: &str,
        args: HashMap<String, Value>,
    ) -> Result<(), String> {
        let agent = self
            .agents
            .get(agent_id)
            .map(|e| e.value().clone())
            .ok_or_else(|| format!("agent not found: {}", agent_id))?;
        let agent_data = agent.snapshot();
        let resp = self
            .call_sidecar(
                "Extender.AgentCreateCommand",
                json!({
                    "agent_name": if agent_name.is_empty() { &agent_data.name } else { agent_name },
                    "agent_data": agent_data,
                    "args": args,
                }),
                Some(Duration::from_secs(30)),
            )
            .await?;

        let mut task_data: TaskData =
            serde_json::from_value(resp.get("task_data").cloned().unwrap_or(Value::Null))
                .map_err(|e| format!("bad task_data: {}", e))?;
        let msg_data: ConsoleMessageData =
            serde_json::from_value(resp.get("console_message").cloned().unwrap_or(Value::Null))
                .unwrap_or_default();

        if !hook_id.is_empty() {
            task_data.hook_id = hook_id.to_string();
        }
        if !handler_id.is_empty() {
            task_data.handler_id = handler_id.to_string();
        }
        if task_data.message.is_empty() && !msg_data.message.is_empty() {
            task_data.message = msg_data.message;
        }
        if task_data.clear_text.is_empty() && !msg_data.text.is_empty() {
            task_data.clear_text = msg_data.text;
        }
        if task_data.message_type == 0 && msg_data.status != 0 {
            task_data.message_type = msg_data.status;
        }
        self.task_create(agent_id, cmdline, client_name, task_data);
        Ok(())
    }

    pub fn task_create(&self, agent_id: &str, cmdline: &str, client: &str, mut task: TaskData) {
        let Some(agent) = self.agents.get(agent_id).map(|e| e.value().clone()) else {
            return;
        };
        let ad = agent.snapshot();
        if task.task_id.is_empty() {
            task.task_id = rand_hex(4);
        }
        task.agent_id = agent_id.to_string();
        task.client = client.to_string();
        task.user = ad.username;
        task.computer = ad.computer;
        task.command_line = cmdline.to_string();
        task.start_date = Utc::now().timestamp();
        if task.task_type == 0 {
            task.task_type = TASK_TYPE_TASK;
        }

        agent.hosted_tasks.lock().push_back(task.clone());
        let _ = self.db.task_insert(&task);

        let pkt = create_sp_agent_task_sync(&task);
        self.broker
            .publish_all(&pkt, SYNC_CATEGORY_TASKS_HISTORY, MsgKind::Event);
    }

    pub fn task_update(self: &Arc<Self>, agent_id: &str, mut data: TaskData) {
        data.agent_id = agent_id.to_string();
        if data.finish_date == 0 && data.completed {
            data.finish_date = Utc::now().timestamp();
        }
        let mut stored_hook_id = data.hook_id.clone();
        let mut stored_handler_id = data.handler_id.clone();
        if let Some(agent) = self.agents.get(agent_id) {
            if data.completed {
                if let Some((_, prev)) = agent.running_tasks.remove(&data.task_id) {
                    if stored_hook_id.is_empty() {
                        stored_hook_id = prev.hook_id;
                    }
                    if stored_handler_id.is_empty() {
                        stored_handler_id = prev.handler_id;
                    }
                    if data.command_line.is_empty() {
                        data.command_line = prev.command_line;
                    }
                    if data.client.is_empty() {
                        data.client = prev.client;
                    }
                    if data.start_date == 0 {
                        data.start_date = prev.start_date;
                    }
                }
            } else {
                agent.running_tasks.insert(data.task_id.clone(), data.clone());
            }
        }

        if data.completed
            && ((!stored_hook_id.is_empty() && self.axscript_is_server_hook(&stored_hook_id))
                || (!stored_handler_id.is_empty()
                    && self.axscript_is_server_hook(&stored_handler_id)))
        {
            let ts = Arc::clone(self);
            let mut d = data.clone();
            let hk = stored_hook_id;
            let hd = stored_handler_id;
            tokio::spawn(async move {
                if !hk.is_empty() && ts.axscript_is_server_hook(&hk) {
                    let payload = json!({
                        "agent": d.agent_id,
                        "task_id": d.task_id,
                        "message": d.message,
                        "text": d.clear_text,
                        "type": d.message_type,
                        "completed": d.completed,
                    });
                    if let Ok(upd) = ts.axscript_exec_post_hook(&hk, payload).await {
                        if let Some(m) = upd.get("message").and_then(|v| v.as_str()) {
                            d.message = m.to_string();
                        }
                        if let Some(t) = upd.get("text").and_then(|v| v.as_str()) {
                            d.clear_text = t.to_string();
                        }
                        if let Some(mt) = upd.get("type").and_then(|v| v.as_i64()) {
                            d.message_type = mt as i32;
                        }
                    }
                    ts.axscript_remove_post_hook(&hk);
                }
                if !hd.is_empty() && ts.axscript_is_server_hook(&hd) {
                    let payload = json!({
                        "agent": d.agent_id,
                        "task_id": d.task_id,
                        "message": d.message,
                        "text": d.clear_text,
                        "type": d.message_type,
                        "completed": d.completed,
                    });
                    let _ = ts.axscript_exec_handler(&hd, payload).await;
                    ts.axscript_remove_handler(&hd);
                }
                let _ = ts.db.task_update(&d);
                let pkt = create_sp_agent_task_update(&d);
                ts.broker
                    .publish_all(&pkt, SYNC_CATEGORY_TASKS_HISTORY, MsgKind::Event);
            });
            return;
        }

        let _ = self.db.task_update(&data);
        let pkt = create_sp_agent_task_update(&data);
        self.broker
            .publish_all(&pkt, SYNC_CATEGORY_TASKS_HISTORY, MsgKind::Event);
    }

    pub fn agent_console_output(
        &self,
        agent_id: &str,
        message_type: i32,
        message: &str,
        clear_text: &str,
        store: bool,
    ) {
        let pkt = SyncPacketAgentConsoleOutput {
            time: Utc::now().timestamp(),
            sp_type: TYPE_AGENT_CONSOLE_OUT,
            agent_id: agent_id.to_string(),
            message_type,
            message: message.to_string(),
            text: clear_text.to_string(),
        };
        if store {
            if let Ok(raw) = serde_json::to_vec(&pkt) {
                let _ = self.db.console_insert(agent_id, &raw);
            }
        }
        self.broker
            .publish_all(&pkt, SYNC_CATEGORY_CONSOLE_HISTORY, MsgKind::Event);
    }

    pub fn chat_send(&self, username: &str, message: &str) {
        let chat = ChatData {
            username: username.to_string(),
            message: message.to_string(),
            date: Utc::now().timestamp(),
        };
        let _ = self.db.chat_insert(&chat);
        let pkt = SyncPacketChatMessage {
            sp_type: TYPE_CHAT_MESSAGE,
            username: chat.username,
            message: chat.message,
            date: chat.date,
        };
        self.broker
            .publish_all(&pkt, SYNC_CATEGORY_CHAT_REALTIME, MsgKind::Event);
    }

    pub fn push_notification(&self, notify_type: i32, message: String) {
        let notif = create_sp_notification(notify_type, message);
        self.notifications.lock().push(notif.clone());
        self.broker
            .publish_all(&notif, SYNC_CATEGORY_NOTIFICATIONS, MsgKind::Event);
    }

    // ---- Full Client Sync ----

    pub fn sync_client(&self, username: &str) {
        let mut packets: Vec<Value> = Vec::new();

        for l in self.listener_configs.iter() {
            let info = l.value();
            packets.push(
                serde_json::to_value(SyncPacketListenerReg {
                    sp_type: TYPE_LISTENER_REG,
                    name: info.name.clone(),
                    protocol: info.protocol.clone(),
                    listener_type: info.listener_type.clone(),
                    ax: info.ax.clone(),
                })
                .unwrap_or(Value::Null),
            );
        }
        for a in self.agent_configs.iter() {
            let info = a.value();
            packets.push(
                serde_json::to_value(SyncPacketAgentReg {
                    sp_type: TYPE_AGENT_REG,
                    agent: info.name.clone(),
                    ax: info.ax.clone(),
                    listeners: info.listeners.clone(),
                    multi_listeners: info.multi_listeners,
                    groups: self.axscript_agent_groups(&info.name),
                })
                .unwrap_or(Value::Null),
            );
        }
        for ax_pkt in self.axscript_presync_data() {
            packets.push(serde_json::to_value(ax_pkt).unwrap_or(Value::Null));
        }
        for s in self.service_configs.iter() {
            let info = s.value();
            packets.push(
                serde_json::to_value(SyncPacketServiceReg {
                    sp_type: TYPE_SERVICE_REG,
                    service: info.name.clone(),
                    ax: info.ax.clone(),
                })
                .unwrap_or(Value::Null),
            );
        }

        for l in self.listeners.iter() {
            packets.push(serde_json::to_value(create_sp_listener_start(l.value())).unwrap_or(Value::Null));
        }

        for a in self.agents.iter() {
            let ad = a.value().snapshot();
            packets.push(serde_json::to_value(create_sp_agent_new(&ad)).unwrap_or(Value::Null));
            if let Ok(tasks) = self.db.task_all_for_agent(&ad.id, MAX_TASKS_PER_AGENT, 0) {
                for t in tasks.iter().rev() {
                    packets.push(serde_json::to_value(create_sp_agent_task_sync(t)).unwrap_or(Value::Null));
                }
            }
            if let Ok(consoles) = self
                .db
                .console_all_for_agent(&ad.id, MAX_CONSOLE_ENTRIES_PER_AGENT)
            {
                for raw in consoles {
                    if let Ok(v) = serde_json::from_slice::<Value>(&raw) {
                        packets.push(v);
                    }
                }
            }
        }

        for p in self.pivots.lock().iter() {
            packets.push(serde_json::to_value(create_sp_pivot_create(p)).unwrap_or(Value::Null));
        }
        if let Ok(chats) = self.db.chat_all() {
            for c in chats {
                packets.push(
                    serde_json::to_value(SyncPacketChatMessage {
                        sp_type: TYPE_CHAT_MESSAGE,
                        username: c.username,
                        message: c.message,
                        date: c.date,
                    })
                    .unwrap_or(Value::Null),
                );
            }
        }
        if let Ok(dls) = self.db.download_all() {
            for d in dls {
                packets.push(serde_json::to_value(create_sp_download_actual(&d)).unwrap_or(Value::Null));
            }
        }
        if let Ok(screens) = self.db.screenshot_all() {
            for s in screens {
                packets.push(serde_json::to_value(create_sp_screenshot_create(&s)).unwrap_or(Value::Null));
            }
        }
        if let Ok(creds) = self.db.cred_all() {
            if !creds.is_empty() {
                packets.push(
                    serde_json::to_value(SyncPacketCredentialsAdd {
                        sp_type: TYPE_CREDS_CREATE,
                        creds,
                    })
                    .unwrap_or(Value::Null),
                );
            }
        }
        if let Ok(targets) = self.db.target_all() {
            if !targets.is_empty() {
                packets.push(
                    serde_json::to_value(SyncPacketTargetsAdd {
                        sp_type: TYPE_TARGETS_CREATE,
                        targets,
                    })
                    .unwrap_or(Value::Null),
                );
            }
        }
        for t in self.tunnels.list_tunnels() {
            packets.push(serde_json::to_value(create_sp_tunnel_create(&t)).unwrap_or(Value::Null));
        }

        let start = create_sp_sync_start(packets.len(), get_local_interfaces());
        self.broker.send_direct_json(username, &start);
        if !packets.is_empty() {
            let batch = SyncPacketBatch {
                sp_type: TYPE_SYNC_BATCH,
                packets,
            };
            self.broker.send_direct_json(username, &batch);
        }
        self.broker.send_direct_json(username, &create_sp_sync_finish());
        self.broker.mark_synced(username);
    }
}
