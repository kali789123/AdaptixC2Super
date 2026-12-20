use crate::teamserver::Teamserver;
use adaptix_axscript::{AgentContextInfo, ScriptBridge, ScriptManager};
use adaptix_protocol::{AxCommandBatch, SyncPacketAxScriptData};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use tracing::{error, info, warn};

/// Bridges `adaptix-axscript` QuickJS invocations onto `Teamserver`.
pub struct TeamserverScriptBridge {
    pub ts: Arc<Teamserver>,
}

impl ScriptBridge for TeamserverScriptBridge {
    fn agent_context(&self, agent_id: &str) -> Result<AgentContextInfo, String> {
        self.ts.agent_context(agent_id)
    }

    fn agents(&self) -> Value {
        let mut map = serde_json::Map::new();
        for entry in self.ts.agents.iter() {
            let ad = entry.value().snapshot();
            if let Ok(v) = serde_json::to_value(&ad) {
                map.insert(ad.id, v);
            }
        }
        Value::Object(map)
    }

    fn agent_info(&self, agent_id: &str, property: &str) -> Value {
        let Some(agent) = self.ts.agents.get(agent_id) else {
            return Value::Null;
        };
        let ad = agent.snapshot();
        let Ok(Value::Object(obj)) = serde_json::to_value(&ad) else {
            return Value::Null;
        };
        if property.is_empty() {
            return Value::Object(obj);
        }
        // Support both `a_arch` and `arch` property names
        obj.get(property)
            .or_else(|| obj.get(&format!("a_{}", property)))
            .cloned()
            .unwrap_or(Value::Null)
    }

    fn agent_ids(&self) -> Vec<String> {
        self.ts.agents.iter().map(|e| e.key().clone()).collect()
    }

    fn agent_mark(&self, agent_id: &str) -> String {
        self.ts
            .agents
            .get(agent_id)
            .map(|a| a.snapshot().mark)
            .unwrap_or_default()
    }

    fn credentials(&self) -> Value {
        let creds = self.ts.db.cred_all().unwrap_or_default();
        serde_json::to_value(creds).unwrap_or_else(|_| Value::Array(vec![]))
    }

    fn targets(&self) -> Value {
        let targets = self.ts.db.target_all().unwrap_or_default();
        serde_json::to_value(targets).unwrap_or_else(|_| Value::Array(vec![]))
    }

    fn downloads(&self) -> Value {
        let dls: Vec<_> = self
            .ts
            .downloads
            .iter()
            .map(|e| e.value().clone())
            .collect();
        serde_json::to_value(dls).unwrap_or_else(|_| Value::Array(vec![]))
    }

    fn screenshots(&self) -> Value {
        let screens = self.ts.db.screenshot_all().unwrap_or_default();
        serde_json::to_value(screens).unwrap_or_else(|_| Value::Array(vec![]))
    }

    fn tunnels(&self) -> Value {
        serde_json::to_value(self.ts.tunnels.list_tunnels())
            .unwrap_or_else(|_| Value::Array(vec![]))
    }

    fn interfaces(&self) -> Vec<String> {
        crate::ts_ops::get_local_interfaces()
    }

    fn credentials_add(&self, creds: Vec<Value>) -> Result<(), String> {
        self.ts.creds_add(creds)
    }

    fn targets_add(&self, targets: Vec<Value>) -> Result<(), String> {
        self.ts.targets_add(targets)
    }

    fn agent_remove(&self, agent_ids: Vec<String>) -> Result<(), String> {
        for id in agent_ids {
            let _ = self.ts.agent_remove(&id);
        }
        Ok(())
    }

    fn agent_set_tag(&self, agent_ids: Vec<String>, tag: String) -> Result<(), String> {
        self.ts.agent_set_tag(&agent_ids, &tag)
    }

    fn agent_set_mark(&self, agent_ids: Vec<String>, mark: String) -> Result<(), String> {
        self.ts.agent_set_mark(&agent_ids, &mark)
    }

    fn agent_set_color(
        &self,
        agent_ids: Vec<String>,
        bg: String,
        fg: String,
        reset: bool,
    ) -> Result<(), String> {
        self.ts.agent_set_color(&agent_ids, &bg, &fg, reset)
    }

    fn agent_update_data(&self, agent_id: &str, update_data: Value) -> Result<(), String> {
        self.ts.agent_update_data_partial(agent_id, update_data)
    }

    fn agent_command(
        &self,
        agent_name: &str,
        agent_id: &str,
        client_name: &str,
        hook_id: &str,
        handler_id: &str,
        cmdline: &str,
        _ui: bool,
        args: HashMap<String, Value>,
    ) -> Result<(), String> {
        let Some(handle) = self.ts.async_rt.read().clone() else {
            return Err("async runtime not attached to Teamserver".into());
        };
        let ts = Arc::clone(&self.ts);
        let agent_name = agent_name.to_string();
        let agent_id = agent_id.to_string();
        let client_name = client_name.to_string();
        let hook_id = hook_id.to_string();
        let handler_id = handler_id.to_string();
        let cmdline = cmdline.to_string();
        handle.block_on(async move {
            ts.agent_command_execute(
                &agent_name,
                &agent_id,
                &client_name,
                &hook_id,
                &handler_id,
                &cmdline,
                args,
            )
            .await
        })
    }

    fn console_message(&self, agent_id: &str, msg_type: i32, message: &str, clear_text: &str) {
        self.ts
            .agent_console_output(agent_id, msg_type, message, clear_text, false);
    }

    fn console_error_command(
        &self,
        agent_id: &str,
        client: &str,
        cmdline: &str,
        message: &str,
        hook_id: &str,
        handler_id: &str,
    ) {
        self.ts
            .agent_console_error_command(agent_id, client, cmdline, message, hook_id, handler_id);
    }

    fn service_command(&self, service: &str, operator: &str, command: &str, args: &str) {
        let Some(handle) = self.ts.async_rt.read().clone() else {
            return;
        };
        let ts = Arc::clone(&self.ts);
        let service = service.to_string();
        let operator = operator.to_string();
        let command = command.to_string();
        let args = args.to_string();
        handle.spawn(async move {
            let _ = ts.service_call(&service, &operator, &command, &args).await;
        });
    }

    fn log(&self, message: &str) {
        info!("[axscript] {}", message);
    }

    fn log_error(&self, message: &str) {
        error!("[axscript] {}", message);
    }
}

impl Teamserver {
    pub fn init_script_manager(self: &Arc<Self>) -> Result<(), String> {
        if let Ok(h) = tokio::runtime::Handle::try_current() {
            *self.async_rt.write() = Some(h);
        }
        let bridge = Arc::new(TeamserverScriptBridge {
            ts: Arc::clone(self),
        });
        let mgr = Arc::new(ScriptManager::new(bridge)?);

        let prof = self.profile.read().clone();
        let mut allowed = Vec::new();
        allowed.extend(prof.server.extenders);
        allowed.extend(prof.server.axscripts.clone());
        mgr.set_global_allowed_roots(&allowed);

        *self.scripts.write() = Some(mgr.clone());

        // Load any agents already registered before ScriptManager initialized
        for a in self.agent_configs.iter() {
            let info = a.value();
            if !info.ax.is_empty() {
                if let Err(e) = mgr.load_agent_script(&info.name, &info.ax, &info.listeners) {
                    warn!("load agent script '{}': {}", info.name, e);
                }
            }
        }
        Ok(())
    }

    pub fn axscript_load_from_profile(&self) {
        let Some(mgr) = self.scripts.read().clone() else {
            return;
        };
        let scripts = self.profile.read().server.axscripts.clone();
        for p in scripts {
            if let Err(e) = mgr.load_axscript(&p) {
                warn!("Failed to load axscript '{}': {}", p, e);
            }
        }
    }

    pub fn axscript_load_agent(&self, agent_name: &str, ax: &str, listeners: &[String]) {
        if ax.is_empty() {
            return;
        }
        if let Some(mgr) = self.scripts.read().clone() {
            if let Err(e) = mgr.load_agent_script(agent_name, ax, listeners) {
                warn!("Failed to load agent script '{}': {}", agent_name, e);
            }
        }
    }

    pub fn axscript_dirs(&self) -> Vec<String> {
        self.scripts
            .read()
            .as_ref()
            .map(|m| m.axscript_dirs())
            .unwrap_or_default()
    }

    pub fn axscript_list(&self) -> Result<String, String> {
        let list = self
            .scripts
            .read()
            .as_ref()
            .map(|m| m.list_scripts())
            .unwrap_or_default();
        serde_json::to_string(&list).map_err(|e| e.to_string())
    }

    pub fn axscript_commands(&self) -> Result<String, String> {
        let Some(mgr) = self.scripts.read().clone() else {
            return Ok("[]".into());
        };
        mgr.get_commands_json()
    }

    pub fn agent_build_schema(&self, agent_name: &str, listener_type: &str) -> Result<String, String> {
        let Some(mgr) = self.scripts.read().clone() else {
            return Ok("{}".into());
        };
        let (schema, declared) = mgr.get_build_schema_json(agent_name, listener_type)?;
        if !declared {
            Ok("{}".into())
        } else {
            Ok(schema)
        }
    }

    pub fn axscript_agent_groups(&self, agent_name: &str) -> Vec<AxCommandBatch> {
        self.scripts
            .read()
            .as_ref()
            .map(|m| m.get_agent_command_groups(agent_name))
            .unwrap_or_default()
    }

    pub fn axscript_presync_data(&self) -> Vec<SyncPacketAxScriptData> {
        self.scripts
            .read()
            .as_ref()
            .map(|m| m.presync_axscript_data())
            .unwrap_or_default()
    }

    pub async fn axscript_load_user(&self, name: &str, script: &str) -> Result<(), String> {
        let Some(mgr) = self.scripts.read().clone() else {
            return Err("script manager not initialized".into());
        };
        let name = name.to_string();
        let script = script.to_string();
        tokio::task::spawn_blocking(move || mgr.load_user_script(&name, &script))
            .await
            .map_err(|e| e.to_string())?
    }

    pub async fn axscript_unload_user(&self, name: &str) -> Result<(), String> {
        let Some(mgr) = self.scripts.read().clone() else {
            return Err("script manager not initialized".into());
        };
        let name = name.to_string();
        tokio::task::spawn_blocking(move || mgr.unload_user_script(&name))
            .await
            .map_err(|e| e.to_string())?
    }

    pub async fn axscript_parse_and_execute(
        &self,
        agent_id: &str,
        username: &str,
        cmdline: &str,
    ) -> Result<(), String> {
        let Some(mgr) = self.scripts.read().clone() else {
            return Err("script manager not initialized".into());
        };
        let agent_id = agent_id.to_string();
        let username = username.to_string();
        let cmdline = cmdline.to_string();
        tokio::task::spawn_blocking(move || mgr.parse_and_execute(&agent_id, &username, &cmdline))
            .await
            .map_err(|e| e.to_string())?
    }

    pub async fn axscript_resolve_hooks(
        &self,
        agent_name: &str,
        agent_id: &str,
        listener_reg_name: &str,
        os: i32,
        cmdline: &str,
        args: &HashMap<String, Value>,
    ) -> Result<(String, String, bool), String> {
        let Some(mgr) = self.scripts.read().clone() else {
            return Ok((String::new(), String::new(), false));
        };
        let agent_name = agent_name.to_string();
        let agent_id = agent_id.to_string();
        let listener_reg_name = listener_reg_name.to_string();
        let cmdline = cmdline.to_string();
        let args = args.clone();
        tokio::task::spawn_blocking(move || {
            mgr.resolve_hooks(
                &agent_name,
                &agent_id,
                &listener_reg_name,
                os,
                &cmdline,
                &args,
            )
        })
        .await
        .map_err(|e| e.to_string())?
    }

    pub async fn axscript_exec_post_hook(
        &self,
        hook_id: &str,
        data: Value,
    ) -> Result<Value, String> {
        let Some(mgr) = self.scripts.read().clone() else {
            return Ok(data);
        };
        let hook_id = hook_id.to_string();
        tokio::task::spawn_blocking(move || mgr.exec_post_hook(&hook_id, data))
            .await
            .map_err(|e| e.to_string())?
    }

    pub async fn axscript_exec_handler(&self, handler_id: &str, data: Value) -> Result<(), String> {
        let Some(mgr) = self.scripts.read().clone() else {
            return Ok(());
        };
        let handler_id = handler_id.to_string();
        tokio::task::spawn_blocking(move || mgr.exec_handler(&handler_id, data))
            .await
            .map_err(|e| e.to_string())?
    }

    pub fn axscript_remove_post_hook(&self, hook_id: &str) {
        if let Some(mgr) = self.scripts.read().as_ref() {
            mgr.remove_post_hook(hook_id);
        }
    }

    pub fn axscript_remove_handler(&self, handler_id: &str) {
        if let Some(mgr) = self.scripts.read().as_ref() {
            mgr.remove_handler(handler_id);
        }
    }

    pub fn axscript_is_server_hook(&self, id: &str) -> bool {
        self.scripts
            .read()
            .as_ref()
            .map(|m| m.is_server_hook(id))
            .unwrap_or(false)
    }

    pub fn service_info_json(&self) -> Value {
        json!(self
            .service_configs
            .iter()
            .map(|e| e.value().name.clone())
            .collect::<Vec<_>>())
    }
}
