use crate::parser::{parse_command, tokenize};
use crate::registry::{format_agent_command_help, CommandStore, HookStore};
use crate::runtime::{
    invoke_handler_sync, invoke_post_hook_sync, invoke_pre_hook_sync,
    list_profile_scripts_with_content_sync, load_agent_script_sync, load_axscript_inner,
    load_user_script_sync, unload_user_script_sync, SharedEngineDeps, WorkerState,
};
use crate::types::{CommandBatch, ScriptBridge, ScriptInfo, ScriptWithContent};
use adaptix_protocol::{
    AxCommandBatch, SyncPacketAxScriptData, CONSOLE_OUT_LOCAL_ERROR, TYPE_AXSCRIPT_COMMANDS,
};
use parking_lot::RwLock;
use serde_json::Value;
use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::mpsc::{self, Sender, SyncSender};
use std::sync::Arc;

enum ScriptJob {
    LoadAgent {
        agent_name: String,
        ax_script: String,
        listeners: Vec<String>,
        reply: SyncSender<Result<(), String>>,
    },
    LoadAxScript {
        script_path: String,
        reply: SyncSender<Result<(), String>>,
    },
    LoadUser {
        name: String,
        script: String,
        reply: SyncSender<Result<(), String>>,
    },
    UnloadUser {
        name: String,
        reply: SyncSender<Result<(), String>>,
    },
    InvokePreHook {
        engine_id: u64,
        callback_id: u64,
        agent_id: String,
        cmdline: String,
        args: HashMap<String, Value>,
        reply: SyncSender<Result<(), String>>,
    },
    InvokePostHook {
        engine_id: u64,
        callback_id: u64,
        data: Value,
        reply: SyncSender<Result<Value, String>>,
    },
    InvokeHandler {
        engine_id: u64,
        callback_id: u64,
        data: Value,
        reply: SyncSender<Result<(), String>>,
    },
    ListProfileScripts {
        reply: SyncSender<Vec<ScriptWithContent>>,
    },
}

/// QuickJS-backed AxScript runtime manager (Phase 4 native Rust implementation).
pub struct ScriptManager {
    tx: Sender<ScriptJob>,
    deps: SharedEngineDeps,
}

impl ScriptManager {
    pub fn new(bridge: Arc<dyn ScriptBridge>) -> Result<Self, String> {
        let deps = SharedEngineDeps {
            bridge,
            command_store: Arc::new(CommandStore::new()),
            hook_store: Arc::new(HookStore::new()),
            global_allowed_roots: Arc::new(RwLock::new(Vec::new())),
            script_infos: Arc::new(RwLock::new(Vec::new())),
            agent_schemas: Arc::new(RwLock::new(HashMap::new())),
        };
        let (tx, rx) = mpsc::channel::<ScriptJob>();
        let (init_tx, init_rx) = mpsc::sync_channel::<Result<(), String>>(1);
        let deps_worker = deps.clone();

        std::thread::Builder::new()
            .name("adaptix-axscript-qjs".into())
            .spawn(move || {
                let state = match WorkerState::new(deps_worker) {
                    Ok(s) => {
                        let _ = init_tx.send(Ok(()));
                        Rc::new(RefCell::new(s))
                    }
                    Err(e) => {
                        let _ = init_tx.send(Err(e));
                        return;
                    }
                };
                while let Ok(job) = rx.recv() {
                    match job {
                        ScriptJob::LoadAgent {
                            agent_name,
                            ax_script,
                            listeners,
                            reply,
                        } => {
                            let _ = reply.send(load_agent_script_sync(
                                &state,
                                &agent_name,
                                &ax_script,
                                &listeners,
                            ));
                        }
                        ScriptJob::LoadAxScript { script_path, reply } => {
                            let _ = reply.send(load_axscript_inner(&state, &script_path, Vec::new()));
                        }
                        ScriptJob::LoadUser {
                            name,
                            script,
                            reply,
                        } => {
                            let _ = reply.send(load_user_script_sync(&state, &name, &script));
                        }
                        ScriptJob::UnloadUser { name, reply } => {
                            let _ = reply.send(unload_user_script_sync(&state, &name));
                        }
                        ScriptJob::InvokePreHook {
                            engine_id,
                            callback_id,
                            agent_id,
                            cmdline,
                            args,
                            reply,
                        } => {
                            let _ = reply.send(invoke_pre_hook_sync(
                                &state,
                                engine_id,
                                callback_id,
                                &agent_id,
                                &cmdline,
                                &args,
                            ));
                        }
                        ScriptJob::InvokePostHook {
                            engine_id,
                            callback_id,
                            data,
                            reply,
                        } => {
                            let _ = reply.send(invoke_post_hook_sync(
                                &state,
                                engine_id,
                                callback_id,
                                data,
                            ));
                        }
                        ScriptJob::InvokeHandler {
                            engine_id,
                            callback_id,
                            data,
                            reply,
                        } => {
                            let _ = reply.send(invoke_handler_sync(
                                &state,
                                engine_id,
                                callback_id,
                                data,
                            ));
                        }
                        ScriptJob::ListProfileScripts { reply } => {
                            let _ = reply.send(list_profile_scripts_with_content_sync(&state));
                        }
                    }
                }
            })
            .map_err(|e| format!("failed to spawn QuickJS worker thread: {}", e))?;

        init_rx
            .recv()
            .map_err(|_| "QuickJS worker init channel closed".to_string())??;
        Ok(Self { tx, deps })
    }

    pub fn set_global_allowed_roots(&self, entries: &[String]) {
        let mut roots = Vec::new();
        for e in entries {
            if e.trim().is_empty() {
                continue;
            }
            let p = PathBuf::from(e);
            let dir = if p.is_file() || p.extension().is_some() {
                p.parent().map(PathBuf::from).unwrap_or(p)
            } else {
                p
            };
            let canon = std::fs::canonicalize(&dir).unwrap_or(dir);
            if !roots.contains(&canon) {
                roots.push(canon);
            }
        }
        *self.deps.global_allowed_roots.write() = roots;
    }

    pub fn load_agent_script(
        &self,
        agent_name: &str,
        ax_script: &str,
        listeners: &[String],
    ) -> Result<(), String> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.tx
            .send(ScriptJob::LoadAgent {
                agent_name: agent_name.to_string(),
                ax_script: ax_script.to_string(),
                listeners: listeners.to_vec(),
                reply,
            })
            .map_err(|_| "axscript worker gone".to_string())?;
        rx.recv().map_err(|_| "axscript worker dropped".to_string())?
    }

    pub fn load_axscript(&self, script_path: &str) -> Result<(), String> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.tx
            .send(ScriptJob::LoadAxScript {
                script_path: script_path.to_string(),
                reply,
            })
            .map_err(|_| "axscript worker gone".to_string())?;
        rx.recv().map_err(|_| "axscript worker dropped".to_string())?
    }

    pub fn load_user_script(&self, name: &str, script: &str) -> Result<(), String> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.tx
            .send(ScriptJob::LoadUser {
                name: name.to_string(),
                script: script.to_string(),
                reply,
            })
            .map_err(|_| "axscript worker gone".to_string())?;
        rx.recv().map_err(|_| "axscript worker dropped".to_string())?
    }

    pub fn unload_user_script(&self, name: &str) -> Result<(), String> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.tx
            .send(ScriptJob::UnloadUser {
                name: name.to_string(),
                reply,
            })
            .map_err(|_| "axscript worker gone".to_string())?;
        rx.recv().map_err(|_| "axscript worker dropped".to_string())?
    }

    pub fn list_scripts(&self) -> Vec<ScriptInfo> {
        self.deps.script_infos.read().clone()
    }

    pub fn axscript_dirs(&self) -> Vec<String> {
        let infos = self.deps.script_infos.read();
        let mut set = BTreeSet::new();
        for info in infos.iter() {
            if info.script_type != "axscript" || info.path.is_empty() {
                continue;
            }
            if let Some(dir) = PathBuf::from(&info.path).parent() {
                let s = dir.to_string_lossy().into_owned();
                if !s.is_empty() && s != "." {
                    set.insert(s);
                }
            }
        }
        set.into_iter().collect()
    }

    pub fn get_commands_json(&self) -> Result<String, String> {
        let batches: Vec<CommandBatch> = self.deps.command_store.get_all_commands_ordered();
        serde_json::to_string(&batches).map_err(|e| e.to_string())
    }

    pub fn get_build_schema_json(
        &self,
        agent_name: &str,
        listener_type: &str,
    ) -> Result<(String, bool), String> {
        let map = self.deps.agent_schemas.read();
        let k1 = format!("{}|{}", agent_name, listener_type);
        let k2 = format!("{}|", agent_name);
        let Some(schema) = map.get(&k1).or_else(|| {
            if !listener_type.is_empty() {
                map.get(&k2)
            } else {
                None
            }
        }) else {
            return Ok(("{}".into(), false));
        };
        serde_json::to_string(schema)
            .map(|s| (s, true))
            .map_err(|e| e.to_string())
    }

    pub fn parse_and_execute(
        &self,
        agent_id: &str,
        username: &str,
        cmdline: &str,
    ) -> Result<(), String> {
        let ac = self.deps.bridge.agent_context(agent_id)?;
        let tokens = tokenize(cmdline);
        if let Some(first) = tokens.first() {
            if first.eq_ignore_ascii_case("help") {
                let help = format_agent_command_help(
                    &self.deps.command_store,
                    &ac.agent_name,
                    &ac.listener_reg_name,
                    ac.os,
                    &tokens[1..],
                );
                self.deps
                    .bridge
                    .console_message(agent_id, 0, cmdline, &help);
                return Ok(());
            }
        }

        let resolved = self.deps.command_store.resolve_from_cmdline(
            &ac.agent_name,
            &ac.listener_reg_name,
            ac.os,
            cmdline,
        )?;
        let mut parsed = parse_command(cmdline, &resolved)?;

        if !parsed.file_args.is_empty() {
            let roots = self.deps.global_allowed_roots.read().clone();
            for fa in &parsed.file_args {
                if fa.original_path.is_empty() {
                    if fa.required {
                        return Err(format!("missing required file argument: {}", fa.arg_name));
                    }
                    continue;
                }
                let canon = crate::runtime::validate_sandbox_path(&roots, &fa.original_path)?;
                let bytes = std::fs::read(&canon)
                    .map_err(|e| format!("failed to read '{}': {}", canon.display(), e))?;
                use base64::engine::general_purpose::STANDARD;
                use base64::Engine;
                parsed
                    .args
                    .insert(fa.arg_name.clone(), Value::String(STANDARD.encode(bytes)));
            }
        }

        let cmd_def = resolved.effective_command().clone();
        if cmd_def.has_pre_hook {
            if let Some(cb_id) = cmd_def.pre_hook_id {
                let (reply, rx) = mpsc::sync_channel(1);
                self.tx
                    .send(ScriptJob::InvokePreHook {
                        engine_id: resolved.engine_id,
                        callback_id: cb_id,
                        agent_id: agent_id.to_string(),
                        cmdline: cmdline.to_string(),
                        args: parsed.args,
                        reply,
                    })
                    .map_err(|_| "axscript worker gone".to_string())?;
                if let Err(err) = rx.recv().map_err(|_| "axscript worker dropped".to_string())? {
                    self.deps.bridge.console_error_command(
                        agent_id,
                        username,
                        cmdline,
                        &err,
                        "",
                        "",
                    );
                }
                return Ok(());
            }
        }

        let hook_id = if cmd_def.has_post_hook {
            cmd_def
                .post_hook_id
                .map(|cb| {
                    self.deps
                        .hook_store
                        .register_post_hook(resolved.engine_id, cb, agent_id, "server")
                })
                .unwrap_or_default()
        } else {
            String::new()
        };
        let handler_id = if cmd_def.has_handler {
            cmd_def
                .handler_id
                .map(|cb| {
                    self.deps
                        .hook_store
                        .register_handler(resolved.engine_id, cb, agent_id, "server")
                })
                .unwrap_or_default()
        } else {
            String::new()
        };

        self.deps.bridge.agent_command(
            &ac.agent_name,
            agent_id,
            username,
            &hook_id,
            &handler_id,
            cmdline,
            false,
            parsed.args,
        )
    }

    pub fn resolve_hooks(
        &self,
        agent_name: &str,
        agent_id: &str,
        listener_reg_name: &str,
        os: i32,
        cmdline: &str,
        args: &HashMap<String, Value>,
    ) -> Result<(String, String, bool), String> {
        let Ok(resolved) = self.deps.command_store.resolve_from_cmdline(
            agent_name,
            listener_reg_name,
            os,
            cmdline,
        ) else {
            return Ok((String::new(), String::new(), false));
        };

        let cmd_def = resolved.effective_command().clone();
        if cmd_def.has_pre_hook {
            if let Some(cb_id) = cmd_def.pre_hook_id {
                let (reply, rx) = mpsc::sync_channel(1);
                self.tx
                    .send(ScriptJob::InvokePreHook {
                        engine_id: resolved.engine_id,
                        callback_id: cb_id,
                        agent_id: agent_id.to_string(),
                        cmdline: cmdline.to_string(),
                        args: args.clone(),
                        reply,
                    })
                    .map_err(|_| "axscript worker gone".to_string())?;
                rx.recv()
                    .map_err(|_| "axscript worker dropped".to_string())??;
                return Ok((String::new(), String::new(), true));
            }
        }

        let hook_id = if cmd_def.has_post_hook {
            cmd_def
                .post_hook_id
                .map(|cb| {
                    self.deps
                        .hook_store
                        .register_post_hook(resolved.engine_id, cb, agent_id, "server")
                })
                .unwrap_or_default()
        } else {
            String::new()
        };
        let handler_id = if cmd_def.has_handler {
            cmd_def
                .handler_id
                .map(|cb| {
                    self.deps
                        .hook_store
                        .register_handler(resolved.engine_id, cb, agent_id, "server")
                })
                .unwrap_or_default()
        } else {
            String::new()
        };
        Ok((hook_id, handler_id, false))
    }

    pub fn exec_post_hook(&self, hook_id: &str, data: Value) -> Result<Value, String> {
        let Some(hook) = self.deps.hook_store.get_post_hook(hook_id) else {
            return Ok(data);
        };
        let (reply, rx) = mpsc::sync_channel(1);
        self.tx
            .send(ScriptJob::InvokePostHook {
                engine_id: hook.engine_id,
                callback_id: hook.callback_id,
                data,
                reply,
            })
            .map_err(|_| "axscript worker gone".to_string())?;
        rx.recv().map_err(|_| "axscript worker dropped".to_string())?
    }

    pub fn exec_handler(&self, handler_id: &str, data: Value) -> Result<(), String> {
        let Some(hook) = self.deps.hook_store.get_handler(handler_id) else {
            return Ok(());
        };
        let (reply, rx) = mpsc::sync_channel(1);
        self.tx
            .send(ScriptJob::InvokeHandler {
                engine_id: hook.engine_id,
                callback_id: hook.callback_id,
                data,
                reply,
            })
            .map_err(|_| "axscript worker gone".to_string())?;
        rx.recv().map_err(|_| "axscript worker dropped".to_string())?
    }

    pub fn remove_post_hook(&self, hook_id: &str) {
        self.deps.hook_store.remove_post_hook(hook_id);
    }

    pub fn remove_handler(&self, handler_id: &str) {
        self.deps.hook_store.remove_handler(handler_id);
    }

    pub fn is_server_hook(&self, id: &str) -> bool {
        self.deps.hook_store.get_post_hook(id).is_some()
            || self.deps.hook_store.get_handler(id).is_some()
    }

    pub fn get_agent_command_groups(&self, agent_name: &str) -> Vec<AxCommandBatch> {
        self.deps
            .command_store
            .get_agent_command_batches_wire(agent_name)
    }

    pub fn presync_axscript_data(&self) -> Vec<SyncPacketAxScriptData> {
        let (reply, rx) = mpsc::sync_channel(1);
        if self
            .tx
            .send(ScriptJob::ListProfileScripts { reply })
            .is_err()
        {
            return Vec::new();
        }
        let scripts = rx.recv().unwrap_or_default();
        let batches = self.deps.command_store.get_profile_and_user_commands();
        if scripts.is_empty() && batches.is_empty() {
            return Vec::new();
        }

        let mut map: HashMap<String, (String, Vec<AxCommandBatch>)> = HashMap::new();
        for s in scripts {
            map.insert(s.name, (s.script, Vec::new()));
        }
        for b in batches {
            for g in b.groups {
                let sname = if g.script_name.is_empty() {
                    "_unknown_".to_string()
                } else {
                    g.script_name.clone()
                };
                if let Ok(json_str) = serde_json::to_string(&vec![g]) {
                    let entry = map
                        .entry(sname)
                        .or_insert_with(|| (String::new(), Vec::new()));
                    entry.1.push(AxCommandBatch {
                        agent: b.agent.clone(),
                        listener: b.listener.clone(),
                        os: b.os,
                        commands: Value::String(json_str),
                    });
                }
            }
        }

        map.into_iter()
            .map(|(name, (content, groups))| SyncPacketAxScriptData {
                sp_type: TYPE_AXSCRIPT_COMMANDS,
                name,
                content,
                groups,
            })
            .collect()
    }

    pub fn format_console_error_note(
        &self,
        agent_id: &str,
        cmdline: &str,
        err: &str,
    ) {
        self.deps
            .bridge
            .console_message(agent_id, CONSOLE_OUT_LOCAL_ERROR, cmdline, err);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::AgentContextInfo;
    use parking_lot::Mutex;

    struct MockBridge {
        commands: Mutex<Vec<(String, String, HashMap<String, Value>)>>,
    }

    impl ScriptBridge for MockBridge {
        fn agent_context(&self, agent_id: &str) -> Result<AgentContextInfo, String> {
            Ok(AgentContextInfo {
                agent_name: "beacon".into(),
                listener_reg_name: "BeaconHTTP".into(),
                os: crate::types::OS_WINDOWS,
            })
        }
        fn agents(&self) -> Value { Value::Object(Default::default()) }
        fn agent_info(&self, _: &str, prop: &str) -> Value {
            if prop == "arch" { Value::String("x64".into()) } else { Value::Null }
        }
        fn agent_ids(&self) -> Vec<String> { vec!["aabbccdd".into()] }
        fn agent_mark(&self, _: &str) -> String { String::new() }
        fn credentials(&self) -> Value { Value::Array(vec![]) }
        fn targets(&self) -> Value { Value::Array(vec![]) }
        fn downloads(&self) -> Value { Value::Array(vec![]) }
        fn screenshots(&self) -> Value { Value::Array(vec![]) }
        fn tunnels(&self) -> Value { Value::Array(vec![]) }
        fn interfaces(&self) -> Vec<String> { vec![] }
        fn credentials_add(&self, _: Vec<Value>) -> Result<(), String> { Ok(()) }
        fn targets_add(&self, _: Vec<Value>) -> Result<(), String> { Ok(()) }
        fn agent_remove(&self, _: Vec<String>) -> Result<(), String> { Ok(()) }
        fn agent_set_tag(&self, _: Vec<String>, _: String) -> Result<(), String> { Ok(()) }
        fn agent_set_mark(&self, _: Vec<String>, _: String) -> Result<(), String> { Ok(()) }
        fn agent_set_color(&self, _: Vec<String>, _: String, _: String, _: bool) -> Result<(), String> { Ok(()) }
        fn agent_update_data(&self, _: &str, _: Value) -> Result<(), String> { Ok(()) }
        fn agent_command(
            &self,
            _: &str,
            agent_id: &str,
            _: &str,
            _: &str,
            _: &str,
            cmdline: &str,
            _: bool,
            args: HashMap<String, Value>,
        ) -> Result<(), String> {
            self.commands
                .lock()
                .push((agent_id.to_string(), cmdline.to_string(), args));
            Ok(())
        }
        fn console_message(&self, _: &str, _: i32, _: &str, _: &str) {}
        fn console_error_command(&self, _: &str, _: &str, _: &str, _: &str, _: &str, _: &str) {}
        fn service_command(&self, _: &str, _: &str, _: &str, _: &str) {}
        fn log(&self, _: &str) {}
        fn log_error(&self, _: &str) {}
    }

    #[test]
    fn quickjs_user_script_command_and_prehook() {
        let bridge = Arc::new(MockBridge {
            commands: Mutex::new(Vec::new()),
        });
        let mgr = ScriptManager::new(bridge.clone()).unwrap();
        let agent_js = r#"
            function RegisterCommands(lt) {
                let b = ax.create_command("echo", "Echo", "echo hi");
                b.addArgString("msg", true);
                let g = ax.create_commands_group("core", [b]);
                return { commands_windows: g };
            }
            function BuildSchema(lt) {
                return { arch: ["x64", "x86"] };
            }
        "#;
        mgr.load_agent_script("beacon", agent_js, &["BeaconHTTP".into()])
            .unwrap();

        let (schema, declared) = mgr.get_build_schema_json("beacon", "BeaconHTTP").unwrap();
        assert!(declared);
        assert!(schema.contains("x64"));

        let user_js = r#"
            var metadata = { name: "test-kit" };
            var c = ax.create_command("sayhi", "Say hi", "sayhi world");
            c.addArgString("who", true);
            c.setPreHook(function(id, cmdline, parsed) {
                ax.execute_alias(id, cmdline, "echo " + parsed["who"], "aliased");
            });
            var g = ax.create_commands_group("test", [c]);
            ax.register_commands_group(g, ["beacon"], ["windows"]);
        "#;
        mgr.load_user_script("test-kit", user_js).unwrap();
        mgr.parse_and_execute("aabbccdd", "op", "sayhi world").unwrap();

        let cmds = bridge.commands.lock();
        assert_eq!(cmds.len(), 1);
        assert_eq!(cmds[0].1, "sayhi world");
        assert_eq!(cmds[0].2.get("msg").and_then(|v| v.as_str()), Some("world"));
    }
}
