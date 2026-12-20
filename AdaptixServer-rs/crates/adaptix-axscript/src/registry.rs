use crate::parser::tokenize;
use crate::types::{
    CommandBatch, CommandDef, CommandGroup, ResolvedCommand, SourceType, OS_LINUX, OS_MAC,
    OS_WINDOWS,
};
use adaptix_protocol::{AxCommandBatch, CommandGroup as _};
use parking_lot::RwLock;
use serde_json::Value;
use std::collections::HashMap;
use uuid::Uuid;

#[derive(Default)]
pub struct CommandRegistry {
    // agent -> listener -> os -> groups
    groups: RwLock<HashMap<String, HashMap<String, HashMap<i32, Vec<CommandGroup>>>>>,
    engines: RwLock<HashMap<String, u64>>,
}

impl CommandRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_groups(
        &self,
        agent_name: &str,
        listener: &str,
        os: i32,
        mut new_groups: Vec<CommandGroup>,
        engine_id: u64,
    ) {
        for g in &mut new_groups {
            g.engine_id = engine_id;
            for c in &mut g.commands {
                c.engine_id = engine_id;
                for sub in &mut c.subcommands {
                    sub.engine_id = engine_id;
                }
            }
        }
        let mut map = self.groups.write();
        let entry = map
            .entry(agent_name.to_string())
            .or_default()
            .entry(listener.to_string())
            .or_default()
            .entry(os)
            .or_default();
        entry.extend(new_groups);
        self.engines.write().insert(agent_name.to_string(), engine_id);
    }

    pub fn unregister_by_script_name(&self, script_name: &str) {
        let mut map = self.groups.write();
        map.retain(|_, listener_map| {
            listener_map.retain(|_, os_map| {
                os_map.retain(|_, groups| {
                    groups.retain(|g| g.script_name != script_name);
                    !groups.is_empty()
                });
                !os_map.is_empty()
            });
            !listener_map.is_empty()
        });
    }

    pub fn resolve(
        &self,
        agent_name: &str,
        listener: &str,
        os: i32,
        command_name: &str,
    ) -> Option<ResolvedCommand> {
        let map = self.groups.read();
        let listener_map = map.get(agent_name)?;
        if !listener.is_empty() {
            if let Some(os_map) = listener_map.get(listener) {
                if let Some(groups) = os_map.get(&os) {
                    if let Some(res) = resolve_in_groups(groups, command_name) {
                        return Some(res);
                    }
                }
            }
        }
        if let Some(os_map) = listener_map.get("") {
            if let Some(groups) = os_map.get(&os) {
                return resolve_in_groups(groups, command_name);
            }
        }
        None
    }

    pub fn resolve_subcommand(
        &self,
        agent_name: &str,
        listener: &str,
        os: i32,
        command_name: &str,
        subcommand_name: &str,
    ) -> Option<ResolvedCommand> {
        let map = self.groups.read();
        let listener_map = map.get(agent_name)?;
        if !listener.is_empty() {
            if let Some(os_map) = listener_map.get(listener) {
                if let Some(groups) = os_map.get(&os) {
                    if let Some(res) = resolve_sub_in_groups(groups, command_name, subcommand_name)
                    {
                        return Some(res);
                    }
                }
            }
        }
        if let Some(os_map) = listener_map.get("") {
            if let Some(groups) = os_map.get(&os) {
                return resolve_sub_in_groups(groups, command_name, subcommand_name);
            }
        }
        None
    }

    pub fn get_commands_for_agent(
        &self,
        agent_name: &str,
        listener: &str,
        os: i32,
    ) -> Vec<CommandGroup> {
        let map = self.groups.read();
        let Some(listener_map) = map.get(agent_name) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if !listener.is_empty() {
            if let Some(os_map) = listener_map.get(listener) {
                if let Some(groups) = os_map.get(&os) {
                    out.extend(groups.clone());
                }
            }
        }
        if let Some(os_map) = listener_map.get("") {
            if let Some(groups) = os_map.get(&os) {
                out.extend(groups.clone());
            }
        }
        out
    }

    pub fn snapshot_batches(&self, source: SourceType) -> Vec<CommandBatch> {
        let map = self.groups.read();
        let mut out = Vec::new();
        for (agent, listener_map) in map.iter() {
            for (listener, os_map) in listener_map.iter() {
                for (&os, groups) in os_map.iter() {
                    if !groups.is_empty() {
                        out.push(CommandBatch {
                            source,
                            agent: agent.clone(),
                            listener: listener.clone(),
                            os,
                            groups: groups.clone(),
                        });
                    }
                }
            }
        }
        out
    }

    pub fn snapshot_agent_batches(&self, agent_name: &str) -> Vec<CommandBatch> {
        let map = self.groups.read();
        let Some(listener_map) = map.get(agent_name) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (listener, os_map) in listener_map.iter() {
            for (&os, groups) in os_map.iter() {
                if !groups.is_empty() {
                    out.push(CommandBatch {
                        source: SourceType::Agent,
                        agent: agent_name.to_string(),
                        listener: listener.clone(),
                        os,
                        groups: groups.clone(),
                    });
                }
            }
        }
        out
    }
}

fn resolve_in_groups(groups: &[CommandGroup], command_name: &str) -> Option<ResolvedCommand> {
    for g in groups {
        for c in &g.commands {
            if c.name == command_name {
                return Some(ResolvedCommand {
                    group: g.clone(),
                    command: c.clone(),
                    subcommand: None,
                    engine_id: g.engine_id,
                });
            }
        }
    }
    None
}

fn resolve_sub_in_groups(
    groups: &[CommandGroup],
    command_name: &str,
    subcommand_name: &str,
) -> Option<ResolvedCommand> {
    for g in groups {
        for c in &g.commands {
            if c.name == command_name {
                for sub in &c.subcommands {
                    if sub.name == subcommand_name {
                        return Some(ResolvedCommand {
                            group: g.clone(),
                            command: c.clone(),
                            subcommand: Some(sub.clone()),
                            engine_id: g.engine_id,
                        });
                    }
                }
                return None;
            }
        }
    }
    None
}

pub struct CommandStore {
    pub agent_registry: CommandRegistry,
    pub profile_registry: CommandRegistry,
    pub user_registry: CommandRegistry,
}

impl CommandStore {
    pub fn new() -> Self {
        Self {
            agent_registry: CommandRegistry::new(),
            profile_registry: CommandRegistry::new(),
            user_registry: CommandRegistry::new(),
        }
    }

    pub fn registry(&self, source: SourceType) -> &CommandRegistry {
        match source {
            SourceType::Agent => &self.agent_registry,
            SourceType::Profile => &self.profile_registry,
            SourceType::User => &self.user_registry,
        }
    }

    pub fn register_groups(
        &self,
        source: SourceType,
        agent_name: &str,
        listener: &str,
        os: i32,
        groups: Vec<CommandGroup>,
        engine_id: u64,
    ) {
        self.registry(source)
            .register_groups(agent_name, listener, os, groups, engine_id);
    }

    pub fn unregister_by_script_name(&self, source: SourceType, script_name: &str) {
        self.registry(source).unregister_by_script_name(script_name);
    }

    pub fn resolve(
        &self,
        agent_name: &str,
        listener: &str,
        os: i32,
        command_name: &str,
    ) -> Option<ResolvedCommand> {
        self.agent_registry
            .resolve(agent_name, listener, os, command_name)
            .or_else(|| {
                self.profile_registry
                    .resolve(agent_name, listener, os, command_name)
            })
            .or_else(|| {
                self.user_registry
                    .resolve(agent_name, listener, os, command_name)
            })
    }

    pub fn resolve_subcommand(
        &self,
        agent_name: &str,
        listener: &str,
        os: i32,
        command_name: &str,
        subcommand_name: &str,
    ) -> Option<ResolvedCommand> {
        self.agent_registry
            .resolve_subcommand(agent_name, listener, os, command_name, subcommand_name)
            .or_else(|| {
                self.profile_registry.resolve_subcommand(
                    agent_name,
                    listener,
                    os,
                    command_name,
                    subcommand_name,
                )
            })
            .or_else(|| {
                self.user_registry.resolve_subcommand(
                    agent_name,
                    listener,
                    os,
                    command_name,
                    subcommand_name,
                )
            })
    }

    pub fn resolve_from_cmdline(
        &self,
        agent_name: &str,
        listener: &str,
        os: i32,
        cmdline: &str,
    ) -> Result<ResolvedCommand, String> {
        let tokens = tokenize(cmdline);
        if tokens.is_empty() {
            return Err("empty command line".into());
        }
        let cmd_name = &tokens[0];
        let resolved = self
            .resolve(agent_name, listener, os, cmd_name)
            .ok_or_else(|| {
                format!(
                    "command '{}' not found for agent '{}' os={}",
                    cmd_name, agent_name, os
                )
            })?;

        if !resolved.command.subcommands.is_empty() {
            if tokens.len() < 2 {
                return Err(format!("subcommand required for '{}'", cmd_name));
            }
            let sub_name = &tokens[1];
            return self
                .resolve_subcommand(agent_name, listener, os, cmd_name, sub_name)
                .ok_or_else(|| {
                    format!(
                        "subcommand '{}' not found for command '{}'",
                        sub_name, cmd_name
                    )
                });
        }
        Ok(resolved)
    }

    pub fn get_commands_for_agent(
        &self,
        agent_name: &str,
        listener: &str,
        os: i32,
    ) -> Vec<CommandGroup> {
        let mut out = self
            .agent_registry
            .get_commands_for_agent(agent_name, listener, os);
        out.extend(
            self.profile_registry
                .get_commands_for_agent(agent_name, listener, os),
        );
        out.extend(
            self.user_registry
                .get_commands_for_agent(agent_name, listener, os),
        );
        out
    }

    pub fn get_all_commands_ordered(&self) -> Vec<CommandBatch> {
        let mut out = self.agent_registry.snapshot_batches(SourceType::Agent);
        out.extend(self.profile_registry.snapshot_batches(SourceType::Profile));
        out.extend(self.user_registry.snapshot_batches(SourceType::User));
        out
    }

    pub fn get_profile_and_user_commands(&self) -> Vec<CommandBatch> {
        let mut out = self.profile_registry.snapshot_batches(SourceType::Profile);
        out.extend(self.user_registry.snapshot_batches(SourceType::User));
        out
    }

    pub fn get_agent_command_batches_wire(&self, agent_name: &str) -> Vec<AxCommandBatch> {
        self.agent_registry
            .snapshot_agent_batches(agent_name)
            .into_iter()
            .filter_map(|b| {
                let s = serde_json::to_string(&b.groups).ok()?;
                Some(AxCommandBatch {
                    agent: b.agent,
                    listener: b.listener,
                    os: b.os,
                    commands: Value::String(s),
                })
            })
            .collect()
    }
}

impl Default for CommandStore {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone)]
pub struct PendingHook {
    pub id: String,
    pub engine_id: u64,
    pub callback_id: u64,
    pub agent_id: String,
    pub client: String,
}

#[derive(Default)]
pub struct HookStore {
    post_hooks: RwLock<HashMap<String, PendingHook>>,
    handlers: RwLock<HashMap<String, PendingHook>>,
}

impl HookStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_post_hook(
        &self,
        engine_id: u64,
        callback_id: u64,
        agent_id: &str,
        client: &str,
    ) -> String {
        let id = Uuid::new_v4().simple().to_string()[..8].to_string();
        self.post_hooks.write().insert(
            id.clone(),
            PendingHook {
                id: id.clone(),
                engine_id,
                callback_id,
                agent_id: agent_id.to_string(),
                client: client.to_string(),
            },
        );
        id
    }

    pub fn register_handler(
        &self,
        engine_id: u64,
        callback_id: u64,
        agent_id: &str,
        client: &str,
    ) -> String {
        let id = Uuid::new_v4().simple().to_string()[..8].to_string();
        self.handlers.write().insert(
            id.clone(),
            PendingHook {
                id: id.clone(),
                engine_id,
                callback_id,
                agent_id: agent_id.to_string(),
                client: client.to_string(),
            },
        );
        id
    }

    pub fn get_post_hook(&self, hook_id: &str) -> Option<PendingHook> {
        self.post_hooks.read().get(hook_id).cloned()
    }

    pub fn get_handler(&self, handler_id: &str) -> Option<PendingHook> {
        self.handlers.read().get(handler_id).cloned()
    }

    pub fn remove_post_hook(&self, hook_id: &str) {
        self.post_hooks.write().remove(hook_id);
    }

    pub fn remove_handler(&self, handler_id: &str) {
        self.handlers.write().remove(handler_id);
    }
}

pub fn format_agent_command_help(
    store: &CommandStore,
    agent_name: &str,
    listener: &str,
    os: i32,
    parts: &[String],
) -> String {
    let groups = store.get_commands_for_agent(agent_name, listener, os);
    if groups.is_empty() {
        return "No commands registered for this agent".into();
    }

    let mut out = String::new();
    let total_width = 24usize;
    if parts.is_empty() {
        for g in &groups {
            out.push('\n');
            let src = if g.source.is_empty() {
                &g.script_name
            } else {
                &g.source
            };
            if src.is_empty() {
                out.push_str(&format!("  Group - {}\n", g.group_name));
            } else {
                out.push_str(&format!("  Group - {} ({})\n", g.group_name, src));
            }
            for c in &g.commands {
                if c.subcommands.is_empty() {
                    let pad = total_width.saturating_sub(c.name.len()).max(2);
                    out.push_str(&format!("    {}{}{}\n", c.name, " ".repeat(pad), c.description));
                } else {
                    for sub in &c.subcommands {
                        let full = format!("{} {}", c.name, sub.name);
                        let pad = total_width.saturating_sub(full.len()).max(2);
                        out.push_str(&format!("    {}{}{}\n", full, " ".repeat(pad), sub.description));
                    }
                }
            }
        }
        return out;
    }

    let cmd_target = &parts[0];
    let sub_target = parts.get(1);
    for g in &groups {
        for c in &g.commands {
            if c.name == *cmd_target {
                if let Some(sub_name) = sub_target {
                    for sub in &c.subcommands {
                        if sub.name == *sub_name {
                            return format_single_command_help(sub, Some(&c.name));
                        }
                    }
                }
                return format_single_command_help(c, None);
            }
        }
    }
    format!("Unknown command: {}", cmd_target)
}

fn format_single_command_help(cmd: &CommandDef, parent: Option<&str>) -> String {
    let full = match parent {
        Some(p) => format!("{} {}", p, cmd.name),
        None => cmd.name.clone(),
    };
    let mut s = format!("Command: {}\n", full);
    if !cmd.description.is_empty() {
        s.push_str(&format!("Description: {}\n", cmd.description));
    }
    if !cmd.example.is_empty() {
        s.push_str(&format!("Example: {}\n", cmd.example));
    }
    if !cmd.args.is_empty() {
        s.push_str("Arguments:\n");
        for a in &cmd.args {
            let label = if a.flag { &a.mark } else { &a.name };
            s.push_str(&format!("  {} ({}): {}\n", label, a.arg_type, a.description));
        }
    }
    s
}

pub fn default_os_list() -> Vec<i32> {
    vec![OS_WINDOWS, OS_LINUX, OS_MAC]
}
