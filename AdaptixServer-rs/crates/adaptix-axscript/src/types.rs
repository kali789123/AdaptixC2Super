use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;

pub const ARG_TYPE_STRING: &str = "STRING";
pub const ARG_TYPE_INT: &str = "INT";
pub const ARG_TYPE_BOOL: &str = "BOOL";
pub const ARG_TYPE_FILE: &str = "FILE";

pub const OS_UNKNOWN: i32 = 0;
pub const OS_WINDOWS: i32 = 1;
pub const OS_LINUX: i32 = 2;
pub const OS_MAC: i32 = 3;

pub fn os_from_string(s: &str) -> i32 {
    match s.to_ascii_lowercase().as_str() {
        "windows" | "win" => OS_WINDOWS,
        "linux" => OS_LINUX,
        "macos" | "mac" | "darwin" => OS_MAC,
        _ => OS_UNKNOWN,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(into = "i32", try_from = "i32")]
pub enum SourceType {
    Agent = 0,
    Profile = 1,
    User = 2,
}

impl From<SourceType> for i32 {
    fn from(s: SourceType) -> Self {
        s as i32
    }
}

impl TryFrom<i32> for SourceType {
    type Error = String;
    fn try_from(v: i32) -> Result<Self, Self::Error> {
        match v {
            0 => Ok(Self::Agent),
            1 => Ok(Self::Profile),
            2 => Ok(Self::User),
            other => Err(format!("invalid SourceType: {}", other)),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ArgumentDef {
    #[serde(rename = "type")]
    pub arg_type: String,
    pub name: String,
    pub required: bool,
    pub flag: bool,
    pub mark: String,
    pub description: String,
    pub default_used: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_value: Option<Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CommandDef {
    pub name: String,
    pub message: String,
    pub description: String,
    pub example: String,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub args: Vec<ArgumentDef>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub subcommands: Vec<CommandDef>,

    pub has_pre_hook: bool,
    pub has_post_hook: bool,
    pub has_handler: bool,

    #[serde(skip)]
    pub engine_id: u64,
    #[serde(skip)]
    pub pre_hook_id: Option<u64>,
    #[serde(skip)]
    pub post_hook_id: Option<u64>,
    #[serde(skip)]
    pub handler_id: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CommandGroup {
    pub group_name: String,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub group_description: String,
    pub script_name: String,
    pub commands: Vec<CommandDef>,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub source: String,
    #[serde(skip)]
    pub engine_id: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandBatch {
    pub source: SourceType,
    pub agent: String,
    pub listener: String,
    pub os: i32,
    pub groups: Vec<CommandGroup>,
}

#[derive(Debug, Clone)]
pub struct ResolvedCommand {
    pub group: CommandGroup,
    pub command: CommandDef,
    pub subcommand: Option<CommandDef>,
    pub engine_id: u64,
}

impl ResolvedCommand {
    pub fn effective_command(&self) -> &CommandDef {
        self.subcommand.as_ref().unwrap_or(&self.command)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FileArgInfo {
    pub arg_name: String,
    pub original_path: String,
    pub required: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ParsedCommand {
    pub command: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subcommand: Option<String>,
    pub args: HashMap<String, Value>,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub message: String,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub file_args: Vec<FileArgInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScriptInfo {
    pub name: String,
    #[serde(rename = "type")]
    pub script_type: String,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub agent_name: String,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub path: String,
}

#[derive(Debug, Clone)]
pub struct ScriptWithContent {
    pub name: String,
    pub script: String,
}

#[derive(Debug, Clone)]
pub struct AgentContextInfo {
    pub agent_name: String,
    pub listener_reg_name: String,
    pub os: i32,
}

/// Callback bridge implemented by `adaptix-core::Teamserver` for JS `ax.*` invocations.
pub trait ScriptBridge: Send + Sync + 'static {
    fn agent_context(&self, agent_id: &str) -> Result<AgentContextInfo, String>;
    fn agents(&self) -> Value;
    fn agent_info(&self, agent_id: &str, property: &str) -> Value;
    fn agent_ids(&self) -> Vec<String>;
    fn agent_mark(&self, agent_id: &str) -> String;
    fn credentials(&self) -> Value;
    fn targets(&self) -> Value;
    fn downloads(&self) -> Value;
    fn screenshots(&self) -> Value;
    fn tunnels(&self) -> Value;
    fn interfaces(&self) -> Vec<String>;

    fn credentials_add(&self, creds: Vec<Value>) -> Result<(), String>;
    fn targets_add(&self, targets: Vec<Value>) -> Result<(), String>;
    fn agent_remove(&self, agent_ids: Vec<String>) -> Result<(), String>;
    fn agent_set_tag(&self, agent_ids: Vec<String>, tag: String) -> Result<(), String>;
    fn agent_set_mark(&self, agent_ids: Vec<String>, mark: String) -> Result<(), String>;
    fn agent_set_color(
        &self,
        agent_ids: Vec<String>,
        bg: String,
        fg: String,
        reset: bool,
    ) -> Result<(), String>;
    fn agent_update_data(&self, agent_id: &str, update_data: Value) -> Result<(), String>;

    #[allow(clippy::too_many_arguments)]
    fn agent_command(
        &self,
        agent_name: &str,
        agent_id: &str,
        client_name: &str,
        hook_id: &str,
        handler_id: &str,
        cmdline: &str,
        ui: bool,
        args: HashMap<String, Value>,
    ) -> Result<(), String>;

    fn console_message(&self, agent_id: &str, msg_type: i32, message: &str, clear_text: &str);
    fn console_error_command(
        &self,
        agent_id: &str,
        client: &str,
        cmdline: &str,
        message: &str,
        hook_id: &str,
        handler_id: &str,
    );
    fn service_command(&self, service: &str, operator: &str, command: &str, args: &str);
    fn log(&self, message: &str);
    fn log_error(&self, message: &str);
}
