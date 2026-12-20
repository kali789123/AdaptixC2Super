use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;

#[derive(Debug, Clone, Deserialize)]
pub struct LoginRequest {
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub version: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct LoginResponse {
    pub access_token: String,
    pub refresh_token: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SubscribeRequest {
    #[serde(default)]
    pub categories: Vec<String>,
    #[serde(default)]
    pub console_team_mode: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct OtpGenerateRequest {
    #[serde(rename = "type", default)]
    pub otp_type: String,
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub data: Value,
    #[serde(default)]
    pub client_type: Option<u8>,
    #[serde(default)]
    pub console_team_mode: Option<bool>,
    #[serde(default)]
    pub subscriptions: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ListenerCreateRequest {
    #[serde(default)]
    pub name: String,
    #[serde(rename = "type", default)]
    pub config_type: String,
    #[serde(default)]
    pub config: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ListenerStopRequest {
    #[serde(default)]
    pub name: String,
    #[serde(rename = "type", default)]
    pub config_type: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AgentGenerateRequest {
    #[serde(default)]
    pub agent: String,
    #[serde(rename = "listener_name", alias = "listeners", default)]
    pub listener_name: Vec<String>,
    #[serde(default)]
    pub config: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AgentBuildSchemaRequest {
    #[serde(default)]
    pub agent: String,
    #[serde(default)]
    pub listener_type: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AgentCommandExecuteRequest {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub cmdline: String,
    #[serde(rename = "ax_hook_id", alias = "hook_id", default)]
    pub hook_id: String,
    #[serde(rename = "ax_handler_id", alias = "handler_id", default)]
    pub handler_id: String,
    #[serde(default)]
    pub ui: bool,
    #[serde(default)]
    pub wait_answer: bool,
    #[serde(default)]
    pub data: String,
    #[serde(default)]
    pub args: HashMap<String, Value>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AgentCommandFileRequest {
    #[serde(default)]
    pub object_id: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AgentCommandRawRequest {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub cmdline: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AgentUpdateDataRequest {
    #[serde(default)]
    pub agent_id: String,
    pub internal_ip: Option<String>,
    pub external_ip: Option<String>,
    pub gmt_offset: Option<i32>,
    pub acp: Option<i32>,
    #[serde(rename = "oemcp")]
    pub oem_cp: Option<i32>,
    pub pid: Option<String>,
    pub tid: Option<String>,
    pub arch: Option<String>,
    pub elevated: Option<bool>,
    pub process: Option<String>,
    pub os: Option<i32>,
    pub os_desc: Option<String>,
    pub domain: Option<String>,
    pub computer: Option<String>,
    pub username: Option<String>,
    pub impersonated: Option<String>,
    pub tags: Option<String>,
    pub mark: Option<String>,
    pub color: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AgentIdArrayRequest {
    #[serde(default)]
    pub agent_id_array: Vec<String>,
    #[serde(default)]
    pub tag: String,
    #[serde(default)]
    pub mark: String,
    #[serde(default)]
    pub bc: String,
    #[serde(default)]
    pub fc: String,
    #[serde(default)]
    pub reset: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TaskCancelOrDeleteRequest {
    #[serde(default)]
    pub agent_id: String,
    #[serde(default)]
    pub tasks_array: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AgentTaskHookRequest {
    #[serde(rename = "a_id", default)]
    pub agent_id: String,
    #[serde(rename = "a_task_id", default)]
    pub task_id: String,
    #[serde(rename = "a_hook_id", default)]
    pub hook_id: String,
    #[serde(rename = "a_job_index", default)]
    pub job_index: i32,
    #[serde(rename = "a_msg_type", default)]
    pub message_type: i32,
    #[serde(rename = "a_message", default)]
    pub message: String,
    #[serde(rename = "a_text", default)]
    pub text: String,
    #[serde(rename = "a_completed", default)]
    pub completed: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AgentTaskSaveRequest {
    #[serde(default)]
    pub agent_id: String,
    #[serde(default)]
    pub command_line: String,
    #[serde(default)]
    pub message_type: i32,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub clear_text: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ChatSendRequest {
    #[serde(default)]
    pub message: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServiceCallRequest {
    #[serde(default)]
    pub service: String,
    #[serde(alias = "function", default)]
    pub command: String,
    #[serde(default)]
    pub args: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AxScriptLoadRequest {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub script: String,
    #[serde(default)]
    pub manage_password: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AxScriptUnloadRequest {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub manage_password: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DownloadSyncRequest {
    #[serde(default)]
    pub file_id: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DownloadDeleteRequest {
    #[serde(default)]
    pub file_id_array: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ScreenshotRemoveRequest {
    #[serde(default)]
    pub screen_id_array: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ScreenshotNoteRequest {
    #[serde(default)]
    pub screen_id_array: Vec<String>,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CredsAddRequest {
    #[serde(default)]
    pub creds: Vec<Value>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CredsEditRequest {
    #[serde(default)]
    pub cred_id: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub realm: String,
    #[serde(rename = "type", default)]
    pub cred_type: String,
    #[serde(default)]
    pub tag: String,
    #[serde(default)]
    pub storage: String,
    #[serde(default)]
    pub host: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CredsRemoveRequest {
    #[serde(default)]
    pub cred_id_array: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CredsTagRequest {
    #[serde(default)]
    pub id_array: Vec<String>,
    #[serde(default)]
    pub tag: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TargetsAddRequest {
    #[serde(default)]
    pub targets: Vec<Value>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TargetEditRequest {
    #[serde(rename = "t_target_id", default)]
    pub target_id: String,
    #[serde(rename = "t_computer", default)]
    pub computer: String,
    #[serde(rename = "t_domain", default)]
    pub domain: String,
    #[serde(rename = "t_address", default)]
    pub address: String,
    #[serde(rename = "t_os", default)]
    pub os: i32,
    #[serde(rename = "t_os_desk", default)]
    pub os_desk: String,
    #[serde(rename = "t_tag", default)]
    pub tag: String,
    #[serde(rename = "t_info", default)]
    pub info: String,
    #[serde(rename = "t_alive", default)]
    pub alive: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TargetRemoveRequest {
    #[serde(default)]
    pub target_id_array: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TargetsTagRequest {
    #[serde(default)]
    pub id_array: Vec<String>,
    #[serde(default)]
    pub tag: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct IpGeoRequest {
    #[serde(default)]
    pub ips: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TunnelStartSocks5Request {
    #[serde(default)]
    pub agent_id: String,
    #[serde(default)]
    pub listen: bool,
    #[serde(default)]
    pub desc: String,
    #[serde(default)]
    pub l_host: String,
    #[serde(default)]
    pub l_port: i32,
    #[serde(default)]
    pub use_auth: bool,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TunnelStartSocks4Request {
    #[serde(default)]
    pub agent_id: String,
    #[serde(default)]
    pub listen: bool,
    #[serde(default)]
    pub desc: String,
    #[serde(default)]
    pub l_host: String,
    #[serde(default)]
    pub l_port: i32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TunnelPortFwdRequest {
    #[serde(default)]
    pub agent_id: String,
    #[serde(default)]
    pub listen: bool,
    #[serde(default)]
    pub desc: String,
    #[serde(default)]
    pub l_host: String,
    #[serde(alias = "port", default)]
    pub l_port: i32,
    #[serde(default)]
    pub t_host: String,
    #[serde(default)]
    pub t_port: i32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TunnelIdRequest {
    #[serde(default)]
    pub p_tunnel_id: String,
    #[serde(default)]
    pub p_info: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BuildChannelData {
    #[serde(default)]
    pub agent_name: String,
    #[serde(default)]
    pub listeners_name: Vec<String>,
}
