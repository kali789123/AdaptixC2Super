use crate::axc2::{
    b64_bytes, deserialize_null_default, AgentData, CredsData, DownloadData, ListenerData,
    PivotData, ScreenData, TargetData, TaskData, TunnelData,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;

// ============================================================================
// SyncPacket type constants (1:1 with core/server/ts_syncpacket.go)
// ============================================================================

pub const SP_TYPE_NOTIFICATION: i32 = 0x13;

pub const NOTIFY_CLIENT_CONNECT: i32 = 1;
pub const NOTIFY_CLIENT_DISCONNECT: i32 = 2;
pub const NOTIFY_LISTENER_START: i32 = 3;
pub const NOTIFY_LISTENER_STOP: i32 = 4;
pub const NOTIFY_AGENT_NEW: i32 = 5;
pub const NOTIFY_TUNNEL_START: i32 = 6;
pub const NOTIFY_TUNNEL_STOP: i32 = 7;

pub const TYPE_SYNC_START: i32 = 0x11;
pub const TYPE_SYNC_FINISH: i32 = 0x12;
pub const TYPE_SYNC_BATCH: i32 = 0x14;
pub const TYPE_SYNC_CATEGORY_BATCH: i32 = 0x15;

pub const TYPE_CHAT_MESSAGE: i32 = 0x18;
pub const TYPE_SERVICE_DATA: i32 = 0x19;

pub const TYPE_LISTENER_REG: i32 = 0x21;
pub const TYPE_AGENT_REG: i32 = 0x22;
pub const TYPE_SERVICE_REG: i32 = 0x23;

pub const TYPE_LISTENER_START: i32 = 0x31;
pub const TYPE_LISTENER_EDIT: i32 = 0x32;
pub const TYPE_LISTENER_STOP: i32 = 0x33;

pub const TYPE_AGENT_NEW: i32 = 0x41;
pub const TYPE_AGENT_UPDATE: i32 = 0x42;
pub const TYPE_AGENT_REMOVE: i32 = 0x43;
pub const TYPE_AGENT_TICK: i32 = 0x44;
pub const TYPE_AGENT_LINK: i32 = 0x45;

pub const TYPE_AGENT_TASK_SYNC: i32 = 0x49;
pub const TYPE_AGENT_TASK_UPDATE: i32 = 0x4a;
pub const TYPE_AGENT_TASK_SEND: i32 = 0x4b;
pub const TYPE_AGENT_TASK_REMOVE: i32 = 0x4c;
pub const TYPE_AGENT_TASK_HOOK: i32 = 0x4d;

pub const TYPE_DOWNLOAD_CREATE: i32 = 0x51;
pub const TYPE_DOWNLOAD_UPDATE: i32 = 0x52;
pub const TYPE_DOWNLOAD_DELETE: i32 = 0x53;
pub const TYPE_DOWNLOAD_ACTUAL: i32 = 0x54;

pub const TYPE_TUNNEL_CREATE: i32 = 0x57;
pub const TYPE_TUNNEL_EDIT: i32 = 0x58;
pub const TYPE_TUNNEL_DELETE: i32 = 0x59;

pub const TYPE_SCREEN_CREATE: i32 = 0x5b;
pub const TYPE_SCREEN_UPDATE: i32 = 0x5c;
pub const TYPE_SCREEN_DELETE: i32 = 0x5d;

pub const TYPE_BROWSER_DISKS: i32 = 0x61;
pub const TYPE_BROWSER_FILES: i32 = 0x62;
pub const TYPE_BROWSER_FILES_STATUS: i32 = 0x63;
pub const TYPE_BROWSER_PROCESS: i32 = 0x64;

pub const TYPE_AGENT_CONSOLE_LOCAL: i32 = 0x67;
pub const TYPE_AGENT_CONSOLE_ERROR: i32 = 0x68;
pub const TYPE_AGENT_CONSOLE_OUT: i32 = 0x69;
pub const TYPE_AGENT_CONSOLE_TASK_SYNC: i32 = 0x6a;
pub const TYPE_AGENT_CONSOLE_TASK_UPD: i32 = 0x6b;

pub const TYPE_PIVOT_CREATE: i32 = 0x71;
pub const TYPE_PIVOT_DELETE: i32 = 0x72;

pub const TYPE_CREDS_CREATE: i32 = 0x81;
pub const TYPE_CREDS_EDIT: i32 = 0x82;
pub const TYPE_CREDS_DELETE: i32 = 0x83;
pub const TYPE_CREDS_SET_TAG: i32 = 0x84;

pub const TYPE_TARGETS_CREATE: i32 = 0x87;
pub const TYPE_TARGETS_EDIT: i32 = 0x88;
pub const TYPE_TARGETS_DELETE: i32 = 0x89;
pub const TYPE_TARGETS_SET_TAG: i32 = 0x8a;

pub const TYPE_AXSCRIPT_COMMANDS: i32 = 0x91;

// Sync categories (1:1 with core/server/mgr_broker.go)
pub const SYNC_CATEGORY_EXTENDERS: &str = "extenders";
pub const SYNC_CATEGORY_SCRIPTS: &str = "scripts";
pub const SYNC_CATEGORY_LISTENERS: &str = "listeners";
pub const SYNC_CATEGORY_AGENTS: &str = "agents";
pub const SYNC_CATEGORY_AGENTS_ONLY_ACTIVE: &str = "agents_only_active";
pub const SYNC_CATEGORY_AGENTS_INACTIVE: &str = "agents_inactive";
pub const SYNC_CATEGORY_PIVOTS: &str = "pivots";
pub const SYNC_CATEGORY_TASKS_HISTORY: &str = "tasks_history";
pub const SYNC_CATEGORY_TASKS_MANAGER: &str = "tasks_manager";
pub const SYNC_CATEGORY_TASKS_ONLY_JOBS: &str = "tasks_only_jobs";
pub const SYNC_CATEGORY_CONSOLE_HISTORY: &str = "console_history";
pub const SYNC_CATEGORY_CHAT_HISTORY: &str = "chat_history";
pub const SYNC_CATEGORY_CHAT_REALTIME: &str = "chat_realtime";
pub const SYNC_CATEGORY_DOWNLOADS_HISTORY: &str = "downloads_history";
pub const SYNC_CATEGORY_DOWNLOADS_REALTIME: &str = "downloads_realtime";
pub const SYNC_CATEGORY_SCREENSHOT_HISTORY: &str = "screenshot_history";
pub const SYNC_CATEGORY_SCREENSHOT_REALTIME: &str = "screenshot_realtime";
pub const SYNC_CATEGORY_CREDENTIALS_HISTORY: &str = "credentials_history";
pub const SYNC_CATEGORY_CREDENTIALS_REALTIME: &str = "credentials_realtime";
pub const SYNC_CATEGORY_TARGETS_HISTORY: &str = "targets_history";
pub const SYNC_CATEGORY_TARGETS_REALTIME: &str = "targets_realtime";
pub const SYNC_CATEGORY_NOTIFICATIONS: &str = "notifications";
pub const SYNC_CATEGORY_TUNNELS: &str = "tunnels";

pub const CLIENT_TYPE_UI: u8 = 1;
pub const CLIENT_TYPE_WEB: u8 = 2;
pub const CLIENT_TYPE_CLI: u8 = 3;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AxCommandBatch {
    #[serde(default)]
    pub agent: String,
    #[serde(default)]
    pub listener: String,
    #[serde(default)]
    pub os: i32,
    #[serde(default)]
    pub commands: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketStart {
    #[serde(rename = "type")]
    pub sp_type: i32,
    pub count: usize,
    pub interfaces: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_time: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketFinish {
    #[serde(rename = "type")]
    pub sp_type: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketBatch {
    #[serde(rename = "type")]
    pub sp_type: i32,
    pub packets: Vec<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketCategoryBatch {
    #[serde(rename = "type")]
    pub sp_type: i32,
    pub category: String,
    pub packets: Vec<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpNotification {
    #[serde(rename = "type")]
    pub sp_type: i32,
    #[serde(rename = "event_type")]
    pub notify_type: i32,
    pub date: i64,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketListenerReg {
    #[serde(rename = "type")]
    pub sp_type: i32,
    #[serde(rename = "l_name")]
    pub name: String,
    #[serde(rename = "l_protocol")]
    pub protocol: String,
    #[serde(rename = "l_type")]
    pub listener_type: String,
    #[serde(rename = "ax")]
    pub ax: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketListenerStart {
    #[serde(rename = "type")]
    pub sp_type: i32,
    #[serde(rename = "l_name")]
    pub listener_name: String,
    #[serde(rename = "l_reg_name")]
    pub listener_reg_name: String,
    #[serde(rename = "l_protocol")]
    pub listener_protocol: String,
    #[serde(rename = "l_type")]
    pub listener_type: String,
    #[serde(rename = "l_bind_host")]
    pub bind_host: String,
    #[serde(rename = "l_bind_port")]
    pub bind_port: String,
    #[serde(rename = "l_agent_addr")]
    pub agent_addrs: String,
    #[serde(rename = "l_create_time")]
    pub create_time: i64,
    #[serde(rename = "l_status")]
    pub listener_status: String,
    #[serde(rename = "l_data")]
    pub data: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketListenerStop {
    #[serde(rename = "type")]
    pub sp_type: i32,
    #[serde(rename = "l_name")]
    pub listener_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketAgentReg {
    #[serde(rename = "type")]
    pub sp_type: i32,
    pub agent: String,
    pub ax: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub listeners: Vec<String>,
    pub multi_listeners: bool,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub groups: Vec<AxCommandBatch>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketServiceReg {
    #[serde(rename = "type")]
    pub sp_type: i32,
    pub service: String,
    pub ax: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketServiceData {
    #[serde(rename = "type")]
    pub sp_type: i32,
    pub service: String,
    pub data: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketAgentNew {
    #[serde(rename = "type")]
    pub sp_type: i32,
    #[serde(rename = "a_id")]
    pub id: String,
    #[serde(rename = "a_name")]
    pub name: String,
    #[serde(rename = "a_listener")]
    pub listener: String,
    #[serde(rename = "a_async")]
    pub is_async: bool,
    #[serde(rename = "a_external_ip")]
    pub external_ip: String,
    #[serde(rename = "a_internal_ip")]
    pub internal_ip: String,
    #[serde(rename = "a_gmt_offset")]
    pub gmt_offset: i32,
    #[serde(rename = "a_workingtime")]
    pub working_time: i32,
    #[serde(rename = "a_killdate")]
    pub kill_date: i32,
    #[serde(rename = "a_sleep")]
    pub sleep: u32,
    #[serde(rename = "a_jitter")]
    pub jitter: u32,
    #[serde(rename = "a_acp")]
    pub acp: i32,
    #[serde(rename = "a_oemcp")]
    pub oem_cp: i32,
    #[serde(rename = "a_pid")]
    pub pid: String,
    #[serde(rename = "a_tid")]
    pub tid: String,
    #[serde(rename = "a_arch")]
    pub arch: String,
    #[serde(rename = "a_elevated")]
    pub elevated: bool,
    #[serde(rename = "a_process")]
    pub process: String,
    #[serde(rename = "a_os")]
    pub os: i32,
    #[serde(rename = "a_os_desc")]
    pub os_desc: String,
    #[serde(rename = "a_domain")]
    pub domain: String,
    #[serde(rename = "a_computer")]
    pub computer: String,
    #[serde(rename = "a_username")]
    pub username: String,
    #[serde(rename = "a_impersonated")]
    pub impersonated: String,
    #[serde(rename = "a_create_time")]
    pub create_time: i64,
    #[serde(rename = "a_last_tick")]
    pub last_tick: i64,
    #[serde(rename = "a_tags")]
    pub tags: String,
    #[serde(rename = "a_mark")]
    pub mark: String,
    #[serde(rename = "a_color")]
    pub color: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SyncPacketAgentUpdate {
    #[serde(rename = "type")]
    pub sp_type: i32,
    #[serde(rename = "a_id")]
    pub id: String,
    #[serde(rename = "a_sleep", skip_serializing_if = "Option::is_none")]
    pub sleep: Option<u32>,
    #[serde(rename = "a_jitter", skip_serializing_if = "Option::is_none")]
    pub jitter: Option<u32>,
    #[serde(rename = "a_workingtime", skip_serializing_if = "Option::is_none")]
    pub working_time: Option<i32>,
    #[serde(rename = "a_killdate", skip_serializing_if = "Option::is_none")]
    pub kill_date: Option<i32>,
    #[serde(rename = "a_impersonated", skip_serializing_if = "Option::is_none")]
    pub impersonated: Option<String>,
    #[serde(rename = "a_tags", skip_serializing_if = "Option::is_none")]
    pub tags: Option<String>,
    #[serde(rename = "a_mark", skip_serializing_if = "Option::is_none")]
    pub mark: Option<String>,
    #[serde(rename = "a_color", skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    #[serde(rename = "a_internal_ip", skip_serializing_if = "Option::is_none")]
    pub internal_ip: Option<String>,
    #[serde(rename = "a_external_ip", skip_serializing_if = "Option::is_none")]
    pub external_ip: Option<String>,
    #[serde(rename = "a_gmt_offset", skip_serializing_if = "Option::is_none")]
    pub gmt_offset: Option<i32>,
    #[serde(rename = "a_acp", skip_serializing_if = "Option::is_none")]
    pub acp: Option<i32>,
    #[serde(rename = "a_oemcp", skip_serializing_if = "Option::is_none")]
    pub oem_cp: Option<i32>,
    #[serde(rename = "a_pid", skip_serializing_if = "Option::is_none")]
    pub pid: Option<String>,
    #[serde(rename = "a_tid", skip_serializing_if = "Option::is_none")]
    pub tid: Option<String>,
    #[serde(rename = "a_arch", skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    #[serde(rename = "a_elevated", skip_serializing_if = "Option::is_none")]
    pub elevated: Option<bool>,
    #[serde(rename = "a_process", skip_serializing_if = "Option::is_none")]
    pub process: Option<String>,
    #[serde(rename = "a_os", skip_serializing_if = "Option::is_none")]
    pub os: Option<i32>,
    #[serde(rename = "a_os_desc", skip_serializing_if = "Option::is_none")]
    pub os_desc: Option<String>,
    #[serde(rename = "a_domain", skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(rename = "a_computer", skip_serializing_if = "Option::is_none")]
    pub computer: Option<String>,
    #[serde(rename = "a_username", skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(rename = "a_listener", skip_serializing_if = "Option::is_none")]
    pub listener: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketAgentTick {
    #[serde(rename = "type")]
    pub sp_type: i32,
    #[serde(rename = "a_id")]
    pub id: Vec<String>,
    #[serde(rename = "a_last_tick", skip_serializing_if = "Option::is_none")]
    pub last_tick: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketAgentRemove {
    #[serde(rename = "type")]
    pub sp_type: i32,
    #[serde(rename = "a_id")]
    pub agent_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketAgentTaskSync {
    #[serde(rename = "type")]
    pub sp_type: i32,
    #[serde(rename = "a_task_type")]
    pub task_type: i32,
    #[serde(rename = "a_task_id")]
    pub task_id: String,
    #[serde(rename = "a_id")]
    pub agent_id: String,
    #[serde(rename = "a_client")]
    pub client: String,
    #[serde(rename = "a_user")]
    pub user: String,
    #[serde(rename = "a_computer")]
    pub computer: String,
    #[serde(rename = "a_cmdline")]
    pub cmdline: String,
    #[serde(rename = "a_start_time")]
    pub start_time: i64,
    #[serde(rename = "a_finish_time")]
    pub finish_time: i64,
    #[serde(rename = "a_msg_type")]
    pub message_type: i32,
    #[serde(rename = "a_message")]
    pub message: String,
    #[serde(rename = "a_text")]
    pub text: String,
    #[serde(rename = "a_completed")]
    pub completed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketAgentTaskUpdate {
    #[serde(rename = "type")]
    pub sp_type: i32,
    #[serde(rename = "a_id")]
    pub agent_id: String,
    #[serde(rename = "a_task_id")]
    pub task_id: String,
    #[serde(rename = "a_handler_id")]
    pub handler_id: String,
    #[serde(rename = "a_task_type")]
    pub task_type: i32,
    #[serde(rename = "a_finish_time")]
    pub finish_time: i64,
    #[serde(rename = "a_msg_type")]
    pub message_type: i32,
    #[serde(rename = "a_message")]
    pub message: String,
    #[serde(rename = "a_text")]
    pub text: String,
    #[serde(rename = "a_completed")]
    pub completed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketAgentTaskHook {
    #[serde(rename = "type")]
    pub sp_type: i32,
    #[serde(rename = "a_id")]
    pub agent_id: String,
    #[serde(rename = "a_task_id")]
    pub task_id: String,
    #[serde(rename = "a_hook_id")]
    pub hook_id: String,
    #[serde(rename = "a_job_index")]
    pub job_index: i32,
    #[serde(rename = "a_msg_type")]
    pub message_type: i32,
    #[serde(rename = "a_message")]
    pub message: String,
    #[serde(rename = "a_text")]
    pub text: String,
    #[serde(rename = "a_completed")]
    pub completed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketAgentTaskRemove {
    #[serde(rename = "type")]
    pub sp_type: i32,
    #[serde(rename = "a_task_id")]
    pub task_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketAgentTaskSend {
    #[serde(rename = "type")]
    pub sp_type: i32,
    #[serde(rename = "a_task_id")]
    pub task_id: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketAgentConsoleOutput {
    pub time: i64,
    #[serde(rename = "type")]
    pub sp_type: i32,
    #[serde(rename = "a_id")]
    pub agent_id: String,
    #[serde(rename = "a_msg_type")]
    pub message_type: i32,
    #[serde(rename = "a_message")]
    pub message: String,
    #[serde(rename = "a_text")]
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketAgentErrorCommand {
    #[serde(rename = "type")]
    pub sp_type: i32,
    #[serde(rename = "a_id")]
    pub agent_id: String,
    #[serde(rename = "a_cmdline")]
    pub cmdline: String,
    #[serde(rename = "a_message")]
    pub message: String,
    #[serde(rename = "ax_hook_id")]
    pub hook_id: String,
    #[serde(rename = "ax_handler_id")]
    pub handler_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketAgentLocalCommand {
    pub time: i64,
    #[serde(rename = "type")]
    pub sp_type: i32,
    #[serde(rename = "a_id")]
    pub agent_id: String,
    #[serde(rename = "a_cmdline")]
    pub cmdline: String,
    #[serde(rename = "a_message")]
    pub message: String,
    #[serde(rename = "a_text")]
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketAgentConsoleTaskSync {
    #[serde(rename = "type")]
    pub sp_type: i32,
    #[serde(rename = "a_task_id")]
    pub task_id: String,
    #[serde(rename = "a_id")]
    pub agent_id: String,
    #[serde(rename = "a_client")]
    pub client: String,
    #[serde(rename = "a_cmdline")]
    pub cmdline: String,
    #[serde(rename = "a_start_time")]
    pub start_time: i64,
    #[serde(rename = "a_finish_time")]
    pub finish_time: i64,
    #[serde(rename = "a_msg_type")]
    pub message_type: i32,
    #[serde(rename = "a_message")]
    pub message: String,
    #[serde(rename = "a_text")]
    pub text: String,
    #[serde(rename = "a_completed")]
    pub completed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketAgentConsoleTaskUpd {
    #[serde(rename = "type")]
    pub sp_type: i32,
    #[serde(rename = "a_id")]
    pub agent_id: String,
    #[serde(rename = "a_task_id")]
    pub task_id: String,
    #[serde(rename = "a_finish_time")]
    pub finish_time: i64,
    #[serde(rename = "a_msg_type")]
    pub message_type: i32,
    #[serde(rename = "a_message")]
    pub message: String,
    #[serde(rename = "a_text")]
    pub text: String,
    #[serde(rename = "a_completed")]
    pub completed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketPivotCreate {
    #[serde(rename = "type")]
    pub sp_type: i32,
    #[serde(rename = "p_pivot_id")]
    pub pivot_id: String,
    #[serde(rename = "p_pivot_name")]
    pub pivot_name: String,
    #[serde(rename = "p_parent_agent_id")]
    pub parent_agent_id: String,
    #[serde(rename = "p_child_agent_id")]
    pub child_agent_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketPivotDelete {
    #[serde(rename = "type")]
    pub sp_type: i32,
    #[serde(rename = "p_pivot_id")]
    pub pivot_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketChatMessage {
    #[serde(rename = "type")]
    pub sp_type: i32,
    #[serde(rename = "c_username")]
    pub username: String,
    #[serde(rename = "c_message")]
    pub message: String,
    #[serde(rename = "c_date")]
    pub date: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketDownloadCreate {
    #[serde(rename = "type")]
    pub sp_type: i32,
    #[serde(rename = "d_file_id")]
    pub file_id: String,
    #[serde(rename = "d_agent_id")]
    pub agent_id: String,
    #[serde(rename = "d_agent_name")]
    pub agent_name: String,
    #[serde(rename = "d_user")]
    pub user: String,
    #[serde(rename = "d_computer")]
    pub computer: String,
    #[serde(rename = "d_file")]
    pub file: String,
    #[serde(rename = "d_size")]
    pub size: i64,
    #[serde(rename = "d_date")]
    pub date: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketDownloadUpdate {
    #[serde(rename = "type")]
    pub sp_type: i32,
    #[serde(rename = "d_file_id")]
    pub file_id: String,
    #[serde(rename = "d_recv_size")]
    pub recv_size: i64,
    #[serde(rename = "d_state")]
    pub state: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketDownloadDelete {
    #[serde(rename = "type")]
    pub sp_type: i32,
    #[serde(rename = "d_files_id")]
    pub file_id: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketDownloadActual {
    #[serde(rename = "type")]
    pub sp_type: i32,
    #[serde(rename = "d_file_id")]
    pub file_id: String,
    #[serde(rename = "d_agent_id")]
    pub agent_id: String,
    #[serde(rename = "d_agent_name")]
    pub agent_name: String,
    #[serde(rename = "d_user")]
    pub user: String,
    #[serde(rename = "d_computer")]
    pub computer: String,
    #[serde(rename = "d_file")]
    pub file: String,
    #[serde(rename = "d_size")]
    pub size: i64,
    #[serde(rename = "d_date")]
    pub date: i64,
    #[serde(rename = "d_recv_size")]
    pub recv_size: i64,
    #[serde(rename = "d_state")]
    pub state: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketScreenshotCreate {
    #[serde(rename = "type")]
    pub sp_type: i32,
    #[serde(rename = "s_screen_id")]
    pub screen_id: String,
    #[serde(rename = "s_user")]
    pub user: String,
    #[serde(rename = "s_computer")]
    pub computer: String,
    #[serde(rename = "s_note")]
    pub note: String,
    #[serde(rename = "s_date")]
    pub date: i64,
    #[serde(rename = "s_content", with = "b64_bytes")]
    pub content: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketScreenshotUpdate {
    #[serde(rename = "type")]
    pub sp_type: i32,
    #[serde(rename = "s_screen_id")]
    pub screen_id: String,
    #[serde(rename = "s_note")]
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketScreenshotDelete {
    #[serde(rename = "type")]
    pub sp_type: i32,
    #[serde(rename = "s_screen_id")]
    pub screen_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketCredentialsAdd {
    #[serde(rename = "type")]
    pub sp_type: i32,
    #[serde(rename = "c_creds")]
    pub creds: Vec<CredsData>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketCredentialsUpdate {
    #[serde(rename = "type")]
    pub sp_type: i32,
    #[serde(rename = "c_creds_id")]
    pub cred_id: String,
    #[serde(rename = "c_username")]
    pub username: String,
    #[serde(rename = "c_password")]
    pub password: String,
    #[serde(rename = "c_realm")]
    pub realm: String,
    #[serde(rename = "c_type")]
    pub cred_type: String,
    #[serde(rename = "c_tag")]
    pub tag: String,
    #[serde(rename = "c_storage")]
    pub storage: String,
    #[serde(rename = "c_host")]
    pub host: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketCredentialsDelete {
    #[serde(rename = "type")]
    pub sp_type: i32,
    #[serde(rename = "c_creds_id")]
    pub creds_id: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketCredentialsTag {
    #[serde(rename = "type")]
    pub sp_type: i32,
    #[serde(rename = "c_creds_id")]
    pub creds_id: Vec<String>,
    #[serde(rename = "c_tag")]
    pub tag: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketTargetsAdd {
    #[serde(rename = "type")]
    pub sp_type: i32,
    #[serde(rename = "t_targets")]
    pub targets: Vec<TargetData>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketTargetUpdate {
    #[serde(rename = "type")]
    pub sp_type: i32,
    #[serde(flatten)]
    pub target: TargetData,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketTargetDelete {
    #[serde(rename = "type")]
    pub sp_type: i32,
    #[serde(rename = "t_target_id")]
    pub targets_id: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketTargetTag {
    #[serde(rename = "type")]
    pub sp_type: i32,
    #[serde(rename = "t_targets_id")]
    pub targets_id: Vec<String>,
    #[serde(rename = "t_tag")]
    pub tag: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketTunnelCreate {
    #[serde(rename = "type")]
    pub sp_type: i32,
    #[serde(rename = "p_tunnel_id")]
    pub tunnel_id: String,
    #[serde(rename = "p_agent_id")]
    pub agent_id: String,
    #[serde(rename = "p_username")]
    pub username: String,
    #[serde(rename = "p_computer")]
    pub computer: String,
    #[serde(rename = "p_process")]
    pub process: String,
    #[serde(rename = "p_type")]
    pub tunnel_type: String,
    #[serde(rename = "p_info")]
    pub info: String,
    #[serde(rename = "p_interface")]
    pub interface: String,
    #[serde(rename = "p_port")]
    pub port: String,
    #[serde(rename = "p_client")]
    pub client: String,
    #[serde(rename = "p_fport")]
    pub fport: String,
    #[serde(rename = "p_fhost")]
    pub fhost: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketTunnelEdit {
    #[serde(rename = "type")]
    pub sp_type: i32,
    #[serde(rename = "p_tunnel_id")]
    pub tunnel_id: String,
    #[serde(rename = "p_info")]
    pub info: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketTunnelDelete {
    #[serde(rename = "type")]
    pub sp_type: i32,
    #[serde(rename = "p_tunnel_id")]
    pub tunnel_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketBrowserDisks {
    #[serde(rename = "type")]
    pub sp_type: i32,
    #[serde(rename = "b_agent_id")]
    pub agent_id: String,
    #[serde(rename = "b_time")]
    pub time: i64,
    #[serde(rename = "b_msg_type")]
    pub message_type: i32,
    #[serde(rename = "b_message")]
    pub message: String,
    #[serde(rename = "b_data")]
    pub data: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketBrowserFiles {
    #[serde(rename = "type")]
    pub sp_type: i32,
    #[serde(rename = "b_agent_id")]
    pub agent_id: String,
    #[serde(rename = "b_time")]
    pub time: i64,
    #[serde(rename = "b_msg_type")]
    pub message_type: i32,
    #[serde(rename = "b_message")]
    pub message: String,
    #[serde(rename = "b_path")]
    pub path: String,
    #[serde(rename = "b_data")]
    pub data: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketBrowserFilesStatus {
    #[serde(rename = "type")]
    pub sp_type: i32,
    #[serde(rename = "b_agent_id")]
    pub agent_id: String,
    #[serde(rename = "b_time")]
    pub time: i64,
    #[serde(rename = "b_msg_type")]
    pub message_type: i32,
    #[serde(rename = "b_message")]
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketBrowserProcess {
    #[serde(rename = "type")]
    pub sp_type: i32,
    #[serde(rename = "b_agent_id")]
    pub agent_id: String,
    #[serde(rename = "b_time")]
    pub time: i64,
    #[serde(rename = "b_msg_type")]
    pub message_type: i32,
    #[serde(rename = "b_message")]
    pub message: String,
    #[serde(rename = "b_data")]
    pub data: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncPacketAxScriptData {
    #[serde(rename = "type")]
    pub sp_type: i32,
    pub name: String,
    pub content: String,
    pub groups: Vec<AxCommandBatch>,
}

// ============================================================================
// Packet constructors
// ============================================================================

pub fn create_sp_notification(notify_type: i32, message: impl Into<String>) -> SpNotification {
    SpNotification {
        sp_type: SP_TYPE_NOTIFICATION,
        notify_type,
        date: Utc::now().timestamp(),
        message: message.into(),
    }
}

pub fn create_sp_sync_start(count: usize, interfaces: Vec<String>) -> SyncPacketStart {
    SyncPacketStart {
        sp_type: TYPE_SYNC_START,
        count,
        interfaces,
        server_time: Some(Utc::now().timestamp()),
    }
}

pub fn create_sp_sync_finish() -> SyncPacketFinish {
    SyncPacketFinish {
        sp_type: TYPE_SYNC_FINISH,
    }
}

pub fn create_sp_listener_start(l: &ListenerData) -> SyncPacketListenerStart {
    SyncPacketListenerStart {
        sp_type: TYPE_LISTENER_START,
        listener_name: l.name.clone(),
        listener_reg_name: l.reg_name.clone(),
        listener_protocol: l.protocol.clone(),
        listener_type: l.listener_type.clone(),
        bind_host: l.bind_host.clone(),
        bind_port: l.bind_port.clone(),
        agent_addrs: l.agent_addr.clone(),
        create_time: l.create_time,
        listener_status: l.status.clone(),
        data: l.data.clone(),
    }
}

pub fn create_sp_listener_edit(l: &ListenerData) -> SyncPacketListenerStart {
    let mut pkt = create_sp_listener_start(l);
    pkt.sp_type = TYPE_LISTENER_EDIT;
    pkt
}

pub fn create_sp_agent_new(a: &AgentData) -> SyncPacketAgentNew {
    SyncPacketAgentNew {
        sp_type: TYPE_AGENT_NEW,
        id: a.id.clone(),
        name: a.name.clone(),
        listener: a.listener.clone(),
        is_async: a.is_async,
        external_ip: a.external_ip.clone(),
        internal_ip: a.internal_ip.clone(),
        gmt_offset: a.gmt_offset,
        working_time: a.working_time,
        kill_date: a.kill_date,
        sleep: a.sleep,
        jitter: a.jitter,
        acp: a.acp,
        oem_cp: a.oem_cp,
        pid: a.pid.clone(),
        tid: a.tid.clone(),
        arch: a.arch.clone(),
        elevated: a.elevated,
        process: a.process.clone(),
        os: a.os,
        os_desc: a.os_desc.clone(),
        domain: a.domain.clone(),
        computer: a.computer.clone(),
        username: a.username.clone(),
        impersonated: a.impersonated.clone(),
        create_time: a.create_time,
        last_tick: a.last_tick,
        tags: a.tags.clone(),
        mark: a.mark.clone(),
        color: a.color.clone(),
    }
}

pub fn create_sp_agent_update(a: &AgentData) -> SyncPacketAgentUpdate {
    SyncPacketAgentUpdate {
        sp_type: TYPE_AGENT_UPDATE,
        id: a.id.clone(),
        sleep: Some(a.sleep),
        jitter: Some(a.jitter),
        working_time: Some(a.working_time),
        kill_date: Some(a.kill_date),
        impersonated: Some(a.impersonated.clone()),
        tags: Some(a.tags.clone()),
        mark: Some(a.mark.clone()),
        color: Some(a.color.clone()),
        internal_ip: Some(a.internal_ip.clone()),
        external_ip: Some(a.external_ip.clone()),
        gmt_offset: Some(a.gmt_offset),
        acp: Some(a.acp),
        oem_cp: Some(a.oem_cp),
        pid: Some(a.pid.clone()),
        tid: Some(a.tid.clone()),
        arch: Some(a.arch.clone()),
        elevated: Some(a.elevated),
        process: Some(a.process.clone()),
        os: Some(a.os),
        os_desc: Some(a.os_desc.clone()),
        domain: Some(a.domain.clone()),
        computer: Some(a.computer.clone()),
        username: Some(a.username.clone()),
        listener: Some(a.listener.clone()),
    }
}

pub fn create_sp_agent_task_sync(t: &TaskData) -> SyncPacketAgentTaskSync {
    SyncPacketAgentTaskSync {
        sp_type: TYPE_AGENT_TASK_SYNC,
        task_type: t.task_type,
        task_id: t.task_id.clone(),
        agent_id: t.agent_id.clone(),
        client: t.client.clone(),
        user: t.user.clone(),
        computer: t.computer.clone(),
        cmdline: t.command_line.clone(),
        start_time: t.start_date,
        finish_time: t.finish_date,
        message_type: t.message_type,
        message: t.message.clone(),
        text: t.clear_text.clone(),
        completed: t.completed,
    }
}

pub fn create_sp_agent_task_update(t: &TaskData) -> SyncPacketAgentTaskUpdate {
    SyncPacketAgentTaskUpdate {
        sp_type: TYPE_AGENT_TASK_UPDATE,
        agent_id: t.agent_id.clone(),
        task_id: t.task_id.clone(),
        handler_id: t.handler_id.clone(),
        task_type: t.task_type,
        finish_time: t.finish_date,
        message_type: t.message_type,
        message: t.message.clone(),
        text: t.clear_text.clone(),
        completed: t.completed,
    }
}

pub fn create_sp_download_actual(d: &DownloadData) -> SyncPacketDownloadActual {
    SyncPacketDownloadActual {
        sp_type: TYPE_DOWNLOAD_ACTUAL,
        file_id: d.file_id.clone(),
        agent_id: d.agent_id.clone(),
        agent_name: d.agent_name.clone(),
        user: d.user.clone(),
        computer: d.computer.clone(),
        file: d.remote_path.clone(),
        size: d.total_size,
        date: d.date,
        recv_size: d.recv_size,
        state: d.state,
    }
}

pub fn create_sp_screenshot_create(s: &ScreenData) -> SyncPacketScreenshotCreate {
    SyncPacketScreenshotCreate {
        sp_type: TYPE_SCREEN_CREATE,
        screen_id: s.screen_id.clone(),
        user: s.user.clone(),
        computer: s.computer.clone(),
        note: s.note.clone(),
        date: s.date,
        content: s.content.clone(),
    }
}

pub fn create_sp_tunnel_create(t: &TunnelData) -> SyncPacketTunnelCreate {
    SyncPacketTunnelCreate {
        sp_type: TYPE_TUNNEL_CREATE,
        tunnel_id: t.tunnel_id.clone(),
        agent_id: t.agent_id.clone(),
        username: t.username.clone(),
        computer: t.computer.clone(),
        process: t.process.clone(),
        tunnel_type: t.tunnel_type.clone(),
        info: t.info.clone(),
        interface: t.interface.clone(),
        port: t.port.clone(),
        client: t.client.clone(),
        fport: t.fport.clone(),
        fhost: t.fhost.clone(),
    }
}

pub fn create_sp_pivot_create(p: &PivotData) -> SyncPacketPivotCreate {
    SyncPacketPivotCreate {
        sp_type: TYPE_PIVOT_CREATE,
        pivot_id: p.pivot_id.clone(),
        pivot_name: p.pivot_name.clone(),
        parent_agent_id: p.parent_agent_id.clone(),
        child_agent_id: p.child_agent_id.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sync_packet_golden_tags() {
        let notif = create_sp_notification(NOTIFY_AGENT_NEW, "agent online");
        let v: Value = serde_json::to_value(&notif).unwrap();
        assert_eq!(v["type"], SP_TYPE_NOTIFICATION);
        assert_eq!(v["event_type"], NOTIFY_AGENT_NEW);
        assert_eq!(v["message"], "agent online");
    }
}
