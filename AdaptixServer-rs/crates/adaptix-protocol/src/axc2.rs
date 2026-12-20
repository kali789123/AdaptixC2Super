use serde::{Deserialize, Deserializer, Serialize};

/// Go `encoding/json` encodes `[]byte` as standard base64 (or `null` when nil).
/// This module keeps Rust `Vec<u8>` 100% wire-compatible with Go `axc2`, Qt, and Web clients.
pub mod b64_bytes {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(bytes: &Vec<u8>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if bytes.is_empty() {
            serializer.serialize_str("")
        } else {
            serializer.serialize_str(&STANDARD.encode(bytes))
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum BytesOrBase64 {
            Null,
            Base64(String),
            Array(Vec<u8>),
        }

        match Option::<BytesOrBase64>::deserialize(deserializer)? {
            None | Some(BytesOrBase64::Null) => Ok(Vec::new()),
            Some(BytesOrBase64::Base64(s)) => {
                if s.is_empty() {
                    Ok(Vec::new())
                } else {
                    STANDARD.decode(s.as_bytes()).map_err(serde::de::Error::custom)
                }
            }
            Some(BytesOrBase64::Array(v)) => Ok(v),
        }
    }
}

pub fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

// ============================================================================
// Constants mirrored 1:1 from github.com/Adaptix-Framework/axc2@v1.2.0
// ============================================================================

pub const OS_UNKNOWN: i32 = 0;
pub const OS_WINDOWS: i32 = 1;
pub const OS_LINUX: i32 = 2;
pub const OS_MAC: i32 = 3;

pub const TASK_TYPE_LOCAL: i32 = 0;
pub const TASK_TYPE_TASK: i32 = 1;
pub const TASK_TYPE_BROWSER: i32 = 2;
pub const TASK_TYPE_JOB: i32 = 3;
pub const TASK_TYPE_TUNNEL: i32 = 4;
pub const TASK_TYPE_PROXY_DATA: i32 = 5;

pub const MESSAGE_INFO: i32 = 5;
pub const MESSAGE_ERROR: i32 = 6;
pub const MESSAGE_SUCCESS: i32 = 7;

pub const BUILD_LOG_NONE: i32 = 0;
pub const BUILD_LOG_INFO: i32 = 1;
pub const BUILD_LOG_ERROR: i32 = 2;
pub const BUILD_LOG_SUCCESS: i32 = 3;

pub const DOWNLOAD_STATE_RUNNING: i32 = 1;
pub const DOWNLOAD_STATE_STOPPED: i32 = 2;
pub const DOWNLOAD_STATE_FINISHED: i32 = 3;
pub const DOWNLOAD_STATE_CANCELED: i32 = 4;

pub const TUNNEL_TYPE_SOCKS4: i32 = 1;
pub const TUNNEL_TYPE_SOCKS5: i32 = 2;
pub const TUNNEL_TYPE_SOCKS5_AUTH: i32 = 3;
pub const TUNNEL_TYPE_LOCAL_PORT: i32 = 4;
pub const TUNNEL_TYPE_REVERSE: i32 = 5;

pub const ADDRESS_TYPE_IPV4: i32 = 1;
pub const ADDRESS_TYPE_DOMAIN: i32 = 3;
pub const ADDRESS_TYPE_IPV6: i32 = 4;

pub const SOCKS5_SUCCESS: u8 = 0;
pub const SOCKS5_SERVER_FAILURE: u8 = 1;
pub const SOCKS5_NOT_ALLOWED_RULESET: u8 = 2;
pub const SOCKS5_NETWORK_UNREACHABLE: u8 = 3;
pub const SOCKS5_HOST_UNREACHABLE: u8 = 4;
pub const SOCKS5_CONNECTION_REFUSED: u8 = 5;
pub const SOCKS5_TTL_EXPIRED: u8 = 6;
pub const SOCKS5_COMMAND_NOT_SUPPORTED: u8 = 7;
pub const SOCKS5_ADDR_TYPE_NOT_SUPPORTED: u8 = 8;

pub const CONSOLE_OUT_LOCAL: i32 = 1;
pub const CONSOLE_OUT_LOCAL_INFO: i32 = 2;
pub const CONSOLE_OUT_LOCAL_ERROR: i32 = 3;
pub const CONSOLE_OUT_LOCAL_SUCCESS: i32 = 4;
pub const CONSOLE_OUT_INFO: i32 = 5;
pub const CONSOLE_OUT_ERROR: i32 = 6;
pub const CONSOLE_OUT_SUCCESS: i32 = 7;
pub const CONSOLE_OUT: i32 = 10;

pub fn os_to_string(os: i32) -> &'static str {
    match os {
        OS_WINDOWS => "windows",
        OS_LINUX => "linux",
        OS_MAC => "macos",
        _ => "unknown",
    }
}

// ============================================================================
// Core axc2 structs
// ============================================================================

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ListenerData {
    #[serde(rename = "l_name", default)]
    pub name: String,
    #[serde(rename = "l_reg_name", default)]
    pub reg_name: String,
    #[serde(rename = "l_protocol", default)]
    pub protocol: String,
    #[serde(rename = "l_type", default)]
    pub listener_type: String,
    #[serde(rename = "l_bind_host", default)]
    pub bind_host: String,
    #[serde(rename = "l_bind_port", default)]
    pub bind_port: String,
    #[serde(rename = "l_agent_addr", default)]
    pub agent_addr: String,
    #[serde(rename = "a_create_time", default)]
    pub create_time: i64,
    #[serde(rename = "l_status", default)]
    pub status: String,
    #[serde(rename = "l_data", default)]
    pub data: String,
    #[serde(rename = "l_watermark", default)]
    pub watermark: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentData {
    #[serde(rename = "a_crc", default)]
    pub crc: String,
    #[serde(rename = "a_id", default)]
    pub id: String,
    #[serde(rename = "a_name", default)]
    pub name: String,
    #[serde(rename = "a_session_key", default, with = "b64_bytes")]
    pub session_key: Vec<u8>,
    #[serde(rename = "a_listener", default)]
    pub listener: String,
    #[serde(rename = "a_async", default)]
    pub is_async: bool,
    #[serde(rename = "a_external_ip", default)]
    pub external_ip: String,
    #[serde(rename = "a_internal_ip", default)]
    pub internal_ip: String,
    #[serde(rename = "a_gmt_offset", default)]
    pub gmt_offset: i32,
    #[serde(rename = "a_sleep", default)]
    pub sleep: u32,
    #[serde(rename = "a_jitter", default)]
    pub jitter: u32,
    #[serde(rename = "a_pid", default)]
    pub pid: String,
    #[serde(rename = "a_tid", default)]
    pub tid: String,
    #[serde(rename = "a_arch", default)]
    pub arch: String,
    #[serde(rename = "a_elevated", default)]
    pub elevated: bool,
    #[serde(rename = "a_process", default)]
    pub process: String,
    #[serde(rename = "a_os", default)]
    pub os: i32,
    #[serde(rename = "a_os_desc", default)]
    pub os_desc: String,
    #[serde(rename = "a_domain", default)]
    pub domain: String,
    #[serde(rename = "a_computer", default)]
    pub computer: String,
    #[serde(rename = "a_username", default)]
    pub username: String,
    #[serde(rename = "a_impersonated", default)]
    pub impersonated: String,
    #[serde(rename = "a_oemcp", default)]
    pub oem_cp: i32,
    #[serde(rename = "a_acp", default)]
    pub acp: i32,
    #[serde(rename = "a_create_time", default)]
    pub create_time: i64,
    #[serde(rename = "a_last_tick", default)]
    pub last_tick: i64,
    #[serde(rename = "a_killdate", default)]
    pub kill_date: i32,
    #[serde(rename = "a_workingtime", default)]
    pub working_time: i32,
    #[serde(rename = "a_tags", default)]
    pub tags: String,
    #[serde(rename = "a_mark", default)]
    pub mark: String,
    #[serde(rename = "a_color", default)]
    pub color: String,
    #[serde(rename = "a_target", default)]
    pub target_id: String,
    #[serde(rename = "a_custom_data", default, with = "b64_bytes")]
    pub custom_data: Vec<u8>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TaskData {
    #[serde(rename = "t_type", default)]
    pub task_type: i32,
    #[serde(rename = "t_task_id", default)]
    pub task_id: String,
    #[serde(rename = "t_agent_id", default)]
    pub agent_id: String,
    #[serde(rename = "t_client", default)]
    pub client: String,
    #[serde(rename = "t_hook_id", default)]
    pub hook_id: String,
    #[serde(rename = "t_handler_id", default)]
    pub handler_id: String,
    #[serde(rename = "t_user", default)]
    pub user: String,
    #[serde(rename = "t_computer", default)]
    pub computer: String,
    #[serde(rename = "t_start_date", default)]
    pub start_date: i64,
    #[serde(rename = "t_finish_date", default)]
    pub finish_date: i64,
    #[serde(rename = "t_data", default, with = "b64_bytes")]
    pub data: Vec<u8>,
    #[serde(rename = "t_command_line", default)]
    pub command_line: String,
    #[serde(rename = "t_message_type", default)]
    pub message_type: i32,
    #[serde(rename = "t_message", default)]
    pub message: String,
    #[serde(rename = "t_clear_text", default)]
    pub clear_text: String,
    #[serde(rename = "t_completed", default)]
    pub completed: bool,
    #[serde(rename = "t_sync", default)]
    pub sync: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TaskDataTunnel {
    pub channel_id: i32,
    pub data: TaskData,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConsoleMessageData {
    #[serde(rename = "m_message", default)]
    pub message: String,
    #[serde(rename = "m_status", default)]
    pub status: i32,
    #[serde(rename = "m_text", default)]
    pub text: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ListingFileDataWin {
    #[serde(rename = "b_is_dir", default)]
    pub is_dir: bool,
    #[serde(rename = "b_size", default)]
    pub size: i64,
    #[serde(rename = "b_date", default)]
    pub date: i64,
    #[serde(rename = "b_filename", default)]
    pub filename: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ListingFileDataUnix {
    #[serde(rename = "b_is_dir", default)]
    pub is_dir: bool,
    #[serde(rename = "b_mode", default)]
    pub mode: String,
    #[serde(rename = "b_user", default)]
    pub user: String,
    #[serde(rename = "b_group", default)]
    pub group: String,
    #[serde(rename = "b_size", default)]
    pub size: i64,
    #[serde(rename = "b_date", default)]
    pub date: String,
    #[serde(rename = "b_filename", default)]
    pub filename: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ListingProcessDataWin {
    #[serde(rename = "b_pid", default)]
    pub pid: u32,
    #[serde(rename = "b_ppid", default)]
    pub ppid: u32,
    #[serde(rename = "b_session_id", default)]
    pub session_id: u32,
    #[serde(rename = "b_arch", default)]
    pub arch: String,
    #[serde(rename = "b_context", default)]
    pub context: String,
    #[serde(rename = "b_process_name", default)]
    pub process_name: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ListingProcessDataUnix {
    #[serde(rename = "b_pid", default)]
    pub pid: u32,
    #[serde(rename = "b_ppid", default)]
    pub ppid: u32,
    #[serde(rename = "b_tty", default)]
    pub tty: String,
    #[serde(rename = "b_context", default)]
    pub context: String,
    #[serde(rename = "b_process_name", default)]
    pub process_name: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ListingDrivesDataWin {
    #[serde(rename = "b_name", default)]
    pub name: String,
    #[serde(rename = "b_type", default)]
    pub drive_type: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChatData {
    #[serde(rename = "c_username", default)]
    pub username: String,
    #[serde(rename = "c_message", default)]
    pub message: String,
    #[serde(rename = "c_date", default)]
    pub date: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DownloadData {
    #[serde(rename = "d_file_id", default)]
    pub file_id: String,
    #[serde(rename = "d_agent_id", default)]
    pub agent_id: String,
    #[serde(rename = "d_agent_name", default)]
    pub agent_name: String,
    #[serde(rename = "d_user", default)]
    pub user: String,
    #[serde(rename = "d_computer", default)]
    pub computer: String,
    #[serde(rename = "d_remote_path", default)]
    pub remote_path: String,
    #[serde(rename = "d_local_path", default)]
    pub local_path: String,
    #[serde(rename = "d_total_size", default)]
    pub total_size: i64,
    #[serde(rename = "d_recv_size", default)]
    pub recv_size: i64,
    #[serde(rename = "d_date", default)]
    pub date: i64,
    #[serde(rename = "d_state", default)]
    pub state: i32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScreenData {
    #[serde(rename = "s_screen_id", default)]
    pub screen_id: String,
    #[serde(rename = "s_user", default)]
    pub user: String,
    #[serde(rename = "s_computer", default)]
    pub computer: String,
    #[serde(rename = "s_local_path", default)]
    pub local_path: String,
    #[serde(rename = "s_note", default)]
    pub note: String,
    #[serde(rename = "s_date", default)]
    pub date: i64,
    #[serde(rename = "s_content", default, with = "b64_bytes")]
    pub content: Vec<u8>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TunnelData {
    #[serde(rename = "p_tunnel_id", default)]
    pub tunnel_id: String,
    #[serde(rename = "p_agent_id", default)]
    pub agent_id: String,
    #[serde(rename = "p_computer", default)]
    pub computer: String,
    #[serde(rename = "p_username", default)]
    pub username: String,
    #[serde(rename = "p_process", default)]
    pub process: String,
    #[serde(rename = "p_type", default)]
    pub tunnel_type: String,
    #[serde(rename = "p_info", default)]
    pub info: String,
    #[serde(rename = "p_interface", default)]
    pub interface: String,
    #[serde(rename = "p_port", default)]
    pub port: String,
    #[serde(rename = "p_client", default)]
    pub client: String,
    #[serde(rename = "p_fhost", default)]
    pub fhost: String,
    #[serde(rename = "p_fport", default)]
    pub fport: String,
    #[serde(rename = "p_auth_user", default)]
    pub auth_user: String,
    #[serde(rename = "p_auth_pass", default)]
    pub auth_pass: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PivotData {
    #[serde(rename = "p_pivot_id", default)]
    pub pivot_id: String,
    #[serde(rename = "p_pivot_name", default)]
    pub pivot_name: String,
    #[serde(rename = "p_parent_agent_id", default)]
    pub parent_agent_id: String,
    #[serde(rename = "p_child_agent_id", default)]
    pub child_agent_id: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CredsData {
    #[serde(rename = "c_creds_id", default)]
    pub cred_id: String,
    #[serde(rename = "c_username", default)]
    pub username: String,
    #[serde(rename = "c_password", default)]
    pub password: String,
    #[serde(rename = "c_realm", default)]
    pub realm: String,
    #[serde(rename = "c_type", default)]
    pub cred_type: String,
    #[serde(rename = "c_tag", default)]
    pub tag: String,
    #[serde(rename = "c_date", default)]
    pub date: i64,
    #[serde(rename = "c_storage", default)]
    pub storage: String,
    #[serde(rename = "c_agent_id", default)]
    pub agent_id: String,
    #[serde(rename = "c_host", default)]
    pub host: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TargetData {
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
    #[serde(rename = "t_date", default)]
    pub date: i64,
    #[serde(rename = "t_alive", default)]
    pub alive: bool,
    #[serde(rename = "t_agents", default, deserialize_with = "deserialize_null_default")]
    pub agents: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TransportProfile {
    #[serde(rename = "watermark", default)]
    pub watermark: String,
    #[serde(rename = "profile", default, with = "b64_bytes")]
    pub profile: Vec<u8>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BuildProfile {
    #[serde(rename = "build_id", default)]
    pub builder_id: String,
    #[serde(rename = "agent_params", default)]
    pub agent_config: String,
    #[serde(rename = "listener_profiles", default, deserialize_with = "deserialize_null_default")]
    pub listener_profiles: Vec<TransportProfile>,
}

// ============================================================================
// Plugin registration metadata
// ============================================================================

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ListenerInfo {
    pub name: String,
    pub protocol: String,
    #[serde(rename = "type")]
    pub listener_type: String,
    pub ax: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentInfo {
    pub name: String,
    pub watermark: String,
    pub ax: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub listeners: Vec<String>,
    #[serde(default)]
    pub multi_listeners: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServiceInfo {
    pub name: String,
    pub ax: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_data_base64_roundtrip() {
        let agent = AgentData {
            id: "a1b2c3d4".into(),
            name: "beacon".into(),
            session_key: vec![0x01, 0x02, 0x03, 0xff],
            sleep: 5,
            ..Default::default()
        };
        let raw = serde_json::to_string(&agent).unwrap();
        assert!(raw.contains("\"a_session_key\":\"AQID/w==\""));
        let decoded: AgentData = serde_json::from_str(&raw).unwrap();
        assert_eq!(decoded, agent);
    }
}
