use adaptix_utils::krypt::{constant_time_str_eq, rand_hex};
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProfileError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("yaml parse error: {0}")]
    Yaml(#[from] serde_yaml::Error),
    #[error("invalid profile: {0}")]
    Invalid(String),
    #[error("tls autogen error: {0}")]
    TlsAutogen(String),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AdaptixProfile {
    #[serde(rename = "Teamserver", default)]
    pub server: TsProfile,
    #[serde(rename = "HttpServer", default)]
    pub http_server: TsHttpServer,
    #[serde(rename = "Web", default)]
    pub web: Option<TsWebConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TsWebConfig {
    #[serde(default)]
    pub interface: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub root: String,
    #[serde(default)]
    pub spa: Option<bool>,
    #[serde(default)]
    pub api_base: String,
}

impl TsWebConfig {
    pub fn spa_enabled(&self) -> bool {
        self.spa.unwrap_or(true)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TsProfile {
    #[serde(default)]
    pub interface: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub endpoint: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub manage_password: String,
    #[serde(default)]
    pub only_password: bool,
    #[serde(default)]
    pub api_token: String,
    #[serde(default)]
    pub operators: HashMap<String, String>,
    #[serde(default)]
    pub cert: String,
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub tls_autogen: bool,
    #[serde(default)]
    pub tls_autogen_force: bool,
    #[serde(default)]
    pub tls_autogen_common_name: String,
    #[serde(default)]
    pub tls_autogen_organization: String,
    #[serde(default)]
    pub tls_autogen_organizational_unit: String,
    #[serde(default)]
    pub tls_autogen_country: String,
    #[serde(default)]
    pub tls_autogen_locality: String,
    #[serde(default)]
    pub tls_autogen_province: String,
    #[serde(default)]
    pub tls_autogen_valid_days: i32,
    #[serde(default)]
    pub tls_autogen_dns_names: Vec<String>,
    #[serde(default)]
    pub extenders: Vec<String>,
    #[serde(default)]
    pub axscripts: Vec<String>,
    #[serde(rename = "access_token_live_hours", default)]
    pub a_token_live: i64,
    #[serde(rename = "refresh_token_live_hours", default)]
    pub r_token_live: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TsHttpServer {
    #[serde(default)]
    pub default_response_headers: HashMap<String, String>,
    #[serde(default)]
    pub rate_limit: Option<TsRateLimit>,
    #[serde(default)]
    pub error: TsHttpError,
    #[serde(default)]
    pub http: TsHTTPConfig,
    #[serde(default)]
    pub tls: TsTLSConfig,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TsRateLimit {
    #[serde(default)]
    pub login_requests_per_minute: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TsHttpError {
    #[serde(default)]
    pub status: u16,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(rename = "page", default)]
    pub page_path: String,
    #[serde(skip)]
    pub page_content: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TsHTTPConfig {
    #[serde(default)]
    pub max_header_bytes: usize,
    #[serde(default)]
    pub read_header_timeout_sec: u64,
    #[serde(default)]
    pub read_timeout_sec: u64,
    #[serde(default)]
    pub write_timeout_sec: u64,
    #[serde(default)]
    pub idle_timeout_sec: u64,
    #[serde(default)]
    pub request_timeout_sec: u64,
    #[serde(default)]
    pub request_timeout_message: String,
    #[serde(default)]
    pub disable_keep_alives: bool,
    #[serde(default)]
    pub enable_http2: Option<bool>,
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TsTLSConfig {
    #[serde(default)]
    pub min_version: String,
    #[serde(default)]
    pub max_version: String,
    #[serde(default)]
    pub cipher_suites: Vec<String>,
    #[serde(default)]
    pub client_ca: String,
    #[serde(default)]
    pub client_auth: String,
}

impl AdaptixProfile {
    pub fn load(path: impl AsRef<Path>) -> Result<Self, ProfileError> {
        let raw = fs::read_to_string(path.as_ref())?;
        let clean = raw.trim_start_matches('\u{feff}');
        let mut prof: AdaptixProfile = serde_yaml::from_str(clean)?;
        prof.apply_env_overrides();
        prof.apply_defaults();
        Ok(prof)
    }

    pub fn apply_env_overrides(&mut self) {
        if let Ok(v) = std::env::var("ADAPTIX_TEAMSERVER_PASSWORD_FILE") {
            if let Ok(content) = fs::read_to_string(v.trim()) {
                self.server.password = content.trim().to_string();
            }
        }
        if let Ok(v) = std::env::var("ADAPTIX_TEAMSERVER_PASSWORD") {
            if !v.is_empty() {
                self.server.password = v;
            }
        }
        if let Ok(v) = std::env::var("ADAPTIX_TEAMSERVER_MANAGE_PASSWORD") {
            if !v.is_empty() {
                self.server.manage_password = v;
            }
        }
        if let Ok(v) = std::env::var("ADAPTIX_TEAMSERVER_CERT") {
            if !v.is_empty() {
                self.server.cert = v;
            }
        }
        if let Ok(v) = std::env::var("ADAPTIX_TEAMSERVER_KEY") {
            if !v.is_empty() {
                self.server.key = v;
            }
        }
        if let Ok(v) = std::env::var("ADAPTIX_TEAMSERVER_INTERFACE") {
            if !v.is_empty() {
                self.server.interface = v;
            }
        }
        if let Ok(v) = std::env::var("ADAPTIX_TLS_AUTOGEN") {
            if matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes") {
                self.server.tls_autogen = true;
            }
        }
        if let Ok(v) = std::env::var("ADAPTIX_TLS_AUTOGEN_FORCE") {
            if matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes") {
                self.server.tls_autogen_force = true;
            }
        }
        if let Ok(v) = std::env::var("ADAPTIX_TLS_AUTOGEN_CN") {
            if !v.is_empty() {
                self.server.tls_autogen_common_name = v;
            }
        }
    }

    pub fn apply_defaults(&mut self) {
        if self.server.interface.is_empty() {
            self.server.interface = "0.0.0.0".into();
        }
        if self.server.port == 0 {
            self.server.port = 8080;
        }
        if self.server.endpoint.is_empty() {
            self.server.endpoint = "/api".into();
        }
        if self.server.a_token_live <= 0 {
            self.server.a_token_live = 12;
        }
        if self.server.r_token_live <= 0 {
            self.server.r_token_live = 168;
        }
        if self.http_server.error.status == 0 {
            self.http_server.error.status = 404;
        }
        if self.http_server.http.max_header_bytes == 0 {
            self.http_server.http.max_header_bytes = 8192;
        }
        if self.http_server.http.request_timeout_sec == 0 {
            self.http_server.http.request_timeout_sec = 300;
        }
        if self.http_server.http.request_timeout_message.is_empty() {
            self.http_server.http.request_timeout_message = "504 Gateway Timeout".into();
        }
        if self.http_server.tls.min_version.is_empty() {
            self.http_server.tls.min_version = "TLS1.2".into();
        }
        if self.http_server.tls.max_version.is_empty() {
            self.http_server.tls.max_version = "TLS1.3".into();
        }
        if !self.http_server.error.page_path.is_empty() {
            if let Ok(content) = fs::read_to_string(&self.http_server.error.page_path) {
                self.http_server.error.page_content = content;
            }
        }
        if self.http_server.error.page_content.is_empty() {
            self.http_server.error.page_content = "404 page not found".into();
        }
    }

    pub fn run_tls_autogen_if_configured(&self) -> Result<(), ProfileError> {
        if !self.server.tls_autogen {
            return Ok(());
        }
        if self.server.cert.is_empty() || self.server.key.is_empty() {
            return Err(ProfileError::Invalid(
                "Teamserver.cert and Teamserver.key must be set when tls_autogen=true".into(),
            ));
        }
        let cert_exists = Path::new(&self.server.cert).exists();
        let key_exists = Path::new(&self.server.key).exists();
        if cert_exists && key_exists && !self.server.tls_autogen_force {
            return Ok(());
        }

        let cn = if self.server.tls_autogen_common_name.is_empty() {
            format!("gw-{}.local", rand_hex(4))
        } else {
            self.server.tls_autogen_common_name.clone()
        };
        let mut sans = self.server.tls_autogen_dns_names.clone();
        if sans.is_empty() {
            sans.push(cn.clone());
            sans.push("localhost".into());
        }

        let mut params = CertificateParams::new(sans)
            .map_err(|e| ProfileError::TlsAutogen(e.to_string()))?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, cn);
        if !self.server.tls_autogen_organization.is_empty() {
            dn.push(
                DnType::OrganizationName,
                self.server.tls_autogen_organization.clone(),
            );
        }
        params.distinguished_name = dn;

        let key_pair =
            KeyPair::generate().map_err(|e| ProfileError::TlsAutogen(e.to_string()))?;
        let cert = params
            .self_signed(&key_pair)
            .map_err(|e| ProfileError::TlsAutogen(e.to_string()))?;

        if let Some(parent) = Path::new(&self.server.cert).parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        fs::write(&self.server.cert, cert.pem())?;
        fs::write(&self.server.key, key_pair.serialize_pem())?;
        Ok(())
    }

    pub fn ensure_api_token(&mut self, profile_path: impl AsRef<Path>) -> Result<(String, bool), ProfileError> {
        let existing = self.server.api_token.trim();
        if !existing.is_empty() {
            return Ok((existing.to_string(), false));
        }
        let generated = format!("ax_{}", rand_hex(24));
        self.server.api_token = generated.clone();
        // Best-effort append/update to profile.yaml without destroying comments
        if let Ok(raw) = fs::read_to_string(profile_path.as_ref()) {
            if !raw.contains("api_token:") {
                let updated = raw.replacen(
                    "Teamserver:",
                    &format!("Teamserver:\n  api_token: \"{}\"", generated),
                    1,
                );
                let _ = fs::write(profile_path.as_ref(), updated);
            }
        }
        Ok((generated, true))
    }

    pub fn check_static_api_token(&self, candidate: &str) -> bool {
        let expected = self.server.api_token.trim();
        if expected.is_empty() || candidate.is_empty() {
            return false;
        }
        constant_time_str_eq(expected, candidate)
    }

    pub fn validate(&self) -> Result<(), ProfileError> {
        if self.server.port == 0 {
            return Err(ProfileError::Invalid("Teamserver.port must be > 0".into()));
        }
        if !self.server.endpoint.starts_with('/') {
            return Err(ProfileError::Invalid(
                "Teamserver.endpoint must start with '/'".into(),
            ));
        }
        if self.server.only_password && self.server.password.is_empty() {
            return Err(ProfileError::Invalid(
                "Teamserver.password required when only_password=true".into(),
            ));
        }
        if !self.server.only_password && self.server.operators.is_empty() {
            return Err(ProfileError::Invalid(
                "Teamserver.operators required when only_password=false".into(),
            ));
        }
        if !self.server.cert.is_empty() && !Path::new(&self.server.cert).exists() {
            return Err(ProfileError::Invalid(format!(
                "TLS cert not found: {}",
                self.server.cert
            )));
        }
        if !self.server.key.is_empty() && !Path::new(&self.server.key).exists() {
            return Err(ProfileError::Invalid(format!(
                "TLS key not found: {}",
                self.server.key
            )));
        }
        Ok(())
    }
}
