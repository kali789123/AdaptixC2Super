use crate::krypt::rand_hex;
use base64::engine::general_purpose::URL_SAFE;
use base64::Engine;
use chrono::Utc;
use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use parking_lot::Mutex;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    pub username: String,
    pub version: String,
    pub exp: usize,
}

#[derive(Clone)]
pub struct JwtManager {
    access_key: Vec<u8>,
    refresh_key: Vec<u8>,
    access_live_hours: i64,
    refresh_live_hours: i64,
}

impl JwtManager {
    pub fn new(access_live_hours: i64, refresh_live_hours: i64) -> Self {
        let mut a = [0u8; 32];
        let mut r = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut a);
        rand::rngs::OsRng.fill_bytes(&mut r);
        Self {
            access_key: URL_SAFE.encode(a).into_bytes(),
            refresh_key: URL_SAFE.encode(r).into_bytes(),
            access_live_hours: access_live_hours.max(1),
            refresh_live_hours: refresh_live_hours.max(1),
        }
    }

    pub fn generate_access_token(&self, username: &str, version: &str) -> Result<String, String> {
        let exp = (Utc::now().timestamp() + self.access_live_hours * 3600) as usize;
        let claims = Claims {
            username: username.to_string(),
            version: version.to_string(),
            exp,
        };
        encode(
            &Header::new(Algorithm::HS256),
            &claims,
            &EncodingKey::from_secret(&self.access_key),
        )
        .map_err(|e| e.to_string())
    }

    pub fn generate_refresh_token(&self, username: &str, version: &str) -> Result<String, String> {
        let exp = (Utc::now().timestamp() + self.refresh_live_hours * 3600) as usize;
        let claims = Claims {
            username: username.to_string(),
            version: version.to_string(),
            exp,
        };
        encode(
            &Header::new(Algorithm::HS256),
            &claims,
            &EncodingKey::from_secret(&self.refresh_key),
        )
        .map_err(|e| e.to_string())
    }

    pub fn validate_access_token(&self, token: &str) -> Result<Claims, String> {
        let mut val = Validation::new(Algorithm::HS256);
        val.validate_exp = true;
        decode::<Claims>(token, &DecodingKey::from_secret(&self.access_key), &val)
            .map(|d| d.claims)
            .map_err(|e| e.to_string())
    }

    pub fn validate_refresh_token(&self, token: &str) -> Result<Claims, String> {
        let mut val = Validation::new(Algorithm::HS256);
        val.validate_exp = true;
        decode::<Claims>(token, &DecodingKey::from_secret(&self.refresh_key), &val)
            .map(|d| d.claims)
            .map_err(|e| e.to_string())
    }
}

struct OtpEntry {
    otp_type: String,
    data: Value,
    created_at: Instant,
}

#[derive(Clone)]
pub struct OtpManager {
    entries: Arc<Mutex<HashMap<String, OtpEntry>>>,
    ttl: Duration,
}

impl OtpManager {
    pub fn new(ttl: Duration, cleanup_interval: Duration) -> Self {
        let mgr = Self {
            entries: Arc::new(Mutex::new(HashMap::new())),
            ttl,
        };
        let entries = mgr.entries.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(cleanup_interval);
            loop {
                ticker.tick().await;
                let mut map = entries.lock();
                map.retain(|_, v| v.created_at.elapsed() <= ttl);
            }
        });
        mgr
    }

    pub fn create(&self, otp_type: impl Into<String>, data: Value) -> String {
        let token = rand_hex(32);
        let mut map = self.entries.lock();
        map.insert(
            token.clone(),
            OtpEntry {
                otp_type: otp_type.into(),
                data,
                created_at: Instant::now(),
            },
        );
        token
    }

    pub fn validate(&self, token: &str) -> Option<(String, Value)> {
        let mut map = self.entries.lock();
        let entry = map.remove(token)?;
        if entry.created_at.elapsed() > self.ttl {
            return None;
        }
        Some((entry.otp_type, entry.data))
    }

    pub fn len(&self) -> usize {
        self.entries.lock().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jwt_roundtrip() {
        let jm = JwtManager::new(12, 168);
        let tok = jm.generate_access_token("admin", "v2").unwrap();
        let claims = jm.validate_access_token(&tok).unwrap();
        assert_eq!(claims.username, "admin");
        assert_eq!(claims.version, "v2");
    }

    #[tokio::test]
    async fn otp_one_time_use() {
        let otp = OtpManager::new(Duration::from_secs(60), Duration::from_secs(30));
        let t = otp.create("connect", serde_json::json!({"username": "op1"}));
        assert!(otp.validate(&t).is_some());
        assert!(otp.validate(&t).is_none());
    }
}
