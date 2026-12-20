use adaptix_ipc::IpcSession;
use parking_lot::RwLock;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tracing::warn;
use uuid::Uuid;

pub const HOOK_PHASE_PRE: i32 = 0;
pub const HOOK_PHASE_POST: i32 = 1;

#[derive(Debug, Clone)]
pub struct HookEntry {
    pub id: String,
    pub name: String,
    pub event_type: String,
    pub phase: i32,
    pub priority: i32,
}

/// Manages sidecar-registered event hooks with pre-hook timeout and async post-hook dispatch.
pub struct EventManager {
    hooks: RwLock<HashMap<String, Vec<HookEntry>>>,
}

impl EventManager {
    pub fn new() -> Self {
        Self {
            hooks: RwLock::new(HashMap::new()),
        }
    }

    pub fn register(&self, event_type: String, name: String, phase: i32, priority: i32) -> String {
        let id = Uuid::new_v4().to_string();
        let entry = HookEntry {
            id: id.clone(),
            name,
            event_type: event_type.clone(),
            phase,
            priority,
        };
        let mut map = self.hooks.write();
        let list = map.entry(event_type).or_default();
        list.push(entry);
        list.sort_by_key(|h| h.priority);
        id
    }

    pub fn unregister_by_name(&self, name: &str) -> usize {
        let mut map = self.hooks.write();
        let mut removed = 0usize;
        for list in map.values_mut() {
            let before = list.len();
            list.retain(|h| h.name != name);
            removed += before - list.len();
        }
        removed
    }

    pub async fn emit_pre(
        &self,
        sidecar: Option<Arc<IpcSession>>,
        event_type: &str,
        payload: Value,
    ) -> Result<(), String> {
        let Some(sc) = sidecar else {
            return Ok(());
        };
        let matching: Vec<HookEntry> = {
            let map = self.hooks.read();
            map.get(event_type)
                .map(|l| l.iter().filter(|h| h.phase == HOOK_PHASE_PRE).cloned().collect())
                .unwrap_or_default()
        };
        for hook in matching {
            let res = sc
                .call_raw(
                    "Event.InvokeHook",
                    json!({ "hook_id": hook.id, "event_type": event_type, "event": payload }),
                    Some(Duration::from_secs(5)),
                )
                .await;
            if let Err(e) = res {
                return Err(format!("pre-hook {} rejected: {}", hook.name, e));
            }
        }
        Ok(())
    }

    pub fn emit_post(&self, sidecar: Option<Arc<IpcSession>>, event_type: &str, payload: Value) {
        let Some(sc) = sidecar else {
            return;
        };
        let matching: Vec<HookEntry> = {
            let map = self.hooks.read();
            map.get(event_type)
                .map(|l| l.iter().filter(|h| h.phase == HOOK_PHASE_POST).cloned().collect())
                .unwrap_or_default()
        };
        if matching.is_empty() {
            return;
        }
        let evt = event_type.to_string();
        tokio::spawn(async move {
            for hook in matching {
                if let Err(e) = sc
                    .call_raw(
                        "Event.InvokeHook",
                        json!({ "hook_id": hook.id, "event_type": evt, "event": payload }),
                        Some(Duration::from_secs(30)),
                    )
                    .await
                {
                    warn!("post-hook {} failed: {}", hook.name, e);
                }
            }
        });
    }
}

impl Default for EventManager {
    fn default() -> Self {
        Self::new()
    }
}
