use arc_swap::ArcSwap;
use std::collections::HashMap;
use std::sync::Arc;

#[derive(Debug, Clone)]
pub struct DynamicRouteMeta {
    pub method: String,
    pub path: String,
    pub public: bool,
    pub raw: bool,
}

/// Lock-free dynamic HTTP endpoint registry mirroring core/server/ts_endpoints.go.
pub struct DynamicRouteRegistry {
    auth_routes: ArcSwap<HashMap<String, DynamicRouteMeta>>,
    public_routes: ArcSwap<HashMap<String, DynamicRouteMeta>>,
}

impl DynamicRouteRegistry {
    pub fn new() -> Self {
        Self {
            auth_routes: ArcSwap::from_pointee(HashMap::new()),
            public_routes: ArcSwap::from_pointee(HashMap::new()),
        }
    }

    fn key(method: &str, path: &str) -> String {
        format!("{}:{}", method.to_ascii_uppercase(), path)
    }

    pub fn register(&self, method: &str, path: &str, public: bool, raw: bool) -> Result<(), String> {
        let k = Self::key(method, path);
        let store = if public {
            &self.public_routes
        } else {
            &self.auth_routes
        };
        let mut next = (**store.load()).clone();
        if next.contains_key(&k) {
            return Err(format!("endpoint already registered: {}", k));
        }
        next.insert(
            k,
            DynamicRouteMeta {
                method: method.to_ascii_uppercase(),
                path: path.to_string(),
                public,
                raw,
            },
        );
        store.store(Arc::new(next));
        Ok(())
    }

    pub fn unregister(&self, method: &str, path: &str, public: bool) -> Result<(), String> {
        let k = Self::key(method, path);
        let store = if public {
            &self.public_routes
        } else {
            &self.auth_routes
        };
        let mut next = (**store.load()).clone();
        if next.remove(&k).is_none() {
            return Err(format!("endpoint not found: {}", k));
        }
        store.store(Arc::new(next));
        Ok(())
    }

    pub fn exists(&self, method: &str, path: &str, public: bool) -> bool {
        let k = Self::key(method, path);
        let store = if public {
            &self.public_routes
        } else {
            &self.auth_routes
        };
        store.load().contains_key(&k)
    }

    pub fn lookup(&self, method: &str, path: &str, public: bool) -> Option<DynamicRouteMeta> {
        let k = Self::key(method, path);
        let store = if public {
            &self.public_routes
        } else {
            &self.auth_routes
        };
        store.load().get(&k).cloned()
    }
}

impl Default for DynamicRouteRegistry {
    fn default() -> Self {
        Self::new()
    }
}
