use parking_lot::RwLock;
use serde::Deserialize;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

const MAX_CACHE: usize = 8192;

#[derive(Debug, Deserialize)]
struct IpDbMeta {
    node_count: u32,
    total_size: usize,
    fields: Vec<String>,
    languages: HashMap<String, usize>,
    #[serde(default)]
    v4node: Option<u32>,
}

struct LoadedDb {
    data: Vec<u8>,
    data_offset: usize,
    node_count: u32,
    v4_offset: u32,
    lang_off: usize,
    field_count: usize,
}

/// Reader for MaxMind-style `qqwry.ipdb` (1:1 compatible with core/utils/ipdb/ipdb.go).
pub struct IpDb {
    path: PathBuf,
    loaded: RwLock<Option<LoadedDb>>,
    cache: RwLock<HashMap<String, String>>,
}

impl IpDb {
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
            loaded: RwLock::new(None),
            cache: RwLock::new(HashMap::new()),
        }
    }

    fn ensure_loaded(&self) -> Result<(), String> {
        if self.loaded.read().is_some() {
            return Ok(());
        }
        let mut guard = self.loaded.write();
        if guard.is_some() {
            return Ok(());
        }
        let raw = std::fs::read(&self.path).map_err(|e| format!("read ipdb: {}", e))?;
        if raw.len() < 4 {
            return Err("ipdb file too small".into());
        }
        let meta_len = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
        if raw.len() < 4 + meta_len {
            return Err("ipdb truncated meta".into());
        }
        let meta: IpDbMeta =
            serde_json::from_slice(&raw[4..4 + meta_len]).map_err(|e| format!("ipdb meta: {}", e))?;
        let data_offset = 4 + meta_len;
        if raw.len() < data_offset + meta.total_size {
            return Err("ipdb truncated data".into());
        }

        let lang_off = meta
            .languages
            .get("CN")
            .copied()
            .or_else(|| meta.languages.values().next().copied())
            .unwrap_or(0);

        let v4_offset = if let Some(v) = meta.v4node {
            v
        } else {
            // Walk 96 zero bits (::/96 prefix) to reach IPv4 subtree
            let mut node = 0u32;
            let data = &raw[data_offset..];
            for i in 0..96 {
                if node >= meta.node_count {
                    break;
                }
                let bit = if i >= 80 { 1 } else { 0 };
                node = read_node(data, node, bit).unwrap_or(meta.node_count);
            }
            node
        };

        *guard = Some(LoadedDb {
            data: raw,
            data_offset,
            node_count: meta.node_count,
            v4_offset,
            lang_off,
            field_count: meta.fields.len(),
        });
        Ok(())
    }

    pub fn lookup(&self, ip_str: &str) -> String {
        if let Some(hit) = self.cache.read().get(ip_str) {
            return hit.clone();
        }
        let Ok(ip) = ip_str.trim().parse::<Ipv4Addr>() else {
            return String::new();
        };
        if ip.is_private() || ip.is_loopback() || ip.is_link_local() {
            return "内网".to_string();
        }
        if self.ensure_loaded().is_err() {
            return String::new();
        }
        let result = {
            let guard = self.loaded.read();
            let Some(db) = guard.as_ref() else {
                return String::new();
            };
            find_v4(db, ip).unwrap_or_default()
        };
        let mut cache = self.cache.write();
        if cache.len() >= MAX_CACHE {
            cache.clear();
        }
        cache.insert(ip_str.to_string(), result.clone());
        result
    }
}

fn read_node(data: &[u8], node: u32, idx: usize) -> Option<u32> {
    let off = (node as usize) * 8 + idx * 4;
    if off + 4 > data.len() {
        return None;
    }
    Some(u32::from_be_bytes([
        data[off],
        data[off + 1],
        data[off + 2],
        data[off + 3],
    ]))
}

fn find_v4(db: &LoadedDb, ip: Ipv4Addr) -> Option<String> {
    let data = &db.data[db.data_offset..];
    let octets = ip.octets();
    let mut node = db.v4_offset;
    for bit_idx in 0..32 {
        if node >= db.node_count {
            break;
        }
        let bit = ((octets[bit_idx >> 3] >> (7 - (bit_idx & 7))) & 1) as usize;
        node = read_node(data, node, bit)?;
    }
    if node <= db.node_count {
        return None;
    }
    let resolved = (node - db.node_count) as usize + (db.node_count as usize) * 8;
    if resolved + 2 > data.len() {
        return None;
    }
    let size = u16::from_be_bytes([data[resolved], data[resolved + 1]]) as usize;
    if resolved + 2 + size > data.len() {
        return None;
    }
    let record = std::str::from_utf8(&data[resolved + 2..resolved + 2 + size]).ok()?;
    let parts: Vec<&str> = record.split('\t').collect();
    if db.lang_off >= parts.len() {
        return None;
    }
    let end = (db.lang_off + db.field_count).min(parts.len());
    let mut out: Vec<&str> = Vec::new();
    for field in &parts[db.lang_off..end] {
        let f = field.trim();
        if f.is_empty() || out.last().copied() == Some(f) {
            continue;
        }
        out.push(f);
    }
    Some(out.join(" "))
}
