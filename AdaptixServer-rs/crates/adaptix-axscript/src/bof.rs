use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::Value;

/// Packs BOF arguments identically to `AdaptixServer/core/axscript/bridge_ax.go::bof_pack`.
pub fn bof_pack(types: &str, args: &[Value]) -> Result<String, String> {
    let items: Vec<&str> = if types.trim().is_empty() {
        Vec::new()
    } else {
        types.split(',').map(|s| s.trim()).collect()
    };

    if items.len() != args.len() {
        return Err("bof_pack: types count must match args count".into());
    }

    let mut data: Vec<u8> = Vec::new();
    for (item, val) in items.iter().zip(args.iter()) {
        match *item {
            "cstr" => {
                let s = js_val_to_string(val);
                let mut b = s.into_bytes();
                b.push(0);
                data.extend_from_slice(&(b.len() as u32).to_le_bytes());
                data.extend_from_slice(&b);
            }
            "wstr" => {
                let s = js_val_to_string(val);
                let mut units: Vec<u16> = s.encode_utf16().collect();
                units.push(0);
                let byte_len = (units.len() * 2) as u32;
                data.extend_from_slice(&byte_len.to_le_bytes());
                for u in units {
                    data.extend_from_slice(&u.to_le_bytes());
                }
            }
            "bytes" => {
                let s = js_val_to_string(val);
                let decoded = STANDARD.decode(s.as_bytes()).unwrap_or_default();
                data.extend_from_slice(&(decoded.len() as u32).to_le_bytes());
                data.extend_from_slice(&decoded);
            }
            "int" => {
                let n = js_val_to_i64(val) as i32;
                data.extend_from_slice(&n.to_le_bytes());
            }
            "short" => {
                let n = js_val_to_i64(val) as i16;
                data.extend_from_slice(&n.to_le_bytes());
            }
            other => return Err(format!("bof_pack: unknown type '{}'", other)),
        }
    }

    let mut out = Vec::with_capacity(4 + data.len());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&data);
    Ok(STANDARD.encode(out))
}

fn js_val_to_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        other => other.to_string(),
    }
}

fn js_val_to_i64(v: &Value) -> i64 {
    match v {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)).unwrap_or(0),
        Value::String(s) => s.trim().parse::<i64>().unwrap_or(0),
        Value::Bool(b) => i64::from(*b),
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn bof_pack_wstr_and_int() {
        let b64 = bof_pack("wstr,int,cstr", &[json!("A"), json!(42), json!("hi")]).unwrap();
        let raw = STANDARD.decode(b64).unwrap();
        let total = u32::from_le_bytes(raw[0..4].try_into().unwrap()) as usize;
        assert_eq!(total, raw.len() - 4);
        // wstr "A\0" => len 4, bytes 0x41,0x00,0x00,0x00
        assert_eq!(u32::from_le_bytes(raw[4..8].try_into().unwrap()), 4);
        assert_eq!(&raw[8..12], &[b'A', 0, 0, 0]);
        // int 42
        assert_eq!(i32::from_le_bytes(raw[12..16].try_into().unwrap()), 42);
        // cstr "hi\0" => len 3
        assert_eq!(u32::from_le_bytes(raw[16..20].try_into().unwrap()), 3);
        assert_eq!(&raw[20..23], b"hi\0");
    }
}
