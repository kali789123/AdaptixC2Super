use adaptix_profile::TsWebConfig;
use axum::body::Body;
use axum::http::{header, HeaderValue, Request, Response, StatusCode};
use axum::response::IntoResponse;
use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};
use tracing::warn;

#[derive(Debug, Clone)]
pub struct WebUiState {
    pub interface: String,
    pub port: u16,
    pub path: String,
    pub root: PathBuf,
    pub spa: bool,
    pub api_base: String,
    pub endpoint: String,
    pub placeholder: bool,
    pub missing_reason: String,
}

pub fn normalize_ui_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return "/".to_string();
    }
    let mut s = if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{}", trimmed)
    };
    while s.len() > 1 && s.ends_with('/') {
        s.pop();
    }
    s
}

pub fn static_asset_ext(name: &str) -> bool {
    let ext = Path::new(name)
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    matches!(
        ext.as_str(),
        "js" | "mjs"
            | "cjs"
            | "css"
            | "map"
            | "woff"
            | "woff2"
            | "ttf"
            | "otf"
            | "eot"
            | "png"
            | "jpg"
            | "jpeg"
            | "gif"
            | "svg"
            | "webp"
            | "ico"
            | "wasm"
            | "json"
            | "txt"
            | "xml"
            | "webmanifest"
            | "mp3"
            | "mp4"
            | "webm"
            | "ipdb"
    )
}

pub fn inspect_web_root(root: &str) -> (PathBuf, Option<String>) {
    let abs = std::fs::canonicalize(root).unwrap_or_else(|_| {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(root)
    });
    if !abs.exists() {
        return (
            abs,
            Some(format!(
                "Web.root {:?} does not exist (copy AdaptixWeb build into dist/web, or run: make web)",
                root
            )),
        );
    }
    if !abs.is_dir() {
        return (abs, Some(format!("Web.root {:?} is not a directory", root)));
    }
    let index_path = abs.join("index.html");
    let Ok(raw) = std::fs::read_to_string(&index_path) else {
        return (
            abs,
            Some(format!("Web.root {:?} missing index.html", root)),
        );
    };
    if raw.trim().is_empty() {
        return (abs, Some("index.html is empty".into()));
    }

    // Check referenced .js/.mjs/.css assets inside index.html
    let missing = find_missing_index_assets(&abs, &raw);
    if !missing.is_empty() {
        return (
            abs,
            Some(format!(
                "index.html references missing assets: {} (rebuild/copy AdaptixWeb -> dist/web)",
                missing.join(", ")
            )),
        );
    }

    if raw.contains("assets/") {
        let assets_dir = abs.join("assets");
        if !assets_dir.is_dir() {
            return (
                abs,
                Some("Web.root/assets missing (Vite bundle not deployed)".into()),
            );
        }
        let has_file = std::fs::read_dir(&assets_dir)
            .map(|rd| rd.flatten().any(|e| e.path().is_file()))
            .unwrap_or(false);
        if !has_file {
            return (
                abs,
                Some("Web.root/assets is empty (Vite bundle missing)".into()),
            );
        }
    }

    (abs, None)
}

fn find_missing_index_assets(root: &Path, html: &str) -> Vec<String> {
    let mut missing = Vec::new();
    let lower = html.to_ascii_lowercase();
    let mut idx = 0;
    while let Some(pos) = lower[idx..].find("src=").or_else(|| lower[idx..].find("href=")) {
        let start = idx + pos;
        let rest = &html[start..];
        let Some(eq_rel) = rest.find('=') else { break };
        let after_eq = rest[eq_rel + 1..].trim_start();
        let Some(quote) = after_eq.chars().next().filter(|c| *c == '"' || *c == '\'') else {
            idx = start + eq_rel + 1;
            continue;
        };
        let content = &after_eq[1..];
        let Some(end_q) = content.find(quote) else { break };
        let mut rref = content[..end_q].trim().to_string();
        idx = start + eq_rel + 1 + end_q + 2;

        if rref.is_empty()
            || rref.starts_with("data:")
            || rref.starts_with("http://")
            || rref.starts_with("https://")
            || rref.starts_with("//")
        {
            continue;
        }
        if let Some(qpos) = rref.find(['?', '#']) {
            rref.truncate(qpos);
        }
        let low = rref.to_ascii_lowercase();
        if !low.ends_with(".js") && !low.ends_with(".mjs") && !low.ends_with(".css") {
            continue;
        }
        let trimmed = rref.trim_start_matches('/');
        let mut cands = vec![trimmed.to_string()];
        if let Some(pos2) = trimmed.find('/') {
            cands.push(trimmed[pos2 + 1..].to_string());
        }
        if let Some(base) = Path::new(trimmed).file_name().and_then(|s| s.to_str()) {
            cands.push(format!("assets/{}", base));
        }
        let found = cands.iter().any(|c| {
            let fp = root.join(c);
            fp.is_file() && std::fs::metadata(&fp).map(|m| m.len() > 0).unwrap_or(false)
        });
        if !found {
            missing.push(rref);
        }
    }
    missing
}

pub fn validate_and_load_web_ui(
    enable_web: bool,
    web: Option<&TsWebConfig>,
    endpoint: &str,
) -> Result<Option<WebUiState>, String> {
    if !enable_web {
        return Ok(None);
    }
    let cfg = web.cloned().unwrap_or_default();
    let interface = if cfg.interface.trim().is_empty() {
        "0.0.0.0".to_string()
    } else {
        cfg.interface.trim().to_string()
    };
    let port = if cfg.port == 0 { 8080 } else { cfg.port };
    let path = normalize_ui_path(&cfg.path);
    let root_raw = if cfg.root.trim().is_empty() {
        "web"
    } else {
        cfg.root.trim()
    };
    let mut ep = endpoint.trim().to_string();
    if ep.is_empty() {
        ep = "/api".to_string();
    }
    if !ep.starts_with('/') {
        ep.insert(0, '/');
    }
    while ep.len() > 1 && ep.ends_with('/') {
        ep.pop();
    }

    if path == ep
        || (path != "/"
            && ep != "/"
            && (path.starts_with(&format!("{}/", ep)) || ep.starts_with(&format!("{}/", path))))
    {
        return Err(format!(
            "Web.path {:?} conflicts with Teamserver.endpoint {:?}",
            path, ep
        ));
    }

    let (abs_root, reason) = inspect_web_root(root_raw);
    let (placeholder, missing_reason) = match reason {
        Some(r) => {
            warn!(
                "Web UI incomplete - serving diagnostic page at {}: {}",
                path, r
            );
            (true, r)
        }
        None => (false, String::new()),
    };

    Ok(Some(WebUiState {
        interface,
        port,
        path,
        root: abs_root,
        spa: cfg.spa_enabled(),
        api_base: cfg.api_base.trim().to_string(),
        endpoint: ep,
        placeholder,
        missing_reason,
    }))
}

pub fn matches_web_path(ui: &WebUiState, req_path: &str) -> bool {
    if ui.path == "/" {
        return true;
    }
    req_path == ui.path || req_path.starts_with(&format!("{}/", ui.path))
}

pub async fn serve_web_request(ui: &WebUiState, req: Request<Body>) -> Response<Body> {
    let req_path = req.uri().path();
    let rel = if ui.path == "/" {
        req_path.to_string()
    } else if req_path == ui.path || req_path == format!("{}/", ui.path) {
        "/".to_string()
    } else if let Some(rest) = req_path.strip_prefix(&ui.path) {
        if rest.is_empty() {
            "/".to_string()
        } else {
            rest.to_string()
        }
    } else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let clean_rel = sanitize_web_rel_path(&rel);
    if clean_rel == "config.json" {
        let body = serde_json::json!({
            "api_base": ui.api_base,
            "endpoint": ui.endpoint,
            "path": ui.path,
        })
        .to_string();
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
            .header(header::CACHE_CONTROL, "no-store")
            .body(Body::from(body))
            .unwrap();
    }

    if ui.placeholder {
        return placeholder_response(ui);
    }

    if clean_rel.is_empty() {
        return serve_static_file(&ui.root.join("index.html"), "index.html").await;
    }

    let candidate = ui.root.join(&clean_rel);
    if candidate.is_file() {
        return serve_static_file(&candidate, &clean_rel).await;
    }

    if static_asset_ext(&clean_rel) {
        return StatusCode::NOT_FOUND.into_response();
    }

    if ui.spa {
        return serve_static_file(&ui.root.join("index.html"), "index.html").await;
    }
    StatusCode::NOT_FOUND.into_response()
}

fn sanitize_web_rel_path(rel: &str) -> String {
    let mut parts: Vec<String> = Vec::new();
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(s) => {
                let st = s.to_string_lossy();
                if !st.is_empty() {
                    parts.push(st.into_owned());
                }
            }
            Component::ParentDir => {
                parts.pop();
            }
            _ => {}
        }
    }
    parts.join("/")
}

async fn serve_static_file(path: &Path, rel_name: &str) -> Response<Body> {
    let Ok(bytes) = tokio::fs::read(path).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mime = guess_mime(path);
    let cache = if rel_name.starts_with("assets/") {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, HeaderValue::from_static(mime))
        .header(header::CACHE_CONTROL, HeaderValue::from_static(cache))
        .body(Body::from(bytes))
        .unwrap()
}

fn guess_mime(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "js" | "mjs" | "cjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "wasm" => "application/wasm",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn placeholder_response(ui: &WebUiState) -> Response<Body> {
    let reason = html_escape(if ui.missing_reason.is_empty() {
        "Web static files are missing or incomplete"
    } else {
        &ui.missing_reason
    });
    let root = html_escape(&ui.root.to_string_lossy());
    let path = html_escape(&ui.path);
    let ep = html_escape(&ui.endpoint);
    let html = format!(
        r#"<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8"/>
  <meta name="viewport" content="width=device-width, initial-scale=1"/>
  <title>Adaptix Web UI — 未部署</title>
</head>
<body style="background:#0b0d10;color:#e8eaed;font-family:sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0">
  <div style="max-width:40rem;padding:1.75rem;border:1px solid #2a3140;border-radius:12px;background:#12161c">
    <h1 style="font-size:1.15rem;margin:0 0 .75rem">Adaptix Web 控制台未部署</h1>
    <p>{reason}</p>
    <ul>
      <li>Web.path = <code>{path}</code></li>
      <li>Web.root = <code>{root}</code></li>
      <li>API = <code>{ep}</code></li>
    </ul>
  </div>
</body>
</html>"#
    );
    Response::builder()
        .status(StatusCode::SERVICE_UNAVAILABLE)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(html))
        .unwrap()
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

pub fn known_static_exts_present() -> HashSet<&'static str> {
    ["js", "css", "html"].into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn missing_js_must_not_spa_fallback() {
        let dir = tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("assets")).unwrap();
        std::fs::write(
            dir.path().join("index.html"),
            r#"<html><script src="/ui/assets/main.js"></script></html>"#,
        )
        .unwrap();
        std::fs::write(dir.path().join("assets/main.js"), "console.log(1)").unwrap();

        let cfg = TsWebConfig {
            interface: "127.0.0.1".into(),
            port: 8080,
            path: "/ui".into(),
            root: dir.path().to_string_lossy().into(),
            spa: Some(true),
            api_base: String::new(),
        };
        let ui = validate_and_load_web_ui(true, Some(&cfg), "/api")
            .unwrap()
            .unwrap();
        assert!(!ui.placeholder);

        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let req = Request::builder()
                .uri("/ui/assets/missing.js")
                .body(Body::empty())
                .unwrap();
            let resp = serve_web_request(&ui, req).await;
            assert_eq!(resp.status(), StatusCode::NOT_FOUND);

            let req_spa = Request::builder()
                .uri("/ui/dashboard")
                .body(Body::empty())
                .unwrap();
            let resp_spa = serve_web_request(&ui, req_spa).await;
            assert_eq!(resp_spa.status(), StatusCode::OK);
        });
    }
}
