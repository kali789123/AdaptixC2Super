pub mod auth;
pub mod handlers;
pub mod mcp;
pub mod webui;

use adaptix_core::Teamserver;
use adaptix_ipc::{HttpProxyRequest, HttpProxyRequestMeta};
use adaptix_profile::{AdaptixProfile, TsTLSConfig};
use adaptix_utils::krypt::sha256_hex;
use auth::{
    channel_ws_handler, connect_ws_handler, decoy_404_response, ip_geo_handler, login_handler,
    otp_download_sync_handler, otp_generate_handler, otp_upload_temp_handler, refresh_handler,
    subscribe_handler, sync_handler, AuthUser, ConnectorContext, PerIpMinuteLimiter,
};
use axum::body::{to_bytes, Body};
use axum::extract::{DefaultBodyLimit, FromRequestParts, Request, State};
use axum::http::{header, HeaderName, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use axum_server::tls_rustls::RustlsConfig;
use bytes::Bytes;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::collections::HashMap;
use std::fs::File;
use std::io::BufReader;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tower_http::timeout::TimeoutLayer;
use tracing::{error, info};

pub struct Connector {
    pub ctx: Arc<ConnectorContext>,
    pub router: Router,
    pub web_router: Option<Router>,
    pub cert_path: String,
    pub key_path: String,
    pub bind_addr: SocketAddr,
    pub web_bind_addr: Option<SocketAddr>,
    pub tls_cfg: TsTLSConfig,
}

impl Connector {
    pub fn build(ts: Arc<Teamserver>, enable_web: bool) -> Result<Self, String> {
        let prof: AdaptixProfile = ts.profile.read().clone();
        let mut ep = prof.server.endpoint.trim().to_string();
        if ep.is_empty() {
            ep = "/api".into();
        }
        if !ep.starts_with('/') {
            ep.insert(0, '/');
        }
        while ep.len() > 1 && ep.ends_with('/') {
            ep.pop();
        }

        let rate_limiter = prof
            .http_server
            .rate_limit
            .as_ref()
            .filter(|r| r.login_requests_per_minute > 0)
            .map(|r| Arc::new(PerIpMinuteLimiter::new(r.login_requests_per_minute)));

        let mut operators = HashMap::with_capacity(prof.server.operators.len());
        for (k, v) in &prof.server.operators {
            operators.insert(k.clone(), sha256_hex(v.as_bytes()));
        }

        let web_ui = webui::validate_and_load_web_ui(enable_web, prof.web.as_ref(), &ep)?;

        let ctx = Arc::new(ConnectorContext {
            ts: Arc::clone(&ts),
            endpoint: ep.clone(),
            only_hash: prof.server.only_password,
            hash_only: sha256_hex(prof.server.password.as_bytes()),
            operators,
            manage_password_hash: if prof.server.manage_password.is_empty() {
                String::new()
            } else {
                sha256_hex(prof.server.manage_password.as_bytes())
            },
            http_error: prof.http_server.error.clone(),
            rate_limiter,
            web_ui: web_ui.clone(),
        });

        let api_routes = Router::new()
            .route("/login", post(login_handler))
            .route("/refresh", post(refresh_handler))
            .route("/otp/generate", post(otp_generate_handler))
            .route(
                "/otp/upload/temp",
                post(otp_upload_temp_handler).layer(DefaultBodyLimit::max(2 * 1024 * 1024 * 1024)),
            )
            .route("/otp/download/sync", get(otp_download_sync_handler))
            .route("/connect", get(connect_ws_handler))
            .route("/channel", get(channel_ws_handler))
            .route("/sync", post(sync_handler))
            .route("/subscribe", post(subscribe_handler))
            .route("/ip/geo", post(ip_geo_handler))
            .route("/listener/list", get(handlers::listener_list))
            .route("/listener/create", post(handlers::listener_create))
            .route("/listener/edit", post(handlers::listener_edit))
            .route("/listener/stop", post(handlers::listener_stop))
            .route("/listener/pause", post(handlers::listener_pause))
            .route("/listener/resume", post(handlers::listener_resume))
            .route("/agent/list", get(handlers::agent_list))
            .route("/agent/build/schema", post(handlers::agent_build_schema))
            .route("/agent/generate", post(handlers::agent_generate))
            .route("/agent/remove", post(handlers::agent_remove))
            .route("/agent/command/file", post(handlers::agent_command_file))
            .route("/agent/command/execute", post(handlers::agent_command_execute))
            .route("/agent/command/raw", post(handlers::agent_command_raw))
            .route("/agent/console/remove", post(handlers::agent_console_remove))
            .route("/agent/set/tag", post(handlers::agent_set_tag))
            .route("/agent/set/mark", post(handlers::agent_set_mark))
            .route("/agent/set/color", post(handlers::agent_set_color))
            .route("/agent/update/data", post(handlers::agent_update_data))
            .route("/agent/task/list", get(handlers::agent_task_list))
            .route("/agent/task/cancel", post(handlers::agent_task_cancel))
            .route("/agent/task/delete", post(handlers::agent_task_delete))
            .route("/agent/task/hook", post(handlers::agent_task_hook))
            .route("/agent/task/save", post(handlers::agent_task_save))
            .route(
                "/mcp",
                post(mcp::mcp_post)
                    .get(mcp::mcp_get_or_delete)
                    .delete(mcp::mcp_get_or_delete),
            )
            .route("/chat/send", post(handlers::chat_send))
            .route("/download/list", get(handlers::download_list))
            .route("/download/sync", post(handlers::download_sync))
            .route("/download/delete", post(handlers::download_delete))
            .route("/screen/list", get(handlers::screen_list))
            .route("/screen/image", get(handlers::screen_image))
            .route("/screen/setnote", post(handlers::screen_setnote))
            .route("/screen/remove", post(handlers::screen_remove))
            .route("/creds/list", get(handlers::creds_list))
            .route("/creds/add", post(handlers::creds_add))
            .route("/creds/edit", post(handlers::creds_edit))
            .route("/creds/remove", post(handlers::creds_remove))
            .route("/creds/set/tag", post(handlers::creds_set_tag))
            .route("/targets/list", get(handlers::targets_list))
            .route("/targets/add", post(handlers::targets_add))
            .route("/targets/edit", post(handlers::targets_edit))
            .route("/targets/remove", post(handlers::targets_remove))
            .route("/targets/set/tag", post(handlers::targets_set_tag))
            .route("/tunnel/list", get(handlers::tunnel_list))
            .route("/tunnel/start/socks5", post(handlers::tunnel_start_socks5))
            .route("/tunnel/start/socks4", post(handlers::tunnel_start_socks4))
            .route("/tunnel/start/lportfwd", post(handlers::tunnel_start_lpf))
            .route("/tunnel/start/rportfwd", post(handlers::tunnel_start_rpf))
            .route("/tunnel/stop", post(handlers::tunnel_stop))
            .route("/tunnel/enable", post(handlers::tunnel_enable))
            .route("/tunnel/delete", post(handlers::tunnel_delete))
            .route("/tunnel/set/info", post(handlers::tunnel_set_info))
            .route("/service/list", get(handlers::service_list))
            .route("/service/call", post(handlers::service_call))
            .route("/axscript/list", post(handlers::axscript_list))
            .route("/axscript/commands", post(handlers::axscript_commands))
            .route("/axscript/load", post(handlers::axscript_load))
            .route("/axscript/unload", post(handlers::axscript_unload));

        let mut app = if ep == "/" {
            api_routes
        } else {
            Router::new().nest(&ep, api_routes)
        };

        app = app.fallback(fallback_dispatcher);

        let timeout_sec = prof.http_server.http.request_timeout_sec.max(1);
        let default_hdrs = Arc::new(prof.http_server.default_response_headers.clone());
        let app = app
            .layer(TimeoutLayer::new(Duration::from_secs(timeout_sec)))
            .layer(middleware::from_fn_with_state(
                default_hdrs,
                apply_default_headers,
            ))
            .with_state(Arc::clone(&ctx));

        let mut web_router = None;
        let mut web_bind_addr = None;
        if let Some(ref ui) = web_ui {
            if ui.port != prof.server.port {
                let addr: SocketAddr = format!("{}:{}", ui.interface, ui.port)
                    .parse()
                    .map_err(|e| format!("invalid Web bind address: {}", e))?;
                let ui_clone = ui.clone();
                let wr = Router::new().fallback(move |req: Request<Body>| {
                    let u = ui_clone.clone();
                    async move { webui::serve_web_request(&u, req).await }
                });
                web_router = Some(wr);
                web_bind_addr = Some(addr);
            }
        }

        let bind_addr: SocketAddr = format!("{}:{}", prof.server.interface, prof.server.port)
            .parse()
            .map_err(|e| format!("invalid Teamserver bind address: {}", e))?;

        Ok(Self {
            ctx,
            router: app,
            web_router,
            cert_path: prof.server.cert,
            key_path: prof.server.key,
            bind_addr,
            web_bind_addr,
            tls_cfg: prof.http_server.tls,
        })
    }

    pub async fn serve(self) -> Result<(), String> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let tls_config = build_rustls_config(&self.cert_path, &self.key_path, &self.tls_cfg)?;

        if let (Some(wr), Some(waddr)) = (self.web_router, self.web_bind_addr) {
            let w_tls = tls_config.clone();
            if let Some(ref ui) = self.ctx.web_ui {
                info!(
                    "Web UI enabled -> https://{}{}",
                    waddr,
                    if ui.path.is_empty() { "/" } else { &ui.path }
                );
            }
            tokio::spawn(async move {
                if let Err(e) = axum_server::bind_rustls(waddr, w_tls)
                    .serve(wr.into_make_service())
                    .await
                {
                    error!("Web UI listener failed: {}", e);
                }
            });
        } else if let Some(ref ui) = self.ctx.web_ui {
            info!(
                "Web UI enabled -> https://{}{}",
                self.bind_addr,
                if ui.path.is_empty() { "/" } else { &ui.path }
            );
        }

        info!("Teamserver HTTPS listening on https://{}", self.bind_addr);
        axum_server::bind_rustls(self.bind_addr, tls_config)
            .serve(
                self.router
                    .into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .map_err(|e| format!("HTTPS server error: {}", e))
    }
}

async fn apply_default_headers(
    State(hdrs): State<Arc<HashMap<String, String>>>,
    req: Request,
    next: Next,
) -> Response {
    let mut resp = next.run(req).await;
    for (k, v) in hdrs.iter() {
        if !k.is_empty() && !v.is_empty() {
            if let (Ok(hk), Ok(hv)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                resp.headers_mut().insert(hk, hv);
            }
        }
    }
    resp
}

async fn fallback_dispatcher(State(ctx): State<Arc<ConnectorContext>>, req: Request) -> Response {
    let method = req.method().as_str().to_uppercase();
    let full_path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();

    // 1. Check authenticated dynamic routes under endpoint prefix (e.g. /api/bofs/*)
    if let Some(rel_path) = strip_endpoint_prefix(&ctx.endpoint, &full_path) {
        if ctx.ts.dynamic_routes.lookup(&method, &rel_path, false).is_some() {
            let (mut parts, body) = req.into_parts();
            let auth = match AuthUser::from_request_parts(&mut parts, &ctx).await {
                Ok(u) => u,
                Err(resp) => return resp,
            };
            let rebuilt = Request::from_parts(parts, body);
            return forward_dynamic_to_sidecar(ctx, rebuilt, rel_path, query, Some(auth.username))
                .await;
        }
    }

    // 2. Check public dynamic routes registered by plugins (Stagers, hosting, etc.)
    if ctx
        .ts
        .dynamic_routes
        .lookup(&method, &full_path, true)
        .is_some()
    {
        return forward_dynamic_to_sidecar(ctx, req, full_path, query, None).await;
    }

    // 3. Same-port WebUI static / SPA handler
    if let Some(ref ui) = ctx.web_ui {
        if ui.port == ctx.ts.profile.read().server.port && webui::matches_web_path(ui, &full_path)
        {
            return webui::serve_web_request(ui, req).await;
        }
    }

    // 4. Default 404 decoy page
    decoy_404_response(&ctx.http_error)
}

fn strip_endpoint_prefix(endpoint: &str, full_path: &str) -> Option<String> {
    if endpoint == "/" {
        return Some(full_path.to_string());
    }
    if full_path == endpoint {
        return Some("/".into());
    }
    full_path
        .strip_prefix(&format!("{}/", endpoint))
        .map(|s| format!("/{}", s))
}

async fn forward_dynamic_to_sidecar(
    ctx: Arc<ConnectorContext>,
    req: Request,
    path: String,
    query: String,
    username: Option<String>,
) -> Response {
    let Ok(sc) = ctx.ts.get_sidecar() else {
        return StatusCode::BAD_GATEWAY.into_response();
    };
    let method = req.method().as_str().to_string();
    let mut headers_map: HashMap<String, Vec<String>> = HashMap::new();
    for (k, v) in req.headers() {
        if let Ok(s) = v.to_str() {
            headers_map
                .entry(k.as_str().to_string())
                .or_default()
                .push(s.to_string());
        }
    }
    let body_bytes: Bytes = match to_bytes(req.into_body(), 64 * 1024 * 1024).await {
        Ok(b) => b,
        Err(_) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
    };

    let proxy_req = HttpProxyRequest {
        meta: HttpProxyRequestMeta {
            method,
            path,
            query,
            headers: headers_map,
            username: username.clone().unwrap_or_default(),
            public: username.is_none(),
        },
        body: body_bytes,
    };

    match sc.proxy_http(proxy_req).await {
        Ok(resp) => {
            let status = StatusCode::from_u16(resp.meta.status).unwrap_or(StatusCode::OK);
            let mut builder = Response::builder().status(status);
            for (k, vals) in resp.meta.headers {
                if let Ok(hk) = HeaderName::from_bytes(k.as_bytes()) {
                    for v in vals {
                        if let Ok(hv) = HeaderValue::from_str(&v) {
                            builder = builder.header(hk.clone(), hv);
                        }
                    }
                }
            }
            builder
                .body(Body::from(resp.body))
                .unwrap_or_else(|_| StatusCode::BAD_GATEWAY.into_response())
        }
        Err(_) => StatusCode::BAD_GATEWAY.into_response(),
    }
}

pub fn build_rustls_config(
    cert_path: &str,
    key_path: &str,
    tls_cfg: &TsTLSConfig,
) -> Result<RustlsConfig, String> {
    let cert_file = File::open(Path::new(cert_path))
        .map_err(|e| format!("open cert '{}': {}", cert_path, e))?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("parse cert '{}': {}", cert_path, e))?;
    if certs.is_empty() {
        return Err(format!("no certificates found in '{}'", cert_path));
    }

    let key_file = File::open(Path::new(key_path))
        .map_err(|e| format!("open key '{}': {}", key_path, e))?;
    let mut key_reader = BufReader::new(key_file);
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| format!("parse key '{}': {}", key_path, e))?
        .ok_or_else(|| format!("no private key found in '{}'", key_path))?;

    let mut versions: Vec<&'static rustls::SupportedProtocolVersion> = Vec::new();
    let min_12 = tls_cfg.min_version.is_empty() || tls_cfg.min_version == "TLS1.2";
    let max_13 = tls_cfg.max_version.is_empty() || tls_cfg.max_version == "TLS1.3";
    if min_12 {
        versions.push(&rustls::version::TLS12);
    }
    if max_13 || !min_12 {
        versions.push(&rustls::version::TLS13);
    }

    let server_cfg = rustls::ServerConfig::builder_with_protocol_versions(&versions)
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("build rustls ServerConfig: {}", e))?;

    Ok(RustlsConfig::from_config(Arc::new(server_cfg)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use adaptix_db::Dbms;
    use adaptix_profile::AdaptixProfile;
    use adaptix_protocol::McpRequest;
    use axum::body::Body;
    use tempfile::tempdir;
    use tower::ServiceExt;

    fn test_profile(dir: &Path) -> AdaptixProfile {
        let mut p = AdaptixProfile::default();
        p.server.interface = "127.0.0.1".into();
        p.server.port = 18080;
        p.server.endpoint = "/api".into();
        p.server.only_password = true;
        p.server.password = "secret123".into();
        p.server.api_token = "ax_test_static_token".into();
        p.server.cert = dir.join("cert.pem").to_string_lossy().into();
        p.server.key = dir.join("key.pem").to_string_lossy().into();
        p.server.tls_autogen = true;
        p.apply_defaults();
        p.run_tls_autogen_if_configured().unwrap();
        p
    }

    #[tokio::test]
    async fn login_mcp_and_404_decoy_flow() {
        let dir = tempdir().unwrap();
        let prof = test_profile(dir.path());
        let db = Dbms::open_in_memory().unwrap();
        let ts = Teamserver::new(prof, db, dir.path().to_path_buf(), dir.path().join("qqwry.ipdb"));
        let conn = Connector::build(ts, false).unwrap();
        let app = conn.router;

        // 1. Decoy 404 on unknown route
        let resp404 = app
            .clone()
            .oneshot(Request::builder().uri("/unknown").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp404.status(), StatusCode::NOT_FOUND);

        // 2. Login success
        let login_req = Request::builder()
            .method("POST")
            .uri("/api/login")
            .body(Body::from(r#"{"username":"op","password":"secret123","version":"1.2"}"#))
            .unwrap();
        let login_resp = app.clone().oneshot(login_req).await.unwrap();
        assert_eq!(login_resp.status(), StatusCode::OK);
        let body = to_bytes(login_resp.into_body(), 65536).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let token = v["access_token"].as_str().unwrap().to_string();

        // 3. MCP initialize + tools/list via static token
        let mcp_req = Request::builder()
            .method("POST")
            .uri("/api/mcp")
            .header("Authorization", "Bearer ax_test_static_token")
            .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#))
            .unwrap();
        let mcp_resp = app.clone().oneshot(mcp_req).await.unwrap();
        assert_eq!(mcp_resp.status(), StatusCode::OK);
        let mbody = to_bytes(mcp_resp.into_body(), 1024 * 1024).await.unwrap();
        let mv: serde_json::Value = serde_json::from_slice(&mbody).unwrap();
        assert!(mv["result"]["tools"].as_array().unwrap().len() >= 24);

        // 4. OTP generate + sync with JWT
        let otp_req = Request::builder()
            .method("POST")
            .uri("/api/otp/generate")
            .header("Authorization", format!("Bearer {}", token))
            .body(Body::from(r#"{"type":"connect","data":{"client_type":1}}"#))
            .unwrap();
        let otp_resp = app.oneshot(otp_req).await.unwrap();
        assert_eq!(otp_resp.status(), StatusCode::OK);
        let obody = to_bytes(otp_resp.into_body(), 65536).await.unwrap();
        let ov: serde_json::Value = serde_json::from_slice(&obody).unwrap();
        assert_eq!(ov["ok"], true);
        assert!(!ov["message"].as_str().unwrap().is_empty());
        let _ = McpRequest {
            jsonrpc: "2.0".into(),
            id: None,
            method: "ping".into(),
            params: None,
        };
    }
}
