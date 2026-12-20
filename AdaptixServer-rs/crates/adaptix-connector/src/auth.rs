use adaptix_core::Teamserver;
use adaptix_profile::TsHttpError;
use adaptix_protocol::{
    BuildChannelData, IpGeoRequest, LoginRequest, LoginResponse, OtpGenerateRequest,
    SubscribeRequest, BUILD_LOG_ERROR, BUILD_LOG_SUCCESS, CLIENT_TYPE_UI,
};
use adaptix_utils::krypt::{constant_time_str_eq, sha256_hex};
use axum::body::Body;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, FromRef, FromRequestParts, Multipart, Query, State};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use parking_lot::Mutex;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tracing::{error, warn};

pub struct ConnectorContext {
    pub ts: Arc<Teamserver>,
    pub endpoint: String,
    pub only_hash: bool,
    pub hash_only: String,
    pub operators: HashMap<String, String>,
    pub manage_password_hash: String,
    pub http_error: TsHttpError,
    pub rate_limiter: Option<Arc<PerIpMinuteLimiter>>,
    pub web_ui: Option<crate::webui::WebUiState>,
}

impl FromRef<Arc<ConnectorContext>> for Arc<Teamserver> {
    fn from_ref(ctx: &Arc<ConnectorContext>) -> Self {
        Arc::clone(&ctx.ts)
    }
}

pub fn decoy_404_response(err: &TsHttpError) -> Response {
    let status = StatusCode::from_u16(if err.status == 0 { 404 } else { err.status })
        .unwrap_or(StatusCode::NOT_FOUND);
    let body = if err.page_content.is_empty() {
        "404 page not found".to_string()
    } else {
        err.page_content.clone()
    };
    let mut resp = Response::builder().status(status);
    for (k, v) in &err.headers {
        if let (Ok(hk), Ok(hv)) = (
            header::HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            resp = resp.header(hk, hv);
        }
    }
    resp.body(Body::from(body))
        .unwrap_or_else(|_| StatusCode::NOT_FOUND.into_response())
}

pub struct AuthUser {
    pub username: String,
    pub version: String,
}

#[axum::async_trait]
impl FromRequestParts<Arc<ConnectorContext>> for AuthUser {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<ConnectorContext>,
    ) -> Result<Self, Self::Rejection> {
        let mut token_str = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
            .unwrap_or_default();

        if token_str.is_empty() {
            if let Some(q) = parts.uri.query() {
                for pair in q.split('&') {
                    if let Some(val) = pair.strip_prefix("access_token=") {
                        if !val.is_empty() {
                            token_str = format!("Bearer {}", val);
                            break;
                        }
                    }
                }
            }
        }

        let Some(raw_token) = token_str.strip_prefix("Bearer ") else {
            return Err(decoy_404_response(&state.http_error));
        };

        {
            let prof = state.ts.profile.read();
            if prof.check_static_api_token(raw_token) {
                return Ok(AuthUser {
                    username: "api-token".into(),
                    version: String::new(),
                });
            }
        }

        match state.ts.jwt.validate_access_token(raw_token) {
            Ok(claims) => Ok(AuthUser {
                username: claims.username,
                version: claims.version,
            }),
            Err(_) => Err(decoy_404_response(&state.http_error)),
        }
    }
}

pub struct PerIpMinuteLimiter {
    limit: u32,
    hits: Mutex<HashMap<IpAddr, Vec<Instant>>>,
}

impl PerIpMinuteLimiter {
    pub fn new(limit: u32) -> Self {
        Self {
            limit,
            hits: Mutex::new(HashMap::new()),
        }
    }

    pub fn allow(&self, ip: IpAddr) -> bool {
        if self.limit == 0 {
            return true;
        }
        let now = Instant::now();
        let cutoff = now - Duration::from_secs(60);
        let mut map = self.hits.lock();
        let entry = map.entry(ip).or_default();
        entry.retain(|&t| t > cutoff);
        if entry.len() >= self.limit as usize {
            return false;
        }
        entry.push(now);
        true
    }
}

pub async fn login_handler(
    State(ctx): State<Arc<ConnectorContext>>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    body: axum::body::Bytes,
) -> Response {
    if let Some(ref lim) = ctx.rate_limiter {
        let ip = connect_info
            .map(|c| c.0.ip())
            .unwrap_or_else(|| IpAddr::from([127, 0, 0, 1]));
        if !lim.allow(ip) {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(json!({ "error": "rate_limited", "message": "too many login attempts" })),
            )
                .into_response();
        }
    }

    let Ok(creds) = serde_json::from_slice::<LoginRequest>(&body) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid_request", "message": "invalid JSON body" })),
        )
            .into_response();
    };

    let recv_hash = sha256_hex(creds.password.as_bytes());
    let authorized = if ctx.only_hash {
        constant_time_str_eq(&recv_hash, &ctx.hash_only)
    } else {
        ctx.operators
            .get(&creds.username)
            .map(|expected| constant_time_str_eq(&recv_hash, expected))
            .unwrap_or(false)
    };

    if !authorized {
        let msg = if ctx.only_hash {
            "incorrect password"
        } else {
            "unknown user or incorrect password"
        };
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized", "message": msg })),
        )
            .into_response();
    }

    let Ok(access_token) = ctx
        .ts
        .jwt
        .generate_access_token(&creds.username, &creds.version)
    else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "server_error", "message": "could not generate access token" })),
        )
            .into_response();
    };
    let Ok(refresh_token) = ctx
        .ts
        .jwt
        .generate_refresh_token(&creds.username, &creds.version)
    else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "server_error", "message": "could not generate refresh token" })),
        )
            .into_response();
    };

    (
        StatusCode::OK,
        Json(LoginResponse {
            access_token,
            refresh_token,
        }),
    )
        .into_response()
}

pub async fn refresh_handler(
    State(ctx): State<Arc<ConnectorContext>>,
    headers: HeaderMap,
) -> Response {
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let Some(refresh_tok) = auth.strip_prefix("Bearer ") else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized", "message": "refresh token required" })),
        )
            .into_response();
    };
    let Ok(claims) = ctx.ts.jwt.validate_refresh_token(refresh_tok) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized", "message": "invalid refresh token" })),
        )
            .into_response();
    };
    match ctx
        .ts
        .jwt
        .generate_access_token(&claims.username, &claims.version)
    {
        Ok(tok) => (StatusCode::OK, Json(json!({ "access_token": tok }))).into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "server_error", "message": "could not generate access token" })),
        )
            .into_response(),
    }
}

pub async fn sync_handler(
    State(ctx): State<Arc<ConnectorContext>>,
    auth: AuthUser,
) -> Json<Value> {
    ctx.ts.wait_pending_connect(&auth.username).await;
    let ts = Arc::clone(&ctx.ts);
    let user = auth.username.clone();
    tokio::spawn(async move {
        ts.sync_client(&user);
    });
    Json(json!({ "message": "sync started", "ok": true }))
}

pub async fn subscribe_handler(
    State(ctx): State<Arc<ConnectorContext>>,
    auth: AuthUser,
    body: axum::body::Bytes,
) -> Response {
    let Ok(req) = serde_json::from_slice::<SubscribeRequest>(&body) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "message": "Invalid subscribe request", "ok": false })),
        )
            .into_response();
    };
    if req.categories.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "message": "No categories specified", "ok": false })),
        )
            .into_response();
    }
    ctx.ts.wait_pending_connect(&auth.username).await;
    ctx.ts
        .broker
        .update_subscriptions(&auth.username, req.categories, req.console_team_mode);
    (
        StatusCode::OK,
        Json(json!({ "message": "subscribe started", "ok": true })),
    )
        .into_response()
}

pub async fn ip_geo_handler(
    State(ctx): State<Arc<ConnectorContext>>,
    _auth: AuthUser,
    body: axum::body::Bytes,
) -> Json<Value> {
    let Ok(req) = serde_json::from_slice::<IpGeoRequest>(&body) else {
        return Json(json!({ "ok": false, "message": "invalid action" }));
    };
    let mut items = serde_json::Map::new();
    for ip in req.ips {
        if ip.is_empty() {
            continue;
        }
        let loc = ctx.ts.ipdb.lookup(&ip);
        items.insert(ip, Value::String(loc));
    }
    Json(json!({ "ok": true, "items": items }))
}

pub async fn otp_generate_handler(
    State(ctx): State<Arc<ConnectorContext>>,
    auth: AuthUser,
    body: axum::body::Bytes,
) -> Response {
    let Ok(req) = serde_json::from_slice::<OtpGenerateRequest>(&body) else {
        return decoy_404_response(&ctx.http_error);
    };
    if req.data.is_null() && req.id.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "message": "data is required", "ok": false })),
        )
            .into_response();
    }

    let payload = match req.otp_type.as_str() {
        "connect" => {
            let ct = req
                .data
                .get("client_type")
                .and_then(|v| v.as_u64())
                .map(|v| v as u8)
                .or(req.client_type)
                .unwrap_or(CLIENT_TYPE_UI);
            let team_mode = req
                .data
                .get("console_team_mode")
                .and_then(|v| v.as_bool())
                .or(req.console_team_mode)
                .unwrap_or(false);
            let subs: Vec<String> = req
                .data
                .get("subscriptions")
                .and_then(|v| serde_json::from_value(v.clone()).ok())
                .unwrap_or(req.subscriptions);
            json!({
                "username": auth.username,
                "version": auth.version,
                "client_type": ct,
                "console_team_mode": team_mode,
                "subscriptions": subs,
            })
        }
        "channel_tunnel" | "channel_terminal" | "channel_agent_build" => {
            json!({
                "username": auth.username,
                "channel_data": req.data,
            })
        }
        "download" | "tmp_upload" => {
            let fid = req
                .data
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or(&req.id)
                .to_string();
            json!({ "id": fid })
        }
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "message": "unknown OTP type", "ok": false })),
            )
                .into_response();
        }
    };

    let otp = ctx.ts.otp.create(req.otp_type, payload);
    (StatusCode::OK, Json(json!({ "message": otp, "ok": true }))).into_response()
}

#[derive(Deserialize)]
pub struct OtpQuery {
    #[serde(default)]
    pub otp: String,
}

pub async fn otp_download_sync_handler(
    State(ctx): State<Arc<ConnectorContext>>,
    Query(q): Query<OtpQuery>,
) -> Response {
    if q.otp.is_empty() {
        return decoy_404_response(&ctx.http_error);
    }
    let Some((otp_type, data)) = ctx.ts.otp.validate(&q.otp) else {
        return decoy_404_response(&ctx.http_error);
    };
    if otp_type != "download" {
        return decoy_404_response(&ctx.http_error);
    }
    let fid = data.get("id").and_then(|v| v.as_str()).unwrap_or("");
    let Ok(path) = ctx.ts.download_get_filepath(fid) else {
        return (StatusCode::NOT_FOUND, "download not found").into_response();
    };
    let Ok(bytes) = tokio::fs::read(&path).await else {
        return (StatusCode::NOT_FOUND, "File not found").into_response();
    };
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("download.bin");
    Response::builder()
        .status(StatusCode::OK)
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename={}", fname),
        )
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CONTENT_LENGTH, bytes.len().to_string())
        .body(Body::from(bytes))
        .unwrap()
}

pub async fn otp_upload_temp_handler(
    State(ctx): State<Arc<ConnectorContext>>,
    Query(q): Query<OtpQuery>,
    mut multipart: Multipart,
) -> Response {
    if q.otp.is_empty() {
        return decoy_404_response(&ctx.http_error);
    }
    let Some((otp_type, data)) = ctx.ts.otp.validate(&q.otp) else {
        return decoy_404_response(&ctx.http_error);
    };
    if otp_type != "tmp_upload" {
        return decoy_404_response(&ctx.http_error);
    }
    let fid = data.get("id").and_then(|v| v.as_str()).unwrap_or("");
    let Ok(save_path) = ctx.ts.upload_get_filepath(fid) else {
        return (StatusCode::NOT_FOUND, "invalid upload id").into_response();
    };

    while let Ok(Some(field)) = multipart.next_field().await {
        if field.name() == Some("file") || field.file_name().is_some() {
            match field.bytes().await {
                Ok(bytes) => {
                    if let Err(e) = tokio::fs::write(&save_path, &bytes).await {
                        return (StatusCode::NOT_FOUND, e.to_string()).into_response();
                    }
                    return (StatusCode::OK, "").into_response();
                }
                Err(e) => return (StatusCode::NOT_FOUND, e.to_string()).into_response(),
            }
        }
    }
    (StatusCode::NOT_FOUND, "missing multipart 'file'").into_response()
}

pub async fn connect_ws_handler(
    State(ctx): State<Arc<ConnectorContext>>,
    Query(q): Query<OtpQuery>,
    ws: WebSocketUpgrade,
) -> Response {
    if q.otp.is_empty() {
        return decoy_404_response(&ctx.http_error);
    }
    let Some((otp_type, data)) = ctx.ts.otp.validate(&q.otp) else {
        return decoy_404_response(&ctx.http_error);
    };
    if otp_type != "connect" {
        return decoy_404_response(&ctx.http_error);
    }

    let username = data
        .get("username")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let version = data
        .get("version")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let client_type = data
        .get("client_type")
        .and_then(|v| v.as_u64())
        .unwrap_or(CLIENT_TYPE_UI as u64) as u8;
    let console_team_mode = data
        .get("console_team_mode")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let subscriptions: Vec<String> = data
        .get("subscriptions")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();

    ctx.ts.begin_pending_connect(&username);
    let ts = Arc::clone(&ctx.ts);

    ws.on_upgrade(move |socket| async move {
        handle_connect_ws(
            ts,
            socket,
            username,
            version,
            client_type,
            console_team_mode,
            subscriptions,
        )
        .await;
    })
}

async fn handle_connect_ws(
    ts: Arc<Teamserver>,
    socket: WebSocket,
    username: String,
    version: String,
    client_type: u8,
    console_team_mode: bool,
    subscriptions: Vec<String>,
) {
    let (session, mut rx) = ts.broker.register_client(
        username.clone(),
        version,
        client_type,
        console_team_mode,
        subscriptions,
    );
    let conn_id = session.conn_id.clone();
    ts.end_pending_connect(&username);

    let (mut ws_tx, mut ws_rx) = socket.split();
    let send_task = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            if ws_tx.send(Message::Text(msg)).await.is_err() {
                break;
            }
        }
    });

    while let Some(Ok(msg)) = ws_rx.next().await {
        if matches!(msg, Message::Close(_)) {
            break;
        }
    }

    ts.broker.unregister_conn(&conn_id);
    send_task.abort();
}

pub async fn channel_ws_handler(
    State(ctx): State<Arc<ConnectorContext>>,
    Query(q): Query<OtpQuery>,
    ws: WebSocketUpgrade,
) -> Response {
    if q.otp.is_empty() {
        return decoy_404_response(&ctx.http_error);
    }
    let Some((otp_type, data)) = ctx.ts.otp.validate(&q.otp) else {
        return decoy_404_response(&ctx.http_error);
    };
    if !otp_type.starts_with("channel_") {
        return decoy_404_response(&ctx.http_error);
    }
    let username = data
        .get("username")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let channel_data = data
        .get("channel_data")
        .cloned()
        .unwrap_or(Value::Null)
        .to_string();

    ctx.ts.wait_pending_connect(&username).await;
    if !ctx.ts.broker.client_exists(&username) {
        return (
            StatusCode::NETWORK_AUTHENTICATION_REQUIRED,
            Json(json!({ "message": "Server error: client not connected", "ok": false })),
        )
            .into_response();
    }

    let ts = Arc::clone(&ctx.ts);
    ws.on_upgrade(move |socket| async move {
        match otp_type.as_str() {
            "channel_tunnel" => handle_tunnel_ws(ts, socket, channel_data).await,
            "channel_terminal" => handle_terminal_ws(ts, socket, channel_data).await,
            "channel_agent_build" => handle_build_ws(ts, socket, channel_data).await,
            _ => {}
        }
    })
}

async fn handle_tunnel_ws(ts: Arc<Teamserver>, socket: WebSocket, channel_data: String) {
    let Ok((ch, mut rx)) = ts.tunnel_open_ws_channel(&channel_data).await else {
        return;
    };
    let channel_id = ch.channel_id;
    let agent_id = ch.agent_id.clone();
    let is_udp = ch.is_udp;
    let (mut ws_tx, mut ws_rx) = socket.split();

    let ts_w = Arc::clone(&ts);
    let write_task = tokio::spawn(async move {
        while let Some(chunk) = rx.recv().await {
            if ws_tx.send(Message::Binary(chunk.to_vec())).await.is_err() {
                break;
            }
            ts_w.tunnels
                .maybe_resume_channel(ts_w.sidecar.load_full(), channel_id)
                .await;
        }
    });

    while let Some(Ok(msg)) = ws_rx.next().await {
        match msg {
            Message::Binary(data) => {
                if ch.is_direct.load(Ordering::SeqCst) {
                    if let Some(sc) = ts.sidecar.load_full() {
                        if sc
                            .send_tunnel_frame(
                                channel_id,
                                adaptix_ipc::STREAM_OP_DATA,
                                Bytes::from(data),
                            )
                            .await
                            .is_err()
                        {
                            break;
                        }
                    } else {
                        break;
                    }
                } else if ts
                    .send_tunnel_write_task(&agent_id, channel_id, is_udp, &data)
                    .await
                    .is_err()
                {
                    break;
                }
            }
            Message::Close(_) => break,
            _ => {}
        }
    }

    let _ = ts.send_tunnel_close_task(&agent_id, channel_id).await;
    ts.tunnels.on_sidecar_tunnel_frame(
        ts.sidecar.load_full(),
        channel_id,
        adaptix_ipc::STREAM_OP_CLOSE,
        Bytes::new(),
    );
    write_task.abort();
}

async fn handle_terminal_ws(ts: Arc<Teamserver>, socket: WebSocket, channel_data: String) {
    let Ok((term_key, agent_id, oem_cp, mut rx)) = ts.terminal_open_ws_channel(&channel_data).await
    else {
        return;
    };
    let (mut ws_tx, mut ws_rx) = socket.split();
    let write_task = tokio::spawn(async move {
        while let Some(chunk) = rx.recv().await {
            if ws_tx.send(Message::Binary(chunk.to_vec())).await.is_err() {
                break;
            }
        }
    });

    while let Some(Ok(msg)) = ws_rx.next().await {
        match msg {
            Message::Binary(data) => {
                if ts
                    .terminal_write_to_agent(&agent_id, &term_key, oem_cp, &data)
                    .await
                    .is_err()
                {
                    break;
                }
            }
            Message::Text(txt) => {
                if ts
                    .terminal_write_to_agent(&agent_id, &term_key, oem_cp, txt.as_bytes())
                    .await
                    .is_err()
                {
                    break;
                }
            }
            Message::Close(_) => break,
            _ => {}
        }
    }

    ts.terminal_close_channel(&agent_id, &term_key).await;
    write_task.abort();
}

async fn handle_build_ws(ts: Arc<Teamserver>, socket: WebSocket, channel_data: String) {
    let Ok(bd) = serde_json::from_str::<BuildChannelData>(&channel_data) else {
        return;
    };
    if bd.agent_name.is_empty() || bd.listeners_name.is_empty() {
        return;
    }
    let (mut ws_tx, mut ws_rx) = socket.split();
    let Some(Ok(first)) = ws_rx.next().await else {
        return;
    };
    let config = match first {
        Message::Text(t) => t,
        Message::Binary(b) => String::from_utf8_lossy(&b).into_owned(),
        _ => return,
    };

    let (log_tx, mut log_rx) = mpsc::channel::<Value>(128);
    let (ws_out_tx, mut ws_out_rx) = mpsc::channel::<String>(128);

    let sender_task = tokio::spawn(async move {
        while let Some(txt) = ws_out_rx.recv().await {
            if ws_tx.send(Message::Text(txt)).await.is_err() {
                break;
            }
        }
    });

    let fwd_tx = ws_out_tx.clone();
    let log_fwd = tokio::spawn(async move {
        while let Some(v) = log_rx.recv().await {
            let status = v.get("status").and_then(|x| x.as_i64()).unwrap_or(1);
            let message = v.get("message").and_then(|x| x.as_str()).unwrap_or("");
            let _ = fwd_tx
                .send(json!({ "status": status, "message": message }).to_string())
                .await;
        }
    });

    match ts
        .agent_build_stream(&bd.agent_name, &bd.listeners_name, &config, log_tx)
        .await
    {
        Ok((bytes, filename)) => {
            let _ = ws_out_tx
                .send(
                    json!({
                        "status": BUILD_LOG_SUCCESS,
                        "message": format!("Built {} ({} bytes)", filename, bytes.len()),
                    })
                    .to_string(),
                )
                .await;
            let _ = ws_out_tx
                .send(
                    json!({
                        "status": 4,
                        "filename": filename,
                        "content": STANDARD.encode(bytes),
                    })
                    .to_string(),
                )
                .await;
        }
        Err(e) => {
            error!("agent build channel failed: {}", e);
            let _ = ws_out_tx
                .send(json!({ "status": BUILD_LOG_ERROR, "message": e }).to_string())
                .await;
        }
    }

    drop(ws_out_tx);
    let _ = log_fwd.await;
    let _ = sender_task.await;
}
