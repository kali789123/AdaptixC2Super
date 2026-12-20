use crate::auth::{decoy_404_response, AuthUser, ConnectorContext};
use adaptix_protocol::*;
use adaptix_utils::krypt::{constant_time_str_eq, sha256_hex};
use adaptix_utils::valid::valid_sbn_string;
use axum::body::Body;
use axum::extract::{Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;

fn ok_msg(msg: impl Into<String>) -> Json<Value> {
    Json(json!({ "message": msg.into(), "ok": true }))
}

fn err_msg(msg: impl Into<String>) -> Json<Value> {
    Json(json!({ "message": msg.into(), "ok": false }))
}

fn json_string_resp(raw: String) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .body(Body::from(raw))
        .unwrap()
}

// ---- Listeners ----

pub async fn listener_list(State(ctx): State<Arc<ConnectorContext>>, _auth: AuthUser) -> Response {
    let list = ctx.ts.listener_list();
    json_string_resp(serde_json::to_string(&list).unwrap_or_else(|_| "[]".into()))
}

pub async fn listener_create(
    State(ctx): State<Arc<ConnectorContext>>,
    _auth: AuthUser,
    body: axum::body::Bytes,
) -> Response {
    let Ok(req) = serde_json::from_slice::<ListenerCreateRequest>(&body) else {
        return decoy_404_response(&ctx.http_error);
    };
    if !valid_sbn_string(&req.name) {
        return Json(json!({ "message": "Invalid listener name", "ok": false })).into_response();
    }
    match ctx
        .ts
        .listener_start(&req.name, &req.config_type, &req.config, 0, "", Vec::new(), false)
        .await
    {
        Ok(()) => ok_msg("Listener started").into_response(),
        Err(e) => err_msg(e).into_response(),
    }
}

pub async fn listener_edit(
    State(ctx): State<Arc<ConnectorContext>>,
    _auth: AuthUser,
    body: axum::body::Bytes,
) -> Response {
    let Ok(req) = serde_json::from_slice::<ListenerCreateRequest>(&body) else {
        return decoy_404_response(&ctx.http_error);
    };
    match ctx.ts.listener_edit(&req.name, &req.config).await {
        Ok(()) => ok_msg("Listener Edited").into_response(),
        Err(e) => err_msg(e).into_response(),
    }
}

pub async fn listener_stop(
    State(ctx): State<Arc<ConnectorContext>>,
    _auth: AuthUser,
    body: axum::body::Bytes,
) -> Response {
    let Ok(req) = serde_json::from_slice::<ListenerStopRequest>(&body) else {
        return decoy_404_response(&ctx.http_error);
    };
    match ctx.ts.listener_stop(&req.name).await {
        Ok(()) => ok_msg("Listener stopped").into_response(),
        Err(e) => err_msg(e).into_response(),
    }
}

pub async fn listener_pause(
    State(ctx): State<Arc<ConnectorContext>>,
    _auth: AuthUser,
    body: axum::body::Bytes,
) -> Response {
    let Ok(req) = serde_json::from_slice::<ListenerStopRequest>(&body) else {
        return decoy_404_response(&ctx.http_error);
    };
    match ctx.ts.listener_pause(&req.name).await {
        Ok(()) => ok_msg("Listener paused").into_response(),
        Err(e) => err_msg(e).into_response(),
    }
}

pub async fn listener_resume(
    State(ctx): State<Arc<ConnectorContext>>,
    _auth: AuthUser,
    body: axum::body::Bytes,
) -> Response {
    let Ok(req) = serde_json::from_slice::<ListenerStopRequest>(&body) else {
        return decoy_404_response(&ctx.http_error);
    };
    match ctx.ts.listener_resume(&req.name).await {
        Ok(()) => ok_msg("Listener resumed").into_response(),
        Err(e) => err_msg(e).into_response(),
    }
}

// ---- Agents ----

pub async fn agent_list(State(ctx): State<Arc<ConnectorContext>>, _auth: AuthUser) -> Response {
    let list = ctx.ts.agent_list();
    json_string_resp(serde_json::to_string(&list).unwrap_or_else(|_| "[]".into()))
}

pub async fn agent_build_schema(
    State(ctx): State<Arc<ConnectorContext>>,
    _auth: AuthUser,
    body: axum::body::Bytes,
) -> Response {
    let Ok(req) = serde_json::from_slice::<AgentBuildSchemaRequest>(&body) else {
        return err_msg("invalid JSON data").into_response();
    };
    if req.agent.is_empty() {
        return err_msg("agent is required").into_response();
    }
    match ctx.ts.agent_build_schema(&req.agent, &req.listener_type) {
        Ok(schema) => Json(json!({ "ok": true, "schema": schema })).into_response(),
        Err(e) => err_msg(e).into_response(),
    }
}

pub async fn agent_generate(
    State(ctx): State<Arc<ConnectorContext>>,
    _auth: AuthUser,
    body: axum::body::Bytes,
) -> Response {
    let Ok(req) = serde_json::from_slice::<AgentGenerateRequest>(&body) else {
        return decoy_404_response(&ctx.http_error);
    };
    match ctx
        .ts
        .agent_build_sync_once(&req.agent, &req.config, &req.listener_name)
        .await
    {
        Ok((content, filename)) => {
            let encoded = format!(
                "{}:{}",
                STANDARD.encode(filename.as_bytes()),
                STANDARD.encode(content)
            );
            ok_msg(encoded).into_response()
        }
        Err(e) => err_msg(e).into_response(),
    }
}

fn resolve_file_refs_in_args(
    ctx: &ConnectorContext,
    args: &mut HashMap<String, Value>,
) -> Result<(), String> {
    let keys: Vec<String> = args.keys().cloned().collect();
    for k in keys {
        let Some(ref_id) = args
            .get(&k)
            .and_then(|v| v.as_object())
            .and_then(|o| o.get("__file_ref"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
        else {
            continue;
        };
        let bytes = ctx.ts.upload_get_content(&ref_id)?;
        args.insert(k, Value::String(STANDARD.encode(bytes)));
    }
    Ok(())
}

async fn dispatch_agent_command(
    ctx: Arc<ConnectorContext>,
    username: String,
    mut cmd: AgentCommandExecuteRequest,
    mut args: HashMap<String, Value>,
) -> Json<Value> {
    let Ok(ac) = ctx.ts.agent_context(&cmd.id) else {
        return err_msg(format!("agent not found: {}", cmd.id));
    };
    if let Err(e) = resolve_file_refs_in_args(&ctx, &mut args) {
        return err_msg(e);
    }

    if cmd.hook_id.is_empty() && cmd.handler_id.is_empty() {
        match ctx
            .ts
            .axscript_resolve_hooks(
                &ac.agent_name,
                &cmd.id,
                &ac.listener_reg_name,
                ac.os,
                &cmd.cmdline,
                &args,
            )
            .await
        {
            Ok((hk, hd, true)) => {
                let _ = (hk, hd);
                return ok_msg("");
            }
            Ok((hk, hd, false)) => {
                cmd.hook_id = hk;
                cmd.handler_id = hd;
            }
            Err(e) => {
                ctx.ts.agent_console_error_command(
                    &cmd.id,
                    &username,
                    &cmd.cmdline,
                    &e,
                    "",
                    "",
                );
                return err_msg(e);
            }
        }
    }

    if cmd.wait_answer {
        match ctx
            .ts
            .agent_command_execute(
                &ac.agent_name,
                &cmd.id,
                &username,
                &cmd.hook_id,
                &cmd.handler_id,
                &cmd.cmdline,
                args,
            )
            .await
        {
            Ok(()) => ok_msg(""),
            Err(e) => err_msg(e),
        }
    } else {
        let ts = Arc::clone(&ctx.ts);
        tokio::spawn(async move {
            if let Err(e) = ts
                .agent_command_execute(
                    &ac.agent_name,
                    &cmd.id,
                    &username,
                    &cmd.hook_id,
                    &cmd.handler_id,
                    &cmd.cmdline,
                    args,
                )
                .await
            {
                ts.agent_console_error_command(
                    &cmd.id,
                    &username,
                    &cmd.cmdline,
                    &e,
                    &cmd.hook_id,
                    &cmd.handler_id,
                );
            }
        });
        ok_msg("")
    }
}

pub async fn agent_command_execute(
    State(ctx): State<Arc<ConnectorContext>>,
    auth: AuthUser,
    body: axum::body::Bytes,
) -> Json<Value> {
    let Ok(cmd) = serde_json::from_slice::<AgentCommandExecuteRequest>(&body) else {
        return err_msg("invalid JSON data");
    };
    let mut args = cmd.args.clone();
    if args.is_empty() && !cmd.data.is_empty() {
        if let Ok(parsed) = serde_json::from_str::<HashMap<String, Value>>(&cmd.data) {
            args = parsed;
        }
    }
    dispatch_agent_command(ctx, auth.username, cmd, args).await
}

pub async fn agent_command_file(
    State(ctx): State<Arc<ConnectorContext>>,
    auth: AuthUser,
    body: axum::body::Bytes,
) -> Json<Value> {
    let Ok(req) = serde_json::from_slice::<AgentCommandFileRequest>(&body) else {
        return err_msg("invalid JSON data");
    };
    let Ok(content) = ctx.ts.upload_get_content(&req.object_id) else {
        return err_msg("uploaded command file not found");
    };
    let Ok(cmd) = serde_json::from_slice::<AgentCommandExecuteRequest>(&content) else {
        return err_msg("invalid command JSON");
    };
    let mut args = cmd.args.clone();
    if args.is_empty() && !cmd.data.is_empty() {
        if let Ok(parsed) = serde_json::from_str::<HashMap<String, Value>>(&cmd.data) {
            args = parsed;
        }
    }
    dispatch_agent_command(ctx, auth.username, cmd, args).await
}

pub async fn agent_command_raw(
    State(ctx): State<Arc<ConnectorContext>>,
    auth: AuthUser,
    body: axum::body::Bytes,
) -> Json<Value> {
    let Ok(req) = serde_json::from_slice::<AgentCommandRawRequest>(&body) else {
        return err_msg("invalid JSON data");
    };
    if req.id.is_empty() || req.cmdline.is_empty() {
        return err_msg("id and cmdline are required");
    }
    match ctx
        .ts
        .axscript_parse_and_execute(&req.id, &auth.username, &req.cmdline)
        .await
    {
        Ok(()) => ok_msg(""),
        Err(e) => err_msg(e),
    }
}

pub async fn agent_console_remove(
    State(ctx): State<Arc<ConnectorContext>>,
    _auth: AuthUser,
    body: axum::body::Bytes,
) -> Json<Value> {
    let Ok(req) = serde_json::from_slice::<AgentIdArrayRequest>(&body) else {
        return err_msg("invalid JSON data");
    };
    for id in &req.agent_id_array {
        if let Err(e) = ctx.ts.agent_console_remove(id) {
            return err_msg(e);
        }
    }
    ok_msg("")
}

pub async fn agent_remove(
    State(ctx): State<Arc<ConnectorContext>>,
    _auth: AuthUser,
    body: axum::body::Bytes,
) -> Json<Value> {
    let Ok(req) = serde_json::from_slice::<AgentIdArrayRequest>(&body) else {
        return err_msg("invalid JSON data");
    };
    for id in &req.agent_id_array {
        if let Err(e) = ctx.ts.agent_remove(id) {
            return err_msg(e);
        }
    }
    ok_msg("")
}

pub async fn agent_set_tag(
    State(ctx): State<Arc<ConnectorContext>>,
    _auth: AuthUser,
    body: axum::body::Bytes,
) -> Json<Value> {
    let Ok(req) = serde_json::from_slice::<AgentIdArrayRequest>(&body) else {
        return err_msg("invalid JSON data");
    };
    match ctx.ts.agent_set_tag(&req.agent_id_array, &req.tag) {
        Ok(()) => ok_msg(""),
        Err(e) => err_msg(e),
    }
}

pub async fn agent_set_mark(
    State(ctx): State<Arc<ConnectorContext>>,
    _auth: AuthUser,
    body: axum::body::Bytes,
) -> Json<Value> {
    let Ok(req) = serde_json::from_slice::<AgentIdArrayRequest>(&body) else {
        return err_msg("invalid JSON data");
    };
    match ctx.ts.agent_set_mark(&req.agent_id_array, &req.mark) {
        Ok(()) => ok_msg(""),
        Err(e) => err_msg(e),
    }
}

pub async fn agent_set_color(
    State(ctx): State<Arc<ConnectorContext>>,
    _auth: AuthUser,
    body: axum::body::Bytes,
) -> Json<Value> {
    let Ok(req) = serde_json::from_slice::<AgentIdArrayRequest>(&body) else {
        return err_msg("invalid JSON data");
    };
    match ctx
        .ts
        .agent_set_color(&req.agent_id_array, &req.bc, &req.fc, req.reset)
    {
        Ok(()) => ok_msg(""),
        Err(e) => err_msg(e),
    }
}

pub async fn agent_update_data(
    State(ctx): State<Arc<ConnectorContext>>,
    _auth: AuthUser,
    body: axum::body::Bytes,
) -> Json<Value> {
    let Ok(req) = serde_json::from_slice::<AgentUpdateDataRequest>(&body) else {
        return err_msg("invalid JSON data");
    };
    let patch = serde_json::to_value(&serde_json::json!({
        "internal_ip": req.internal_ip,
        "external_ip": req.external_ip,
        "gmt_offset": req.gmt_offset,
        "acp": req.acp,
        "oemcp": req.oem_cp,
        "pid": req.pid,
        "tid": req.tid,
        "arch": req.arch,
        "elevated": req.elevated,
        "process": req.process,
        "os": req.os,
        "os_desc": req.os_desc,
        "domain": req.domain,
        "computer": req.computer,
        "username": req.username,
        "impersonated": req.impersonated,
        "tags": req.tags,
        "mark": req.mark,
        "color": req.color,
    }))
    .unwrap_or(Value::Null);
    match ctx.ts.agent_update_data_partial(&req.agent_id, patch) {
        Ok(()) => ok_msg(""),
        Err(e) => err_msg(e),
    }
}

// ---- Tasks ----

#[derive(Deserialize)]
pub struct TaskListQuery {
    #[serde(default)]
    pub agent_id: String,
    #[serde(default)]
    pub limit: Option<i64>,
    #[serde(default)]
    pub offset: Option<i64>,
}

pub async fn agent_task_list(
    State(ctx): State<Arc<ConnectorContext>>,
    _auth: AuthUser,
    Query(q): Query<TaskListQuery>,
) -> Response {
    if q.agent_id.is_empty() {
        return err_msg("agent_id is required").into_response();
    }
    let limit = q.limit.unwrap_or(200).clamp(1, 1000);
    let offset = q.offset.unwrap_or(0).max(0);
    match ctx.ts.task_list_completed(&q.agent_id, limit, offset) {
        Ok(list) => json_string_resp(serde_json::to_string(&list).unwrap_or_else(|_| "[]".into())),
        Err(e) => err_msg(e).into_response(),
    }
}

pub async fn agent_task_cancel(
    State(ctx): State<Arc<ConnectorContext>>,
    _auth: AuthUser,
    body: axum::body::Bytes,
) -> Json<Value> {
    let Ok(req) = serde_json::from_slice::<TaskCancelOrDeleteRequest>(&body) else {
        return err_msg("invalid JSON data");
    };
    let mut errs = Vec::new();
    for tid in &req.tasks_array {
        if let Err(e) = ctx.ts.task_cancel(&req.agent_id, tid) {
            errs.push(e);
        }
    }
    if errs.is_empty() {
        ok_msg("")
    } else {
        err_msg(errs.join("\n"))
    }
}

pub async fn agent_task_delete(
    State(ctx): State<Arc<ConnectorContext>>,
    _auth: AuthUser,
    body: axum::body::Bytes,
) -> Json<Value> {
    let Ok(req) = serde_json::from_slice::<TaskCancelOrDeleteRequest>(&body) else {
        return err_msg("invalid JSON data");
    };
    let mut errs = Vec::new();
    for tid in &req.tasks_array {
        if let Err(e) = ctx.ts.task_delete(&req.agent_id, tid) {
            errs.push(e);
        }
    }
    if errs.is_empty() {
        ok_msg("")
    } else {
        err_msg(errs.join("\n"))
    }
}

pub async fn agent_task_hook(
    State(ctx): State<Arc<ConnectorContext>>,
    auth: AuthUser,
    body: axum::body::Bytes,
) -> Json<Value> {
    let Ok(req) = serde_json::from_slice::<AgentTaskHookRequest>(&body) else {
        return err_msg("invalid JSON data");
    };
    let hook_data = TaskData {
        agent_id: req.agent_id,
        task_id: req.task_id,
        hook_id: req.hook_id,
        client: auth.username,
        message_type: req.message_type,
        message: req.message,
        clear_text: req.text,
        completed: req.completed,
        ..Default::default()
    };
    match ctx.ts.task_post_hook(hook_data, req.job_index).await {
        Ok(()) => ok_msg(""),
        Err(e) => err_msg(e),
    }
}

pub async fn agent_task_save(
    State(ctx): State<Arc<ConnectorContext>>,
    auth: AuthUser,
    body: axum::body::Bytes,
) -> Json<Value> {
    let Ok(req) = serde_json::from_slice::<AgentTaskSaveRequest>(&body) else {
        return err_msg("invalid JSON data");
    };
    let task = TaskData {
        agent_id: req.agent_id,
        command_line: req.command_line,
        client: auth.username,
        message_type: req.message_type,
        message: req.message,
        clear_text: req.clear_text,
        ..Default::default()
    };
    match ctx.ts.task_save(task) {
        Ok(()) => ok_msg(""),
        Err(e) => err_msg(e),
    }
}

// ---- Chat / Downloads / Screenshots / Creds / Targets ----

pub async fn chat_send(
    State(ctx): State<Arc<ConnectorContext>>,
    auth: AuthUser,
    body: axum::body::Bytes,
) -> Response {
    let Ok(req) = serde_json::from_slice::<ChatSendRequest>(&body) else {
        return decoy_404_response(&ctx.http_error);
    };
    ctx.ts.chat_send(&auth.username, &req.message);
    ok_msg("").into_response()
}

pub async fn download_list(State(ctx): State<Arc<ConnectorContext>>, _auth: AuthUser) -> Response {
    match ctx.ts.download_list_json() {
        Ok(j) => json_string_resp(j),
        Err(e) => err_msg(e).into_response(),
    }
}

pub async fn download_sync(
    State(ctx): State<Arc<ConnectorContext>>,
    _auth: AuthUser,
    body: axum::body::Bytes,
) -> Response {
    let Ok(req) = serde_json::from_slice::<DownloadSyncRequest>(&body) else {
        return decoy_404_response(&ctx.http_error);
    };
    match ctx.ts.download_sync(&req.file_id) {
        Ok((fname, bytes)) => {
            let short = fname.split('_').nth(1).unwrap_or(&fname).to_string();
            Json(json!({
                "ok": true,
                "filename": short,
                "content": STANDARD.encode(bytes),
            }))
            .into_response()
        }
        Err(e) => err_msg(e).into_response(),
    }
}

pub async fn download_delete(
    State(ctx): State<Arc<ConnectorContext>>,
    _auth: AuthUser,
    body: axum::body::Bytes,
) -> Json<Value> {
    let Ok(req) = serde_json::from_slice::<DownloadDeleteRequest>(&body) else {
        return err_msg("invalid JSON data");
    };
    match ctx.ts.download_delete(&req.file_id_array) {
        Ok(()) => ok_msg(""),
        Err(e) => err_msg(e),
    }
}

#[derive(Deserialize)]
pub struct ScreenQuery {
    #[serde(default)]
    pub screen_id: String,
}

pub async fn screen_list(State(ctx): State<Arc<ConnectorContext>>, _auth: AuthUser) -> Response {
    match ctx.ts.screenshot_list_json() {
        Ok(j) => json_string_resp(j),
        Err(e) => err_msg(e).into_response(),
    }
}

pub async fn screen_image(
    State(ctx): State<Arc<ConnectorContext>>,
    _auth: AuthUser,
    Query(q): Query<ScreenQuery>,
) -> Response {
    if q.screen_id.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "message": "screen_id is required", "ok": false })),
        )
            .into_response();
    }
    match ctx.ts.screenshot_get_image(&q.screen_id) {
        Ok(bytes) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "image/png")
            .body(Body::from(bytes))
            .unwrap(),
        Err(e) => err_msg(e).into_response(),
    }
}

pub async fn screen_setnote(
    State(ctx): State<Arc<ConnectorContext>>,
    _auth: AuthUser,
    body: axum::body::Bytes,
) -> Json<Value> {
    let Ok(req) = serde_json::from_slice::<ScreenshotNoteRequest>(&body) else {
        return err_msg("invalid JSON data");
    };
    for sid in &req.screen_id_array {
        if let Err(e) = ctx.ts.screenshot_note(sid, &req.note) {
            return err_msg(e);
        }
    }
    ok_msg("")
}

pub async fn screen_remove(
    State(ctx): State<Arc<ConnectorContext>>,
    _auth: AuthUser,
    body: axum::body::Bytes,
) -> Json<Value> {
    let Ok(req) = serde_json::from_slice::<ScreenshotRemoveRequest>(&body) else {
        return err_msg("invalid JSON data");
    };
    for sid in &req.screen_id_array {
        if let Err(e) = ctx.ts.screenshot_delete(sid) {
            return err_msg(e);
        }
    }
    ok_msg("")
}

pub async fn creds_list(State(ctx): State<Arc<ConnectorContext>>, _auth: AuthUser) -> Response {
    match ctx.ts.creds_list_json() {
        Ok(j) => json_string_resp(j),
        Err(e) => err_msg(e).into_response(),
    }
}

pub async fn creds_add(
    State(ctx): State<Arc<ConnectorContext>>,
    _auth: AuthUser,
    body: axum::body::Bytes,
) -> Json<Value> {
    let Ok(req) = serde_json::from_slice::<CredsAddRequest>(&body) else {
        return err_msg("invalid JSON data");
    };
    match ctx.ts.creds_add(req.creds) {
        Ok(()) => ok_msg(""),
        Err(e) => err_msg(e),
    }
}

pub async fn creds_edit(
    State(ctx): State<Arc<ConnectorContext>>,
    _auth: AuthUser,
    body: axum::body::Bytes,
) -> Json<Value> {
    let Ok(req) = serde_json::from_slice::<CredsEditRequest>(&body) else {
        return err_msg("invalid JSON data");
    };
    match ctx.ts.creds_edit(
        &req.cred_id,
        &req.username,
        &req.password,
        &req.realm,
        &req.cred_type,
        &req.tag,
        &req.storage,
        &req.host,
    ) {
        Ok(()) => ok_msg(""),
        Err(e) => err_msg(e),
    }
}

pub async fn creds_remove(
    State(ctx): State<Arc<ConnectorContext>>,
    _auth: AuthUser,
    body: axum::body::Bytes,
) -> Json<Value> {
    let Ok(req) = serde_json::from_slice::<CredsRemoveRequest>(&body) else {
        return err_msg("invalid JSON data");
    };
    match ctx.ts.creds_delete(&req.cred_id_array) {
        Ok(()) => ok_msg(""),
        Err(e) => err_msg(e),
    }
}

pub async fn creds_set_tag(
    State(ctx): State<Arc<ConnectorContext>>,
    _auth: AuthUser,
    body: axum::body::Bytes,
) -> Json<Value> {
    let Ok(req) = serde_json::from_slice::<CredsTagRequest>(&body) else {
        return err_msg("invalid JSON data");
    };
    match ctx.ts.creds_set_tag(&req.id_array, &req.tag) {
        Ok(()) => ok_msg(""),
        Err(e) => err_msg(e),
    }
}

pub async fn targets_list(State(ctx): State<Arc<ConnectorContext>>, _auth: AuthUser) -> Response {
    match ctx.ts.targets_list_json() {
        Ok(j) => json_string_resp(j),
        Err(e) => err_msg(e).into_response(),
    }
}

pub async fn targets_add(
    State(ctx): State<Arc<ConnectorContext>>,
    _auth: AuthUser,
    body: axum::body::Bytes,
) -> Json<Value> {
    let Ok(req) = serde_json::from_slice::<TargetsAddRequest>(&body) else {
        return err_msg("invalid JSON data");
    };
    match ctx.ts.targets_add(req.targets) {
        Ok(()) => ok_msg(""),
        Err(e) => err_msg(e),
    }
}

pub async fn targets_edit(
    State(ctx): State<Arc<ConnectorContext>>,
    _auth: AuthUser,
    body: axum::body::Bytes,
) -> Json<Value> {
    let Ok(req) = serde_json::from_slice::<TargetEditRequest>(&body) else {
        return err_msg("invalid JSON data");
    };
    match ctx.ts.targets_edit(
        &req.target_id,
        &req.computer,
        &req.domain,
        &req.address,
        req.os,
        &req.os_desk,
        &req.tag,
        &req.info,
        req.alive,
    ) {
        Ok(()) => ok_msg(""),
        Err(e) => err_msg(e),
    }
}

pub async fn targets_remove(
    State(ctx): State<Arc<ConnectorContext>>,
    _auth: AuthUser,
    body: axum::body::Bytes,
) -> Json<Value> {
    let Ok(req) = serde_json::from_slice::<TargetRemoveRequest>(&body) else {
        return err_msg("invalid JSON data");
    };
    match ctx.ts.targets_delete(&req.target_id_array) {
        Ok(()) => ok_msg(""),
        Err(e) => err_msg(e),
    }
}

pub async fn targets_set_tag(
    State(ctx): State<Arc<ConnectorContext>>,
    _auth: AuthUser,
    body: axum::body::Bytes,
) -> Json<Value> {
    let Ok(req) = serde_json::from_slice::<TargetsTagRequest>(&body) else {
        return err_msg("invalid JSON data");
    };
    match ctx.ts.targets_set_tag(&req.id_array, &req.tag) {
        Ok(()) => ok_msg(""),
        Err(e) => err_msg(e),
    }
}

// ---- Tunnels ----

pub async fn tunnel_list(State(ctx): State<Arc<ConnectorContext>>, _auth: AuthUser) -> Response {
    match ctx.ts.tunnel_list_json() {
        Ok(j) => json_string_resp(j),
        Err(e) => err_msg(e).into_response(),
    }
}

pub async fn tunnel_start_socks5(
    State(ctx): State<Arc<ConnectorContext>>,
    auth: AuthUser,
    body: axum::body::Bytes,
) -> Json<Value> {
    let Ok(req) = serde_json::from_slice::<TunnelStartSocks5Request>(&body) else {
        return err_msg("invalid JSON data");
    };
    let ttype = if req.use_auth {
        TUNNEL_TYPE_SOCKS5_AUTH
    } else {
        TUNNEL_TYPE_SOCKS5
    };
    match ctx
        .ts
        .tunnel_client_start(
            &req.agent_id,
            req.listen,
            ttype,
            &req.desc,
            &req.l_host,
            req.l_port,
            &auth.username,
            "",
            0,
            &req.username,
            &req.password,
        )
        .await
    {
        Ok(tid) => ok_msg(tid),
        Err(e) => err_msg(e),
    }
}

pub async fn tunnel_start_socks4(
    State(ctx): State<Arc<ConnectorContext>>,
    auth: AuthUser,
    body: axum::body::Bytes,
) -> Json<Value> {
    let Ok(req) = serde_json::from_slice::<TunnelStartSocks4Request>(&body) else {
        return err_msg("invalid JSON data");
    };
    match ctx
        .ts
        .tunnel_client_start(
            &req.agent_id,
            req.listen,
            TUNNEL_TYPE_SOCKS4,
            &req.desc,
            &req.l_host,
            req.l_port,
            &auth.username,
            "",
            0,
            "",
            "",
        )
        .await
    {
        Ok(tid) => ok_msg(tid),
        Err(e) => err_msg(e),
    }
}

pub async fn tunnel_start_lpf(
    State(ctx): State<Arc<ConnectorContext>>,
    auth: AuthUser,
    body: axum::body::Bytes,
) -> Json<Value> {
    let Ok(req) = serde_json::from_slice::<TunnelPortFwdRequest>(&body) else {
        return err_msg("invalid JSON data");
    };
    match ctx
        .ts
        .tunnel_client_start(
            &req.agent_id,
            req.listen,
            TUNNEL_TYPE_LOCAL_PORT,
            &req.desc,
            &req.l_host,
            req.l_port,
            &auth.username,
            &req.t_host,
            req.t_port,
            "",
            "",
        )
        .await
    {
        Ok(tid) => ok_msg(tid),
        Err(e) => err_msg(e),
    }
}

pub async fn tunnel_start_rpf(
    State(ctx): State<Arc<ConnectorContext>>,
    auth: AuthUser,
    body: axum::body::Bytes,
) -> Json<Value> {
    let Ok(req) = serde_json::from_slice::<TunnelPortFwdRequest>(&body) else {
        return err_msg("invalid JSON data");
    };
    match ctx
        .ts
        .tunnel_client_start(
            &req.agent_id,
            true,
            TUNNEL_TYPE_REVERSE,
            &req.desc,
            "",
            req.l_port,
            &auth.username,
            &req.t_host,
            req.t_port,
            "",
            "",
        )
        .await
    {
        Ok(tid) => ok_msg(tid),
        Err(e) => err_msg(e),
    }
}

pub async fn tunnel_stop(
    State(ctx): State<Arc<ConnectorContext>>,
    _auth: AuthUser,
    body: axum::body::Bytes,
) -> Json<Value> {
    let Ok(req) = serde_json::from_slice::<TunnelIdRequest>(&body) else {
        return err_msg("invalid JSON data");
    };
    match ctx.ts.tunnel_stop(&req.p_tunnel_id).await {
        Ok(()) => ok_msg("Tunnel stopped"),
        Err(e) => err_msg(e),
    }
}

pub async fn tunnel_enable(
    State(ctx): State<Arc<ConnectorContext>>,
    _auth: AuthUser,
    body: axum::body::Bytes,
) -> Json<Value> {
    let Ok(req) = serde_json::from_slice::<TunnelIdRequest>(&body) else {
        return err_msg("invalid JSON data");
    };
    match ctx.ts.tunnel_enable(&req.p_tunnel_id).await {
        Ok(()) => ok_msg(""),
        Err(e) => err_msg(e),
    }
}

pub async fn tunnel_delete(
    State(ctx): State<Arc<ConnectorContext>>,
    _auth: AuthUser,
    body: axum::body::Bytes,
) -> Json<Value> {
    let Ok(req) = serde_json::from_slice::<TunnelIdRequest>(&body) else {
        return err_msg("invalid JSON data");
    };
    match ctx.ts.tunnel_delete(&req.p_tunnel_id).await {
        Ok(()) => ok_msg(""),
        Err(e) => err_msg(e),
    }
}

pub async fn tunnel_set_info(
    State(ctx): State<Arc<ConnectorContext>>,
    _auth: AuthUser,
    body: axum::body::Bytes,
) -> Json<Value> {
    let Ok(req) = serde_json::from_slice::<TunnelIdRequest>(&body) else {
        return err_msg("invalid JSON data");
    };
    match ctx.ts.tunnel_set_info(&req.p_tunnel_id, &req.p_info) {
        Ok(()) => ok_msg(""),
        Err(e) => err_msg(e),
    }
}

// ---- Services & AxScript ----

pub async fn service_list(State(ctx): State<Arc<ConnectorContext>>, _auth: AuthUser) -> Json<Value> {
    Json(json!({ "message": "success", "services": ctx.ts.service_list() }))
}

pub async fn service_call(
    State(ctx): State<Arc<ConnectorContext>>,
    auth: AuthUser,
    body: axum::body::Bytes,
) -> Json<Value> {
    let Ok(req) = serde_json::from_slice::<ServiceCallRequest>(&body) else {
        return Json(json!({ "message": "error", "error": "invalid JSON" }));
    };
    if req.service.is_empty() {
        return Json(json!({ "message": "error", "error": "service_name is required" }));
    }
    let ts = Arc::clone(&ctx.ts);
    let user = auth.username;
    tokio::spawn(async move {
        let _ = ts
            .service_call(&req.service, &user, &req.command, &req.args)
            .await;
    });
    Json(json!({ "message": "success", "result": "ok" }))
}

pub async fn axscript_list(State(ctx): State<Arc<ConnectorContext>>, _auth: AuthUser) -> Response {
    match ctx.ts.axscript_list() {
        Ok(j) => json_string_resp(j),
        Err(e) => err_msg(e).into_response(),
    }
}

pub async fn axscript_commands(
    State(ctx): State<Arc<ConnectorContext>>,
    _auth: AuthUser,
) -> Response {
    match ctx.ts.axscript_commands() {
        Ok(j) => json_string_resp(j),
        Err(e) => err_msg(e).into_response(),
    }
}

pub async fn axscript_load(
    State(ctx): State<Arc<ConnectorContext>>,
    _auth: AuthUser,
    body: axum::body::Bytes,
) -> Json<Value> {
    let Ok(req) = serde_json::from_slice::<AxScriptLoadRequest>(&body) else {
        return err_msg("invalid JSON data");
    };
    if !ctx.manage_password_hash.is_empty() {
        let h = sha256_hex(req.manage_password.as_bytes());
        if req.manage_password.is_empty() || !constant_time_str_eq(&h, &ctx.manage_password_hash) {
            return err_msg("invalid manage_password");
        }
    }
    if req.name.is_empty() || req.script.is_empty() {
        return err_msg("name and script are required");
    }
    match ctx.ts.axscript_load_user(&req.name, &req.script).await {
        Ok(()) => ok_msg(""),
        Err(e) => err_msg(e),
    }
}

pub async fn axscript_unload(
    State(ctx): State<Arc<ConnectorContext>>,
    _auth: AuthUser,
    body: axum::body::Bytes,
) -> Json<Value> {
    let Ok(req) = serde_json::from_slice::<AxScriptUnloadRequest>(&body) else {
        return err_msg("invalid JSON data");
    };
    if !ctx.manage_password_hash.is_empty() {
        let h = sha256_hex(req.manage_password.as_bytes());
        if req.manage_password.is_empty() || !constant_time_str_eq(&h, &ctx.manage_password_hash) {
            return err_msg("invalid manage_password");
        }
    }
    if req.name.is_empty() {
        return err_msg("name is required");
    }
    match ctx.ts.axscript_unload_user(&req.name).await {
        Ok(()) => ok_msg(""),
        Err(e) => err_msg(e),
    }
}
