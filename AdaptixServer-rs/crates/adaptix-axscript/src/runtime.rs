use crate::bof::bof_pack;
use crate::parser::parse_command;
use crate::registry::{CommandStore, HookStore};
use crate::types::{
    os_from_string, ArgumentDef, CommandDef, CommandGroup, ScriptBridge, ScriptInfo,
    ScriptWithContent, SourceType, ARG_TYPE_BOOL, ARG_TYPE_FILE, ARG_TYPE_INT, ARG_TYPE_STRING,
    OS_LINUX, OS_MAC, OS_WINDOWS,
};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::{TimeZone, Utc};
use parking_lot::RwLock;
use rand::Rng;
use rquickjs::function::Rest;
use rquickjs::{
    Array, CaughtError, CatchResultExt, Context, Ctx, Exception, Function, IntoJs, Object,
    Persistent, Runtime, Value as JsValue,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use tracing::{error, info, warn};

/// Local QuickJS execution state living exclusively on the dedicated script thread.
pub struct JsEngineRecord {
    pub id: u64,
    pub name: String,
    pub script_path: Option<PathBuf>,
    pub imported_files: Vec<PathBuf>,
    pub allowed_roots: Vec<PathBuf>,
    pub context: Context,
    pub callbacks: HashMap<u64, Persistent<Function<'static>>>,
    pub metadata_name: String,
    pub metadata_nosave: bool,
}

#[derive(Clone)]
pub struct SharedEngineDeps {
    pub bridge: Arc<dyn ScriptBridge>,
    pub command_store: Arc<CommandStore>,
    pub hook_store: Arc<HookStore>,
    pub global_allowed_roots: Arc<RwLock<Vec<PathBuf>>>,
    pub script_infos: Arc<RwLock<Vec<ScriptInfo>>>,
    pub agent_schemas: Arc<RwLock<HashMap<String, Value>>>,
}

pub struct WorkerState {
    pub _runtime: Runtime,
    pub next_engine_id: u64,
    pub next_cb_id: u64,
    pub engines: HashMap<u64, JsEngineRecord>,
    pub agent_engines: HashMap<String, u64>,
    pub user_engines: HashMap<String, u64>,
    pub axscript_engines: HashMap<PathBuf, u64>,
    pub deps: SharedEngineDeps,
}

impl WorkerState {
    pub fn new(deps: SharedEngineDeps) -> Result<Self, String> {
        let rt = Runtime::new().map_err(|e| format!("QuickJS runtime init failed: {}", e))?;
        Ok(Self {
            _runtime: rt,
            next_engine_id: 1,
            next_cb_id: 1,
            engines: HashMap::new(),
            agent_engines: HashMap::new(),
            user_engines: HashMap::new(),
            axscript_engines: HashMap::new(),
            deps,
        })
    }

    fn alloc_engine_id(&mut self) -> u64 {
        let id = self.next_engine_id;
        self.next_engine_id += 1;
        id
    }

    pub fn alloc_callback_id(&mut self) -> u64 {
        let id = self.next_cb_id;
        self.next_cb_id += 1;
        id
    }
}

pub type WorkerRef = Rc<RefCell<WorkerState>>;

fn compute_allowed_roots(script_path: Option<&Path>, global_roots: &[PathBuf]) -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    if let Some(p) = script_path {
        if let Some(dir) = p.parent() {
            if let Ok(canon) = std::fs::canonicalize(dir) {
                roots.push(canon);
            } else {
                roots.push(dir.to_path_buf());
            }
        }
    }
    for r in global_roots {
        if !roots.contains(r) {
            roots.push(r.clone());
        }
    }
    roots
}

pub fn validate_sandbox_path(allowed_roots: &[PathBuf], raw_path: &str) -> Result<PathBuf, String> {
    let candidate = PathBuf::from(raw_path);
    let abs = if candidate.is_absolute() {
        candidate
    } else if let Some(first) = allowed_roots.first() {
        first.join(candidate)
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(candidate)
    };
    let canon = std::fs::canonicalize(&abs).map_err(|e| format!("path error '{}': {}", raw_path, e))?;
    if allowed_roots.is_empty() {
        return Ok(canon);
    }
    for root in allowed_roots {
        let root_canon = std::fs::canonicalize(root).unwrap_or_else(|_| root.clone());
        if canon.starts_with(&root_canon) {
            return Ok(canon);
        }
    }
    Err(format!(
        "access denied: '{}' is outside allowed script directories",
        raw_path
    ))
}

fn read_file_sandboxed(worker: &WorkerRef, engine_id: u64, raw_path: &str) -> Result<Vec<u8>, String> {
    let roots = {
        let w = worker.borrow();
        w.engines
            .get(&engine_id)
            .map(|e| e.allowed_roots.clone())
            .unwrap_or_default()
    };
    let canon = validate_sandbox_path(&roots, raw_path)?;
    std::fs::read(&canon).map_err(|e| format!("failed to read '{}': {}", canon.display(), e))
}

fn write_file_sandboxed(
    worker: &WorkerRef,
    engine_id: u64,
    raw_path: &str,
    data: &[u8],
) -> Result<(), String> {
    let roots = {
        let w = worker.borrow();
        w.engines
            .get(&engine_id)
            .map(|e| e.allowed_roots.clone())
            .unwrap_or_default()
    };
    let p = PathBuf::from(raw_path);
    let abs = if p.is_absolute() {
        p
    } else if let Some(first) = roots.first() {
        first.join(p)
    } else {
        return Err("cannot write relative path without script directory".into());
    };
    let parent = abs
        .parent()
        .ok_or_else(|| "invalid destination path".to_string())?;
    let canon_parent =
        std::fs::canonicalize(parent).map_err(|e| format!("parent error: {}", e))?;
    let allowed = roots.is_empty()
        || roots.iter().any(|r| {
            let rc = std::fs::canonicalize(r).unwrap_or_else(|_| r.clone());
            canon_parent.starts_with(&rc)
        });
    if !allowed {
        return Err(format!("write denied outside sandbox: {}", raw_path));
    }
    std::fs::write(&abs, data).map_err(|e| format!("failed to write '{}': {}", abs.display(), e))
}

pub fn create_engine_and_eval(
    worker: &WorkerRef,
    name: String,
    script_path: Option<PathBuf>,
    parent_roots: Vec<PathBuf>,
    code: &str,
) -> Result<u64, String> {
    let engine_id = {
        let mut w = worker.borrow_mut();
        let eid = w.alloc_engine_id();
        let ctx = Context::full(&w._runtime)
            .map_err(|e| format!("QuickJS context create failed: {}", e))?;
        let global_roots = w.deps.global_allowed_roots.read().clone();
        let mut roots = compute_allowed_roots(script_path.as_deref(), &global_roots);
        for pr in parent_roots {
            if !roots.contains(&pr) {
                roots.push(pr);
            }
        }
        w.engines.insert(
            eid,
            JsEngineRecord {
                id: eid,
                name,
                script_path,
                imported_files: Vec::new(),
                allowed_roots: roots,
                context: ctx,
                callbacks: HashMap::new(),
                metadata_name: String::new(),
                metadata_nosave: false,
            },
        );
        eid
    };

    let eval_res = with_engine_ctx(worker, engine_id, |ctx| {
        install_stubs_and_ax(&ctx, worker, engine_id)?;
        ctx.eval::<JsValue, _>(code)
            .catch(&ctx)
            .map_err(|e| format!("JS eval error: {}", format_caught(e)))?;
        let meta_val: JsValue = ctx
            .globals()
            .get("metadata")
            .unwrap_or_else(|_| JsValue::new_undefined(ctx.clone()));
        if let Some(meta_obj) = meta_val.as_object() {
            let mname: Option<String> = meta_obj.get("name").ok();
            let nosave: Option<bool> = meta_obj.get("nosave").ok();
            let mut w = worker.borrow_mut();
            if let Some(rec) = w.engines.get_mut(&engine_id) {
                if let Some(s) = mname {
                    rec.metadata_name = s;
                }
                if let Some(b) = nosave {
                    rec.metadata_nosave = b;
                }
            }
        }
        Ok(())
    });

    if let Err(e) = eval_res {
        worker.borrow_mut().engines.remove(&engine_id);
        return Err(e);
    }
    Ok(engine_id)
}

fn with_engine_ctx<F, R>(worker: &WorkerRef, engine_id: u64, f: F) -> Result<R, String>
where
    F: FnOnce(Ctx<'_>) -> Result<R, String>,
{
    let ctx = {
        let w = worker.borrow();
        let rec = w
            .engines
            .get(&engine_id)
            .ok_or_else(|| format!("engine {} not found", engine_id))?;
        rec.context.clone()
    };
    ctx.with(f)
}

fn format_caught(err: CaughtError<'_>) -> String {
    match err {
        CaughtError::Exception(ex) => {
            let msg = ex.message().unwrap_or_else(|| "JS exception".into());
            if let Some(stack) = ex.stack() {
                if !stack.is_empty() {
                    return format!("{}\n{}", msg, stack);
                }
            }
            msg
        }
        CaughtError::Value(v) => js_to_json(&v).to_string(),
        CaughtError::Error(e) => e.to_string(),
    }
}

fn throw_js<'js>(ctx: &Ctx<'js>, msg: &str) -> rquickjs::Error {
    Exception::throw_message(ctx, msg)
}

pub fn json_to_js<'js>(ctx: &Ctx<'js>, val: &Value) -> rquickjs::Result<JsValue<'js>> {
    match val {
        Value::Null => Ok(JsValue::new_null(ctx.clone())),
        Value::Bool(b) => Ok(JsValue::new_bool(ctx.clone(), *b)),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                if i >= i32::MIN as i64 && i <= i32::MAX as i64 {
                    return Ok(JsValue::new_int(ctx.clone(), i as i32));
                }
            }
            Ok(JsValue::new_float(ctx.clone(), n.as_f64().unwrap_or(0.0)))
        }
        Value::String(s) => s.as_str().into_js(ctx),
        Value::Array(arr) => {
            let js_arr = Array::new(ctx.clone())?;
            for (idx, item) in arr.iter().enumerate() {
                js_arr.set(idx, json_to_js(ctx, item)?)?;
            }
            Ok(js_arr.into_value())
        }
        Value::Object(map) => {
            let js_obj = Object::new(ctx.clone())?;
            for (k, v) in map {
                js_obj.set(k.as_str(), json_to_js(ctx, v)?)?;
            }
            Ok(js_obj.into_value())
        }
    }
}

pub fn js_to_json(val: &JsValue<'_>) -> Value {
    if val.is_undefined() || val.is_null() {
        return Value::Null;
    }
    if let Some(b) = val.as_bool() {
        return Value::Bool(b);
    }
    if let Some(i) = val.as_int() {
        return Value::Number(i.into());
    }
    if let Some(f) = val.as_float() {
        if f.is_finite() && f.fract() == 0.0 && f >= i64::MIN as f64 && f <= i64::MAX as f64 {
            return Value::Number((f as i64).into());
        }
        return serde_json::Number::from_f64(f)
            .map(Value::Number)
            .unwrap_or(Value::Null);
    }
    if let Some(s) = val.as_string() {
        return Value::String(s.to_string().unwrap_or_default());
    }
    if val.is_array() {
        if let Some(arr) = val.as_array() {
            let mut out = Vec::with_capacity(arr.len());
            for i in 0..arr.len() {
                if let Ok(v) = arr.get::<JsValue>(i) {
                    out.push(js_to_json(&v));
                }
            }
            return Value::Array(out);
        }
    }
    if val.is_function() {
        return Value::Null;
    }
    if let Some(obj) = val.as_object() {
        let mut map = serde_json::Map::new();
        for key_res in obj.keys::<String>() {
            if let Ok(k) = key_res {
                if let Ok(v) = obj.get::<_, JsValue>(k.as_str()) {
                    map.insert(k, js_to_json(&v));
                }
            }
        }
        return Value::Object(map);
    }
    Value::Null
}

fn js_val_str(val: &JsValue<'_>) -> String {
    if val.is_undefined() || val.is_null() {
        return String::new();
    }
    if let Some(s) = val.as_string() {
        return s.to_string().unwrap_or_default();
    }
    if let Some(b) = val.as_bool() {
        return b.to_string();
    }
    if let Some(i) = val.as_int() {
        return i.to_string();
    }
    if let Some(f) = val.as_float() {
        return f.to_string();
    }
    String::new()
}

fn js_val_bool(val: &JsValue<'_>) -> bool {
    if let Some(b) = val.as_bool() {
        return b;
    }
    if let Some(i) = val.as_int() {
        return i != 0;
    }
    if let Some(f) = val.as_float() {
        return f != 0.0 && !f.is_nan();
    }
    if let Some(s) = val.as_string() {
        return !s.to_string().unwrap_or_default().is_empty();
    }
    val.is_object() || val.is_array() || val.is_function()
}

fn js_str_array(val: &JsValue<'_>) -> Vec<String> {
    if let Some(arr) = val.as_array() {
        let mut out = Vec::with_capacity(arr.len());
        for i in 0..arr.len() {
            if let Ok(v) = arr.get::<JsValue>(i) {
                let s = js_val_str(&v);
                if !s.is_empty() {
                    out.push(s);
                }
            }
        }
        return out;
    }
    let s = js_val_str(val);
    if s.is_empty() {
        Vec::new()
    } else {
        vec![s]
    }
}

fn install_stubs_and_ax<'js>(
    ctx: &Ctx<'js>,
    worker: &WorkerRef,
    engine_id: u64,
) -> Result<(), String> {
    install_form_stubs(ctx).map_err(|e| e.to_string())?;
    install_menu_stubs(ctx).map_err(|e| e.to_string())?;
    install_event_stubs(ctx).map_err(|e| e.to_string())?;
    install_ax_bridge(ctx, worker, engine_id).map_err(|e| e.to_string())?;
    Ok(())
}

fn make_stub_widget<'js>(ctx: &Ctx<'js>) -> rquickjs::Result<Object<'js>> {
    let obj = Object::new(ctx.clone())?;
    let noop_methods = [
        "setEnabled", "setVisible", "setPlaceholder", "setRange", "setValue", "setChecked",
        "setLayout", "setPanel", "setSize", "addWidget", "addItem", "addItems", "addSeparator",
        "setText", "setCurrentIndex",
    ];
    for m in noop_methods {
        obj.set(m, Function::new(ctx.clone(), |_: Rest<JsValue<'_>>| {})?)?;
    }
    for m in ["text", "currentText", "filePath"] {
        obj.set(m, Function::new(ctx.clone(), |_: Rest<JsValue<'_>>| -> &'static str { "" })?)?;
    }
    for m in ["value", "currentIndex"] {
        obj.set(m, Function::new(ctx.clone(), |_: Rest<JsValue<'_>>| -> i32 { 0 })?)?;
    }
    for m in ["isChecked", "exec"] {
        obj.set(m, Function::new(ctx.clone(), |_: Rest<JsValue<'_>>| -> bool { false })?)?;
    }
    Ok(obj)
}

fn install_form_stubs<'js>(ctx: &Ctx<'js>) -> rquickjs::Result<()> {
    let form = Object::new(ctx.clone())?;
    let creators = [
        "create_vlayout", "create_hlayout", "create_grid_layout", "create_gridlayout",
        "create_vline", "create_hline", "create_vspacer", "create_hspacer", "create_separator",
        "create_label", "create_textline", "create_combo", "create_checkbox", "create_check",
        "create_spin", "create_dateline", "create_timeline", "create_button", "create_textmulti",
        "create_textarea", "create_input", "create_input_number", "create_list", "create_table",
        "create_tabs", "create_groupbox", "create_hsplitter", "create_vsplitter", "create_scrollarea",
        "create_panel", "create_stack", "create_dialog", "create_file_chooser", "create_selector_file",
        "create_selector_credentials", "create_selector_agents", "create_selector_listeners",
        "create_selector_targets", "create_selector_downloads", "create_ext_dock", "create_ext_dialog",
    ];
    for name in creators {
        form.set(
            name,
            Function::new(ctx.clone(), |ctx: Ctx<'js>, _: Rest<JsValue<'js>>| {
                make_stub_widget(&ctx)
            })?,
        )?;
    }
    form.set(
        "create_container",
        Function::new(ctx.clone(), |ctx: Ctx<'js>, _: Rest<JsValue<'js>>| -> rquickjs::Result<Object<'js>> {
            let store = Rc::new(RefCell::new(HashMap::<String, Value>::new()));
            let obj = Object::new(ctx.clone())?;
            let s1 = store.clone();
            obj.set(
                "put",
                Function::new(ctx.clone(), move |args: Rest<JsValue<'js>>| {
                    if args.len() >= 2 {
                        s1.borrow_mut().insert(js_val_str(&args[0]), js_to_json(&args[1]));
                    }
                })?,
            )?;
            let s2 = store;
            obj.set(
                "get",
                Function::new(ctx.clone(), move |ctx: Ctx<'js>, args: Rest<JsValue<'js>>| -> rquickjs::Result<JsValue<'js>> {
                    if let Some(arg) = args.first() {
                        if let Some(v) = s2.borrow().get(&js_val_str(arg)) {
                            return json_to_js(&ctx, v);
                        }
                    }
                    Ok(JsValue::new_undefined(ctx.clone()))
                })?,
            )?;
            Ok(obj)
        })?,
    )?;
    form.set("connect", Function::new(ctx.clone(), |_: Rest<JsValue<'_>>| {})?)?;
    ctx.globals().set("form", form)?;
    Ok(())
}

fn install_menu_stubs<'js>(ctx: &Ctx<'js>) -> rquickjs::Result<()> {
    let menu = Object::new(ctx.clone())?;
    for name in [
        "create_action", "create_item", "create_separator", "create_menu", "create_submenu",
    ] {
        menu.set(
            name,
            Function::new(ctx.clone(), |ctx: Ctx<'js>, _: Rest<JsValue<'js>>| {
                make_stub_widget(&ctx)
            })?,
        )?;
    }
    for name in [
        "register_agent", "register_sessions", "register_listener",
        "add_session_main", "add_session_agent", "add_session_browser", "add_session_access",
        "add_filebrowser", "add_processbrowser",
        "add_downloads_running", "add_downloads_finished", "add_downloads_completed",
        "add_tasks", "add_tasks_job", "add_tasks_task",
        "add_targets", "add_credentials",
        "add_main", "add_main_projects", "add_main_axscript", "add_main_settings",
    ] {
        menu.set(name, Function::new(ctx.clone(), |_: Rest<JsValue<'_>>| {})?)?;
    }
    ctx.globals().set("menu", menu)?;
    Ok(())
}

fn install_event_stubs<'js>(ctx: &Ctx<'js>) -> rquickjs::Result<()> {
    let ev = Object::new(ctx.clone())?;
    for name in [
        "on_filebrowser_disks", "on_filebrowser_files", "on_filebrowser_list", "on_filebrowser_upload",
        "on_processbrowser", "on_processbrowser_list", "on_new_agent", "on_disconnect",
        "on_ready", "on_interval", "on_timeout", "remove",
    ] {
        ev.set(name, Function::new(ctx.clone(), |_: Rest<JsValue<'_>>| {})?)?;
    }
    ev.set(
        "list",
        Function::new(ctx.clone(), |ctx: Ctx<'js>, _: Rest<JsValue<'js>>| {
            Array::new(ctx.clone())
        })?,
    )?;
    ctx.globals().set("event", ev)?;
    Ok(())
}

fn register_callback<'js>(
    ctx: &Ctx<'js>,
    worker: &WorkerRef,
    engine_id: u64,
    fn_val: &JsValue<'js>,
) -> Option<u64> {
    let func = fn_val.as_function()?.clone();
    let persistent = Persistent::save(ctx, func);
    let mut w = worker.borrow_mut();
    let cb_id = w.alloc_callback_id();
    if let Some(rec) = w.engines.get_mut(&engine_id) {
        rec.callbacks.insert(cb_id, persistent);
        Some(cb_id)
    } else {
        None
    }
}

fn build_command_obj<'js>(
    ctx: &Ctx<'js>,
    worker: &WorkerRef,
    engine_id: u64,
    cmd_def: CommandDef,
) -> rquickjs::Result<Object<'js>> {
    let shared = Rc::new(RefCell::new(cmd_def));
    let obj = Object::new(ctx.clone())?;

    let c1 = shared.clone();
    obj.set(
        "addArgBool",
        Function::new(ctx.clone(), move |args: Rest<JsValue<'_>>| {
            let flag = args.first().map(js_val_str).unwrap_or_default();
            let desc = args.get(1).map(js_val_str).unwrap_or_default();
            let mut arg = ArgumentDef {
                arg_type: ARG_TYPE_BOOL.into(),
                flag: true,
                mark: flag,
                description: desc,
                ..Default::default()
            };
            if let Some(v) = args.get(2) {
                if !v.is_undefined() && !v.is_null() {
                    arg.default_used = true;
                    arg.default_value = Some(js_to_json(v));
                }
            }
            c1.borrow_mut().args.push(arg);
        })?,
    )?;

    let c2 = shared.clone();
    obj.set(
        "addArgInt",
        Function::new(ctx.clone(), move |args: Rest<JsValue<'_>>| {
            let name = args.first().map(js_val_str).unwrap_or_default();
            let mut arg = ArgumentDef {
                arg_type: ARG_TYPE_INT.into(),
                name,
                ..Default::default()
            };
            if let Some(v) = args.get(1) {
                if let Some(req) = v.as_bool() {
                    arg.required = req;
                    arg.description = args.get(2).map(js_val_str).unwrap_or_default();
                } else {
                    arg.required = true;
                    arg.description = js_val_str(v);
                    if let Some(dv) = args.get(2) {
                        if !dv.is_undefined() && !dv.is_null() {
                            arg.default_used = true;
                            arg.default_value = Some(js_to_json(dv));
                        }
                    }
                }
            }
            c2.borrow_mut().args.push(arg);
        })?,
    )?;

    let c3 = shared.clone();
    obj.set(
        "addArgFlagInt",
        Function::new(ctx.clone(), move |args: Rest<JsValue<'_>>| {
            let flag = args.first().map(js_val_str).unwrap_or_default();
            let name = args.get(1).map(js_val_str).unwrap_or_default();
            let mut arg = ArgumentDef {
                arg_type: ARG_TYPE_INT.into(),
                name,
                flag: true,
                mark: flag,
                ..Default::default()
            };
            if let Some(v) = args.get(2) {
                if let Some(req) = v.as_bool() {
                    arg.required = req;
                    arg.description = args.get(3).map(js_val_str).unwrap_or_default();
                } else {
                    arg.required = true;
                    arg.description = js_val_str(v);
                    if let Some(dv) = args.get(3) {
                        if !dv.is_undefined() && !dv.is_null() {
                            arg.default_used = true;
                            arg.default_value = Some(js_to_json(dv));
                        }
                    }
                }
            }
            c3.borrow_mut().args.push(arg);
        })?,
    )?;

    let c4 = shared.clone();
    obj.set(
        "addArgString",
        Function::new(ctx.clone(), move |args: Rest<JsValue<'_>>| {
            let name = args.first().map(js_val_str).unwrap_or_default();
            let mut arg = ArgumentDef {
                arg_type: ARG_TYPE_STRING.into(),
                name,
                required: true,
                ..Default::default()
            };
            if let Some(v) = args.get(1) {
                if let Some(req) = v.as_bool() {
                    arg.required = req;
                    arg.description = args.get(2).map(js_val_str).unwrap_or_default();
                } else {
                    arg.description = js_val_str(v);
                    if let Some(dv) = args.get(2) {
                        if !dv.is_undefined() && !dv.is_null() {
                            arg.default_used = true;
                            arg.default_value = Some(js_to_json(dv));
                        }
                    }
                }
            }
            c4.borrow_mut().args.push(arg);
        })?,
    )?;

    let c5 = shared.clone();
    obj.set(
        "addArgFlagString",
        Function::new(ctx.clone(), move |args: Rest<JsValue<'_>>| {
            let flag = args.first().map(js_val_str).unwrap_or_default();
            let name = args.get(1).map(js_val_str).unwrap_or_default();
            let mut arg = ArgumentDef {
                arg_type: ARG_TYPE_STRING.into(),
                name,
                flag: true,
                mark: flag,
                ..Default::default()
            };
            if let Some(v) = args.get(2) {
                if let Some(req) = v.as_bool() {
                    arg.required = req;
                    arg.description = args.get(3).map(js_val_str).unwrap_or_default();
                } else {
                    arg.required = true;
                    arg.description = js_val_str(v);
                    if let Some(dv) = args.get(3) {
                        if !dv.is_undefined() && !dv.is_null() {
                            arg.default_used = true;
                            arg.default_value = Some(js_to_json(dv));
                        }
                    }
                }
            }
            c5.borrow_mut().args.push(arg);
        })?,
    )?;

    let c6 = shared.clone();
    obj.set(
        "addArgFile",
        Function::new(ctx.clone(), move |args: Rest<JsValue<'_>>| {
            let name = args.first().map(js_val_str).unwrap_or_default();
            let required = args.get(1).map(js_val_bool).unwrap_or(false);
            let description = args.get(2).map(js_val_str).unwrap_or_default();
            c6.borrow_mut().args.push(ArgumentDef {
                arg_type: ARG_TYPE_FILE.into(),
                name,
                required,
                description,
                ..Default::default()
            });
        })?,
    )?;

    let c7 = shared.clone();
    obj.set(
        "addArgFlagFile",
        Function::new(ctx.clone(), move |args: Rest<JsValue<'_>>| {
            let flag = args.first().map(js_val_str).unwrap_or_default();
            let name = args.get(1).map(js_val_str).unwrap_or_default();
            let required = args.get(2).map(js_val_bool).unwrap_or(false);
            let description = args.get(3).map(js_val_str).unwrap_or_default();
            c7.borrow_mut().args.push(ArgumentDef {
                arg_type: ARG_TYPE_FILE.into(),
                name,
                required,
                flag: true,
                mark: flag,
                description,
                ..Default::default()
            });
        })?,
    )?;

    let c8 = shared.clone();
    obj.set(
        "addSubCommands",
        Function::new(ctx.clone(), move |args: Rest<JsValue<'_>>| {
            let Some(val) = args.first() else { return };
            if val.is_array() {
                if let Some(arr) = val.as_array() {
                    for i in 0..arr.len() {
                        if let Ok(item) = arr.get::<JsValue>(i) {
                            if let Some(sub) = extract_command_def(&item) {
                                c8.borrow_mut().subcommands.push(sub);
                            }
                        }
                    }
                }
            } else if let Some(sub) = extract_command_def(val) {
                c8.borrow_mut().subcommands.push(sub);
            }
        })?,
    )?;

    let c9 = shared.clone();
    let w9 = worker.clone();
    obj.set(
        "setPreHook",
        Function::new(ctx.clone(), move |ctx: Ctx<'js>, args: Rest<JsValue<'js>>| -> rquickjs::Result<()> {
            let Some(fn_val) = args.first() else {
                return Err(throw_js(&ctx, "setPreHook: argument is not a function"));
            };
            let Some(cb_id) = register_callback(&ctx, &w9, engine_id, fn_val) else {
                return Err(throw_js(&ctx, "setPreHook: argument is not a function"));
            };
            let mut cmd = c9.borrow_mut();
            cmd.has_pre_hook = true;
            cmd.pre_hook_id = Some(cb_id);
            Ok(())
        })?,
    )?;

    // Expose live JSON snapshot accessor so `addSubCommands` / `create_commands_group` read latest mutations
    let c10 = shared;
    obj.set(
        "__snapshot",
        Function::new(ctx.clone(), move |ctx: Ctx<'js>| -> rquickjs::Result<JsValue<'js>> {
            let snap = c10.borrow().clone();
            let mut v = serde_json::to_value(&snap).unwrap_or(Value::Null);
            if let Some(m) = v.as_object_mut() {
                if let Some(id) = snap.pre_hook_id {
                    m.insert("_pre_hook_id".into(), json!(id));
                }
            }
            json_to_js(&ctx, &v)
        })?,
    )?;

    Ok(obj)
}

fn extract_command_def(val: &JsValue<'_>) -> Option<CommandDef> {
    let obj = val.as_object()?;
    let snap_fn: Function = obj.get("__snapshot").ok()?;
    let snap_val: JsValue = snap_fn.call(()).ok()?;
    let json_val = js_to_json(&snap_val);
    let mut def: CommandDef = serde_json::from_value(json_val.clone()).ok()?;
    def.pre_hook_id = json_val.get("_pre_hook_id").and_then(|v| v.as_u64());
    Some(def)
}

#[derive(Default)]
struct GroupBuilderState {
    name: String,
    description: String,
    commands: Vec<CommandDef>,
}

fn build_group_obj<'js>(
    ctx: &Ctx<'js>,
    init: GroupBuilderState,
) -> rquickjs::Result<Object<'js>> {
    let shared = Rc::new(RefCell::new(init));
    let obj = Object::new(ctx.clone())?;

    let g1 = shared.clone();
    obj.set(
        "setParams",
        Function::new(ctx.clone(), move |args: Rest<JsValue<'_>>| {
            let mut st = g1.borrow_mut();
            if let Some(a0) = args.first() {
                st.name = js_val_str(a0);
            }
            if let Some(a1) = args.get(1) {
                if let Some(arr) = a1.as_array() {
                    for i in 0..arr.len() {
                        if let Ok(item) = arr.get::<JsValue>(i) {
                            if let Some(cmd) = extract_command_def(&item) {
                                st.commands.push(cmd);
                            }
                        }
                    }
                }
            }
        })?,
    )?;

    let g2 = shared.clone();
    obj.set(
        "add",
        Function::new(ctx.clone(), move |args: Rest<JsValue<'_>>| {
            let Some(val) = args.first() else { return };
            let mut st = g2.borrow_mut();
            if val.is_array() {
                if let Some(arr) = val.as_array() {
                    for i in 0..arr.len() {
                        if let Ok(item) = arr.get::<JsValue>(i) {
                            if let Some(cmd) = extract_command_def(&item) {
                                st.commands.push(cmd);
                            }
                        }
                    }
                }
            } else if let Some(cmd) = extract_command_def(val) {
                st.commands.push(cmd);
            }
        })?,
    )?;

    let g3 = shared;
    obj.set(
        "__group_snapshot",
        Function::new(ctx.clone(), move |ctx: Ctx<'js>| -> rquickjs::Result<JsValue<'js>> {
            let st = g3.borrow();
            let mut cmds_json = Vec::with_capacity(st.commands.len());
            for c in &st.commands {
                cmds_json.push(command_def_to_snapshot_json(c));
            }
            let v = json!({
                "name": st.name,
                "description": st.description,
                "commands": cmds_json,
            });
            json_to_js(&ctx, &v)
        })?,
    )?;

    Ok(obj)
}

fn command_def_to_snapshot_json(c: &CommandDef) -> Value {
    let mut v = serde_json::to_value(c).unwrap_or(Value::Null);
    if let Some(m) = v.as_object_mut() {
        if let Some(id) = c.pre_hook_id {
            m.insert("_pre_hook_id".into(), json!(id));
        }
        if !c.subcommands.is_empty() {
            let subs: Vec<Value> = c.subcommands.iter().map(command_def_to_snapshot_json).collect();
            m.insert("subcommands".into(), Value::Array(subs));
        }
    }
    v
}

fn command_def_from_snapshot_json(v: &Value) -> Option<CommandDef> {
    let mut c: CommandDef = serde_json::from_value(v.clone()).ok()?;
    c.pre_hook_id = v.get("_pre_hook_id").and_then(|x| x.as_u64());
    if let Some(arr) = v.get("subcommands").and_then(|x| x.as_array()) {
        for (idx, sub_v) in arr.iter().enumerate() {
            if let Some(sub) = c.subcommands.get_mut(idx) {
                sub.pre_hook_id = sub_v.get("_pre_hook_id").and_then(|x| x.as_u64());
            }
        }
    }
    Some(c)
}

fn extract_group_state(val: &JsValue<'_>) -> Option<(String, String, Vec<CommandDef>)> {
    let obj = val.as_object()?;
    let snap_fn: Function = obj.get("__group_snapshot").ok()?;
    let snap_val: JsValue = snap_fn.call(()).ok()?;
    let j = js_to_json(&snap_val);
    let name = j.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let desc = j
        .get("description")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let mut cmds = Vec::new();
    if let Some(arr) = j.get("commands").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(c) = command_def_from_snapshot_json(item) {
                cmds.push(c);
            }
        }
    }
    Some((name, desc, cmds))
}

fn install_ax_bridge<'js>(
    ctx: &Ctx<'js>,
    worker: &WorkerRef,
    engine_id: u64,
) -> rquickjs::Result<()> {
    let ax = Object::new(ctx.clone())?;

    // create_command
    let w_cc = worker.clone();
    ax.set(
        "create_command",
        Function::new(ctx.clone(), move |ctx: Ctx<'js>, args: Rest<JsValue<'js>>| {
            let def = CommandDef {
                name: args.first().map(js_val_str).unwrap_or_default(),
                description: args.get(1).map(js_val_str).unwrap_or_default(),
                example: args.get(2).map(js_val_str).unwrap_or_default(),
                message: args.get(3).map(js_val_str).unwrap_or_default(),
                engine_id,
                ..Default::default()
            };
            build_command_obj(&ctx, &w_cc, engine_id, def)
        })?,
    )?;

    // create_commands_group
    ax.set(
        "create_commands_group",
        Function::new(ctx.clone(), |ctx: Ctx<'js>, args: Rest<JsValue<'js>>| {
            let mut st = GroupBuilderState::default();
            if args.len() >= 2 {
                st.name = js_val_str(&args[0]);
                if let Some(arr) = args[1].as_array() {
                    for i in 0..arr.len() {
                        if let Ok(item) = arr.get::<JsValue>(i) {
                            if let Some(cmd) = extract_command_def(&item) {
                                st.commands.push(cmd);
                            }
                        }
                    }
                }
            }
            build_group_obj(&ctx, st)
        })?,
    )?;

    // register_commands_group
    let w_rcg = worker.clone();
    ax.set(
        "register_commands_group",
        Function::new(ctx.clone(), move |ctx: Ctx<'js>, args: Rest<JsValue<'js>>| {
            if args.len() < 2 {
                return;
            }
            let Some((mut gname, mut gdesc, gcmds)) = extract_group_state(&args[0]) else {
                warn!("register_commands_group: invalid group object");
                return;
            };
            let meta_name = {
                let meta: JsValue = ctx
                    .globals()
                    .get("metadata")
                    .unwrap_or_else(|_| JsValue::new_undefined(ctx.clone()));
                if let Some(mo) = meta.as_object() {
                    if gname.is_empty() {
                        if let Ok(v) = mo.get::<_, JsValue>("name") {
                            gname = js_val_str(&v);
                        }
                    }
                    if gdesc.is_empty() {
                        if let Ok(v) = mo.get::<_, JsValue>("description") {
                            gdesc = js_val_str(&v);
                        }
                    }
                    mo.get::<_, JsValue>("name")
                        .map(|v| js_val_str(&v))
                        .unwrap_or_default()
                } else {
                    String::new()
                }
            };

            let agents = js_str_array(&args[1]);
            let mut os_list: Vec<i32> = if let Some(a2) = args.get(2) {
                js_str_array(a2)
                    .into_iter()
                    .map(|s| os_from_string(&s))
                    .filter(|&v| v != 0)
                    .collect()
            } else {
                Vec::new()
            };
            if os_list.is_empty() {
                os_list = vec![OS_WINDOWS, OS_LINUX, OS_MAC];
            }

            let mut listeners: Vec<String> = if let Some(a3) = args.get(3) {
                js_str_array(a3)
            } else {
                Vec::new()
            };
            if listeners.is_empty() {
                listeners.push(String::new());
            }

            let (source_type, script_name, deps) = {
                let w = w_rcg.borrow();
                let rec = w.engines.get(&engine_id);
                let eng_name = rec.map(|r| r.name.as_str()).unwrap_or("");
                let st = if eng_name.starts_with("user:") {
                    SourceType::User
                } else {
                    SourceType::Profile
                };
                let sname = if !meta_name.is_empty() {
                    meta_name
                } else {
                    rec.and_then(|r| r.script_path.as_ref())
                        .and_then(|p| p.file_name())
                        .and_then(|s| s.to_str())
                        .unwrap_or("")
                        .to_string()
                };
                (st, sname, w.deps.clone())
            };

            for agent_name in agents {
                let group = CommandGroup {
                    group_name: gname.clone(),
                    group_description: gdesc.clone(),
                    script_name: script_name.clone(),
                    commands: gcmds.clone(),
                    source: String::new(),
                    engine_id,
                };
                for listener in &listeners {
                    for &os_type in &os_list {
                        deps.command_store.register_groups(
                            source_type,
                            &agent_name,
                            listener,
                            os_type,
                            vec![group.clone()],
                            engine_id,
                        );
                    }
                }
            }
        })?,
    )?;

    // execute_command / execute_alias / variants
    let w_ec = worker.clone();
    ax.set(
        "execute_command",
        Function::new(ctx.clone(), move |ctx: Ctx<'js>, args: Rest<JsValue<'js>>| -> rquickjs::Result<()> {
            if args.len() < 2 {
                return Err(throw_js(&ctx, "execute_command requires (agentId, cmdline)"));
            }
            let agent_id = js_val_str(&args[0]);
            let cmdline = js_val_str(&args[1]);
            let post_cb = args.get(2).and_then(|v| register_callback(&ctx, &w_ec, engine_id, v));
            let handler_cb = args.get(3).and_then(|v| register_callback(&ctx, &w_ec, engine_id, v));
            execute_command_sync(&w_ec, engine_id, &agent_id, &cmdline, post_cb, handler_cb)
                .map_err(|e| throw_js(&ctx, &e))
        })?,
    )?;

    let w_ea = worker.clone();
    ax.set(
        "execute_alias",
        Function::new(ctx.clone(), move |ctx: Ctx<'js>, args: Rest<JsValue<'js>>| -> rquickjs::Result<()> {
            if args.len() < 3 {
                return Err(throw_js(&ctx, "execute_alias requires (agentId, cmdline, aliasCmdline)"));
            }
            let agent_id = js_val_str(&args[0]);
            let display_cmd = js_val_str(&args[1]);
            let alias_cmd = js_val_str(&args[2]);
            let msg = args.get(3).map(js_val_str).unwrap_or_default();
            let post_cb = args.get(4).and_then(|v| register_callback(&ctx, &w_ea, engine_id, v));
            let handler_cb = args.get(5).and_then(|v| register_callback(&ctx, &w_ea, engine_id, v));
            execute_alias_sync(&w_ea, engine_id, &agent_id, &display_cmd, &alias_cmd, &msg, post_cb, handler_cb)
                .map_err(|e| throw_js(&ctx, &e))
        })?,
    )?;

    let w_eah = worker.clone();
    ax.set(
        "execute_alias_hook",
        Function::new(ctx.clone(), move |ctx: Ctx<'js>, args: Rest<JsValue<'js>>| -> rquickjs::Result<()> {
            if args.len() < 5 {
                return Err(throw_js(&ctx, "execute_alias_hook requires 5 arguments"));
            }
            let post_cb = register_callback(&ctx, &w_eah, engine_id, &args[4]);
            execute_alias_sync(
                &w_eah,
                engine_id,
                &js_val_str(&args[0]),
                &js_val_str(&args[1]),
                &js_val_str(&args[2]),
                &js_val_str(&args[3]),
                post_cb,
                None,
            )
            .map_err(|e| throw_js(&ctx, &e))
        })?,
    )?;

    let w_eah2 = worker.clone();
    ax.set(
        "execute_alias_handler",
        Function::new(ctx.clone(), move |ctx: Ctx<'js>, args: Rest<JsValue<'js>>| -> rquickjs::Result<()> {
            if args.len() < 5 {
                return Err(throw_js(&ctx, "execute_alias_handler requires 5 arguments"));
            }
            let handler_cb = register_callback(&ctx, &w_eah2, engine_id, &args[4]);
            execute_alias_sync(
                &w_eah2,
                engine_id,
                &js_val_str(&args[0]),
                &js_val_str(&args[1]),
                &js_val_str(&args[2]),
                &js_val_str(&args[3]),
                None,
                handler_cb,
            )
            .map_err(|e| throw_js(&ctx, &e))
        })?,
    )?;

    let w_ech = worker.clone();
    ax.set(
        "execute_command_hook",
        Function::new(ctx.clone(), move |ctx: Ctx<'js>, args: Rest<JsValue<'js>>| -> rquickjs::Result<()> {
            if args.len() < 3 {
                return Err(throw_js(&ctx, "execute_command_hook requires 3 arguments"));
            }
            let post_cb = register_callback(&ctx, &w_ech, engine_id, &args[2]);
            execute_command_sync(&w_ech, engine_id, &js_val_str(&args[0]), &js_val_str(&args[1]), post_cb, None)
                .map_err(|e| throw_js(&ctx, &e))
        })?,
    )?;

    let w_ech2 = worker.clone();
    ax.set(
        "execute_command_handler",
        Function::new(ctx.clone(), move |ctx: Ctx<'js>, args: Rest<JsValue<'js>>| -> rquickjs::Result<()> {
            if args.len() < 3 {
                return Err(throw_js(&ctx, "execute_command_handler requires 3 arguments"));
            }
            let handler_cb = register_callback(&ctx, &w_ech2, engine_id, &args[2]);
            execute_command_sync(&w_ech2, engine_id, &js_val_str(&args[0]), &js_val_str(&args[1]), None, handler_cb)
                .map_err(|e| throw_js(&ctx, &e))
        })?,
    )?;

    ax.set("execute_browser", Function::new(ctx.clone(), |_: Rest<JsValue<'_>>| {})?)?;

    // Script management
    let w_sd = worker.clone();
    ax.set(
        "script_dir",
        Function::new(ctx.clone(), move || -> String {
            let w = w_sd.borrow();
            let dir = w
                .engines
                .get(&engine_id)
                .and_then(|e| e.script_path.as_ref())
                .and_then(|p| p.parent())
                .map(|p| {
                    let mut s = p.to_string_lossy().replace('\\', "/");
                    if !s.ends_with('/') {
                        s.push('/');
                    }
                    s
                })
                .unwrap_or_default();
            dir
        })?,
    )?;

    let w_sl = worker.clone();
    ax.set(
        "script_load",
        Function::new(ctx.clone(), move |ctx: Ctx<'_>, args: Rest<JsValue<'_>>| -> rquickjs::Result<()> {
            let Some(a0) = args.first() else {
                return Err(throw_js(&ctx, "script_load requires path"));
            };
            let path = js_val_str(a0);
            let parent_roots = w_sl
                .borrow()
                .engines
                .get(&engine_id)
                .map(|e| e.allowed_roots.clone())
                .unwrap_or_default();
            load_axscript_inner(&w_sl, &path, parent_roots).map_err(|e| throw_js(&ctx, &e))
        })?,
    )?;

    let w_si = worker.clone();
    ax.set(
        "script_import",
        Function::new(ctx.clone(), move |ctx: Ctx<'_>, args: Rest<JsValue<'_>>| -> rquickjs::Result<()> {
            let Some(a0) = args.first() else {
                return Err(throw_js(&ctx, "script_import requires path"));
            };
            let path = js_val_str(a0);
            let roots = w_si
                .borrow()
                .engines
                .get(&engine_id)
                .map(|e| e.allowed_roots.clone())
                .unwrap_or_default();
            let canon = validate_sandbox_path(&roots, &path).map_err(|e| throw_js(&ctx, &e))?;
            let content = std::fs::read_to_string(&canon)
                .map_err(|e| throw_js(&ctx, &format!("script_import read error: {}", e)))?;
            ctx.eval::<JsValue, _>(content.as_str())
                .catch(&ctx)
                .map_err(|e| throw_js(&ctx, &format!("script_import eval error: {}", format_caught(e))))?;
            if let Some(rec) = w_si.borrow_mut().engines.get_mut(&engine_id) {
                rec.imported_files.push(canon);
            }
            Ok(())
        })?,
    )?;

    let w_su = worker.clone();
    ax.set(
        "script_unload",
        Function::new(ctx.clone(), move |ctx: Ctx<'_>, args: Rest<JsValue<'_>>| -> rquickjs::Result<()> {
            let name = args.first().map(js_val_str).unwrap_or_default();
            if name.is_empty() {
                return Err(throw_js(&ctx, "script_unload requires name"));
            }
            unload_user_script_sync(&w_su, &name).map_err(|e| throw_js(&ctx, &e))
        })?,
    )?;

    // BOF packing
    ax.set(
        "bof_pack",
        Function::new(ctx.clone(), |ctx: Ctx<'_>, args: Rest<JsValue<'_>>| -> rquickjs::Result<String> {
            if args.len() < 2 {
                return Err(throw_js(&ctx, "bof_pack requires 2 arguments: (types, args)"));
            }
            let types = js_val_str(&args[0]);
            let arr_json = js_to_json(&args[1]);
            let items = arr_json
                .as_array()
                .ok_or_else(|| throw_js(&ctx, "bof_pack: args must be an array"))?;
            bof_pack(&types, items).map_err(|e| throw_js(&ctx, &e))
        })?,
    )?;

    // Bridge read/query helpers
    let deps = worker.borrow().deps.clone();
    let d1 = deps.clone();
    ax.set(
        "arch",
        Function::new(ctx.clone(), move |args: Rest<JsValue<'_>>| -> String {
            let id = args.first().map(js_val_str).unwrap_or_default();
            let v = d1.bridge.agent_info(&id, "arch");
            let a = v.as_str().unwrap_or("x64").to_ascii_lowercase();
            if a == "x86" || a == "386" {
                "x86".into()
            } else {
                "x64".into()
            }
        })?,
    )?;
    let d2 = deps.clone();
    ax.set(
        "is64",
        Function::new(ctx.clone(), move |args: Rest<JsValue<'_>>| -> bool {
            let id = args.first().map(js_val_str).unwrap_or_default();
            let v = d2.bridge.agent_info(&id, "arch");
            v.as_str().unwrap_or("").eq_ignore_ascii_case("x64")
                || v.as_str().unwrap_or("").eq_ignore_ascii_case("amd64")
        })?,
    )?;
    let d3 = deps.clone();
    ax.set(
        "isactive",
        Function::new(ctx.clone(), move |args: Rest<JsValue<'_>>| -> bool {
            let id = args.first().map(js_val_str).unwrap_or_default();
            let mark = d3.bridge.agent_mark(&id);
            mark.is_empty() || mark == "Active"
        })?,
    )?;
    let d4 = deps.clone();
    ax.set(
        "isadmin",
        Function::new(ctx.clone(), move |args: Rest<JsValue<'_>>| -> bool {
            let id = args.first().map(js_val_str).unwrap_or_default();
            d4.bridge.agent_info(&id, "elevated").as_bool().unwrap_or(false)
        })?,
    )?;
    let d5 = deps.clone();
    ax.set(
        "agents",
        Function::new(ctx.clone(), move |ctx: Ctx<'js>| {
            json_to_js(&ctx, &d5.bridge.agents())
        })?,
    )?;
    let d6 = deps.clone();
    ax.set(
        "agent_info",
        Function::new(ctx.clone(), move |ctx: Ctx<'js>, args: Rest<JsValue<'js>>| {
            let id = args.first().map(js_val_str).unwrap_or_default();
            let prop = args.get(1).map(js_val_str).unwrap_or_default();
            json_to_js(&ctx, &d6.bridge.agent_info(&id, &prop))
        })?,
    )?;
    let d7 = deps.clone();
    ax.set(
        "ids",
        Function::new(ctx.clone(), move |ctx: Ctx<'js>| {
            let v = Value::Array(d7.bridge.agent_ids().into_iter().map(Value::String).collect());
            json_to_js(&ctx, &v)
        })?,
    )?;
    let d8 = deps.clone();
    ax.set(
        "credentials",
        Function::new(ctx.clone(), move |ctx: Ctx<'js>| {
            json_to_js(&ctx, &d8.bridge.credentials())
        })?,
    )?;
    let d9 = deps.clone();
    ax.set(
        "targets",
        Function::new(ctx.clone(), move |ctx: Ctx<'js>| {
            json_to_js(&ctx, &d9.bridge.targets())
        })?,
    )?;
    let d10 = deps.clone();
    ax.set(
        "downloads",
        Function::new(ctx.clone(), move |ctx: Ctx<'js>| {
            json_to_js(&ctx, &d10.bridge.downloads())
        })?,
    )?;
    let d11 = deps.clone();
    ax.set(
        "screenshots",
        Function::new(ctx.clone(), move |ctx: Ctx<'js>| {
            json_to_js(&ctx, &d11.bridge.screenshots())
        })?,
    )?;
    let d12 = deps.clone();
    ax.set(
        "tunnels",
        Function::new(ctx.clone(), move |ctx: Ctx<'js>| {
            json_to_js(&ctx, &d12.bridge.tunnels())
        })?,
    )?;
    let d13 = deps.clone();
    ax.set(
        "console_message",
        Function::new(ctx.clone(), move |args: Rest<JsValue<'_>>| {
            let id = args.first().map(js_val_str).unwrap_or_default();
            let mtype = args.get(1).and_then(|v| v.as_int()).unwrap_or(5);
            let msg = args.get(2).map(js_val_str).unwrap_or_default();
            let text = args.get(3).map(js_val_str).unwrap_or_default();
            d13.bridge.console_message(&id, mtype, &msg, &text);
        })?,
    )?;
    let d14 = deps.clone();
    ax.set(
        "log",
        Function::new(ctx.clone(), move |args: Rest<JsValue<'_>>| {
            let msg = args.first().map(js_val_str).unwrap_or_default();
            d14.bridge.log(&msg);
        })?,
    )?;
    let d15 = deps.clone();
    ax.set(
        "log_error",
        Function::new(ctx.clone(), move |args: Rest<JsValue<'_>>| {
            let msg = args.first().map(js_val_str).unwrap_or_default();
            d15.bridge.log_error(&msg);
        })?,
    )?;
    let d16 = deps.clone();
    ax.set(
        "credentials_add",
        Function::new(ctx.clone(), move |args: Rest<JsValue<'_>>| {
            let item = json!({
                "username": args.first().map(js_val_str).unwrap_or_default(),
                "password": args.get(1).map(js_val_str).unwrap_or_default(),
                "realm": args.get(2).map(js_val_str).unwrap_or_default(),
                "type": args.get(3).map(js_val_str).unwrap_or_default(),
                "tag": args.get(4).map(js_val_str).unwrap_or_default(),
                "storage": args.get(5).map(js_val_str).unwrap_or_default(),
                "host": args.get(6).map(js_val_str).unwrap_or_default(),
            });
            let _ = d16.bridge.credentials_add(vec![item]);
        })?,
    )?;
    let d17 = deps.clone();
    ax.set(
        "credentials_add_list",
        Function::new(ctx.clone(), move |args: Rest<JsValue<'_>>| {
            if let Some(a) = args.first().map(js_to_json).and_then(|v| v.as_array().cloned()) {
                let _ = d17.bridge.credentials_add(a);
            }
        })?,
    )?;
    let d18 = deps.clone();
    ax.set(
        "targets_add",
        Function::new(ctx.clone(), move |args: Rest<JsValue<'_>>| {
            let item = json!({
                "computer": args.first().map(js_val_str).unwrap_or_default(),
                "domain": args.get(1).map(js_val_str).unwrap_or_default(),
                "address": args.get(2).map(js_val_str).unwrap_or_default(),
                "os": args.get(3).and_then(|v| v.as_int()).unwrap_or(0),
                "os_desk": args.get(4).map(js_val_str).unwrap_or_default(),
                "tag": args.get(5).map(js_val_str).unwrap_or_default(),
                "info": args.get(6).map(js_val_str).unwrap_or_default(),
                "alive": args.get(7).map(js_val_bool).unwrap_or(true),
            });
            let _ = d18.bridge.targets_add(vec![item]);
        })?,
    )?;
    let d19 = deps.clone();
    ax.set(
        "targets_add_list",
        Function::new(ctx.clone(), move |args: Rest<JsValue<'_>>| {
            if let Some(a) = args.first().map(js_to_json).and_then(|v| v.as_array().cloned()) {
                let _ = d19.bridge.targets_add(a);
            }
        })?,
    )?;

    // Agent mutations
    ax.set("agent_hide", Function::new(ctx.clone(), |_: Rest<JsValue<'_>>| {})?)?;
    let d20 = deps.clone();
    ax.set(
        "agent_remove",
        Function::new(ctx.clone(), move |args: Rest<JsValue<'_>>| {
            if let Some(a) = args.first() {
                let _ = d20.bridge.agent_remove(js_str_array(a));
            }
        })?,
    )?;
    let d21 = deps.clone();
    ax.set(
        "agent_set_color",
        Function::new(ctx.clone(), move |args: Rest<JsValue<'_>>| {
            let Some(a0) = args.first() else { return };
            let bg = args.get(1).map(js_val_str).unwrap_or_default();
            let fg = args.get(2).map(js_val_str).unwrap_or_default();
            let reset = args.get(3).map(js_val_bool).unwrap_or(false);
            let _ = d21.bridge.agent_set_color(js_str_array(a0), bg, fg, reset);
        })?,
    )?;
    let d22 = deps.clone();
    ax.set(
        "agent_set_impersonate",
        Function::new(ctx.clone(), move |args: Rest<JsValue<'_>>| {
            let id = args.first().map(js_val_str).unwrap_or_default();
            let imp = args.get(1).map(js_val_str).unwrap_or_default();
            let _ = d22.bridge.agent_update_data(&id, json!({ "impersonated": imp }));
        })?,
    )?;
    let d23 = deps.clone();
    ax.set(
        "agent_set_mark",
        Function::new(ctx.clone(), move |args: Rest<JsValue<'_>>| {
            if let Some(a0) = args.first() {
                let mark = args.get(1).map(js_val_str).unwrap_or_default();
                let _ = d23.bridge.agent_set_mark(js_str_array(a0), mark);
            }
        })?,
    )?;
    let d24 = deps.clone();
    ax.set(
        "agent_set_tag",
        Function::new(ctx.clone(), move |args: Rest<JsValue<'_>>| {
            if let Some(a0) = args.first() {
                let tag = args.get(1).map(js_val_str).unwrap_or_default();
                let _ = d24.bridge.agent_set_tag(js_str_array(a0), tag);
            }
        })?,
    )?;
    let d25 = deps.clone();
    ax.set(
        "agent_update_data",
        Function::new(ctx.clone(), move |args: Rest<JsValue<'_>>| {
            let id = args.first().map(js_val_str).unwrap_or_default();
            let data = args.get(1).map(js_to_json).unwrap_or(Value::Null);
            let _ = d25.bridge.agent_update_data(&id, data);
        })?,
    )?;

    // File helpers (sandboxed!)
    ax.set(
        "file_basename",
        Function::new(ctx.clone(), |args: Rest<JsValue<'_>>| -> String {
            let p = args.first().map(js_val_str).unwrap_or_default().replace('\\', "/");
            Path::new(&p)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string()
        })?,
    )?;
    ax.set(
        "file_dirname",
        Function::new(ctx.clone(), |args: Rest<JsValue<'_>>| -> String {
            let p = args.first().map(js_val_str).unwrap_or_default().replace('\\', "/");
            Path::new(&p)
                .parent()
                .map(|s| s.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default()
        })?,
    )?;
    ax.set(
        "file_extension",
        Function::new(ctx.clone(), |args: Rest<JsValue<'_>>| -> String {
            let p = args.first().map(js_val_str).unwrap_or_default().replace('\\', "/");
            Path::new(&p)
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string()
        })?,
    )?;
    let w_fe = worker.clone();
    ax.set(
        "file_exists",
        Function::new(ctx.clone(), move |args: Rest<JsValue<'_>>| -> bool {
            let p = args.first().map(js_val_str).unwrap_or_default();
            let roots = w_fe
                .borrow()
                .engines
                .get(&engine_id)
                .map(|e| e.allowed_roots.clone())
                .unwrap_or_default();
            validate_sandbox_path(&roots, &p).map(|c| c.exists()).unwrap_or(false)
        })?,
    )?;
    let w_fr = worker.clone();
    ax.set(
        "file_read",
        Function::new(ctx.clone(), move |args: Rest<JsValue<'_>>| -> String {
            let p = args.first().map(js_val_str).unwrap_or_default();
            read_file_sandboxed(&w_fr, engine_id, &p)
                .map(|b| STANDARD.encode(b))
                .unwrap_or_default()
        })?,
    )?;
    let w_fs = worker.clone();
    ax.set(
        "file_size",
        Function::new(ctx.clone(), move |args: Rest<JsValue<'_>>| -> i64 {
            let p = args.first().map(js_val_str).unwrap_or_default();
            let roots = w_fs
                .borrow()
                .engines
                .get(&engine_id)
                .map(|e| e.allowed_roots.clone())
                .unwrap_or_default();
            validate_sandbox_path(&roots, &p)
                .and_then(|c| std::fs::metadata(c).map_err(|e| e.to_string()))
                .map(|m| m.len() as i64)
                .unwrap_or(-1)
        })?,
    )?;
    let w_fw = worker.clone();
    ax.set(
        "file_write",
        Function::new(ctx.clone(), move |args: Rest<JsValue<'_>>| -> bool {
            let p = args.first().map(js_val_str).unwrap_or_default();
            let c = args.get(1).map(js_val_str).unwrap_or_default();
            write_file_sandboxed(&w_fw, engine_id, &p, c.as_bytes()).is_ok()
        })?,
    )?;
    let w_fwt = worker.clone();
    ax.set(
        "file_write_text",
        Function::new(ctx.clone(), move |args: Rest<JsValue<'_>>| -> bool {
            let p = args.first().map(js_val_str).unwrap_or_default();
            let c = args.get(1).map(js_val_str).unwrap_or_default();
            write_file_sandboxed(&w_fwt, engine_id, &p, c.as_bytes()).is_ok()
        })?,
    )?;
    let w_fwb = worker.clone();
    ax.set(
        "file_write_binary",
        Function::new(ctx.clone(), move |args: Rest<JsValue<'_>>| -> bool {
            let p = args.first().map(js_val_str).unwrap_or_default();
            let b64 = args.get(1).map(js_val_str).unwrap_or_default();
            STANDARD
                .decode(b64.as_bytes())
                .ok()
                .map(|bytes| write_file_sandboxed(&w_fwb, engine_id, &p, &bytes).is_ok())
                .unwrap_or(false)
        })?,
    )?;

    // Misc utilities
    ax.set(
        "ticks",
        Function::new(ctx.clone(), || -> i64 { Utc::now().timestamp() })?,
    )?;
    ax.set(
        "format_time",
        Function::new(ctx.clone(), |args: Rest<JsValue<'_>>| -> String {
            let fmt = args.first().map(js_val_str).unwrap_or_else(|| "%Y-%m-%d %H:%M:%S".into());
            let ts = args
                .get(1)
                .and_then(|v| v.as_int().map(i64::from).or_else(|| v.as_float().map(|f| f as i64)))
                .unwrap_or_else(|| Utc::now().timestamp());
            let dt = Utc.timestamp_opt(ts, 0).single().unwrap_or_else(Utc::now);
            let chrono_fmt = fmt
                .replace("yyyy", "%Y")
                .replace("MM", "%m")
                .replace("dd", "%d")
                .replace("hh", "%H")
                .replace("HH", "%H")
                .replace("mm", "%M")
                .replace("ss", "%S");
            dt.format(&chrono_fmt).to_string()
        })?,
    )?;

    let w_vc = worker.clone();
    ax.set(
        "validate_command",
        Function::new(ctx.clone(), move |ctx: Ctx<'js>, args: Rest<JsValue<'js>>| -> rquickjs::Result<JsValue<'js>> {
            let id = args.first().map(js_val_str).unwrap_or_default();
            let cmdline = args.get(1).map(js_val_str).unwrap_or_default();
            let deps = w_vc.borrow().deps.clone();
            let ok = deps
                .bridge
                .agent_context(&id)
                .and_then(|ac| {
                    deps.command_store
                        .resolve_from_cmdline(&ac.agent_name, &ac.listener_reg_name, ac.os, &cmdline)
                        .and_then(|r| parse_command(&cmdline, &r))
                })
                .is_ok();
            let obj = Object::new(ctx.clone())?;
            obj.set("valid", ok)?;
            obj.set("is_valid", ok)?;
            Ok(obj.into_value())
        })?,
    )?;

    let d_sc = deps.clone();
    ax.set(
        "service_command",
        Function::new(ctx.clone(), move |args: Rest<JsValue<'_>>| {
            let svc = args.first().map(js_val_str).unwrap_or_default();
            let cmd = args.get(1).map(js_val_str).unwrap_or_default();
            let sargs = args.get(2).map(js_val_str).unwrap_or_default();
            d_sc.bridge.service_command(&svc, "server", &cmd, &sargs);
        })?,
    )?;
    ax.set("show_message", Function::new(ctx.clone(), |_: Rest<JsValue<'_>>| {})?)?;
    ax.set("get_project", Function::new(ctx.clone(), || -> &'static str { "" })?)?;
    ax.set("copy_to_clipboard", Function::new(ctx.clone(), |_: Rest<JsValue<'_>>| {})?)?;

    ax.set(
        "base64_encode",
        Function::new(ctx.clone(), |args: Rest<JsValue<'_>>| -> String {
            STANDARD.encode(args.first().map(js_val_str).unwrap_or_default().as_bytes())
        })?,
    )?;
    ax.set(
        "base64_decode",
        Function::new(ctx.clone(), |args: Rest<JsValue<'_>>| -> String {
            let s = args.first().map(js_val_str).unwrap_or_default();
            STANDARD
                .decode(s.as_bytes())
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .unwrap_or_default()
        })?,
    )?;
    ax.set(
        "hex_encode",
        Function::new(ctx.clone(), |args: Rest<JsValue<'_>>| -> String {
            hex::encode(args.first().map(js_val_str).unwrap_or_default().as_bytes())
        })?,
    )?;
    ax.set(
        "hex_decode",
        Function::new(ctx.clone(), |args: Rest<JsValue<'_>>| -> String {
            let s = args.first().map(js_val_str).unwrap_or_default();
            hex::decode(s.as_bytes())
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .unwrap_or_default()
        })?,
    )?;
    ax.set(
        "hash",
        Function::new(ctx.clone(), |args: Rest<JsValue<'_>>| -> String {
            let alg = args.first().map(js_val_str).unwrap_or_default().to_ascii_lowercase();
            let len = args.get(1).and_then(|v| v.as_int()).unwrap_or(0).max(0) as usize;
            let data = args.get(2).map(js_val_str).unwrap_or_default();
            let digest_hex = match alg.as_str() {
                "sha256" | _ => {
                    let mut h = Sha256::new();
                    h.update(data.as_bytes());
                    hex::encode(h.finalize())
                }
            };
            if len > 0 && len < digest_hex.len() {
                digest_hex[..len].to_string()
            } else {
                digest_hex
            }
        })?,
    )?;
    ax.set(
        "random_string",
        Function::new(ctx.clone(), |args: Rest<JsValue<'_>>| -> String {
            let len = args.first().and_then(|v| v.as_int()).unwrap_or(8).max(0) as usize;
            let set = args.get(1).map(js_val_str).unwrap_or_else(|| "hex".into());
            let alphabet: &[u8] = match set.as_str() {
                "hex" => b"0123456789abcdef",
                "digits" => b"0123456789",
                "alpha" => b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
                _ => b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
            };
            let mut rng = rand::thread_rng();
            (0..len)
                .map(|_| alphabet[rng.gen_range(0..alphabet.len())] as char)
                .collect()
        })?,
    )?;

    ctx.globals().set("ax", ax)?;
    Ok(())
}

// ============================================================================
// Synchronous operations executed inside the QuickJS worker thread
// ============================================================================

pub fn load_agent_script_sync(
    worker: &WorkerRef,
    agent_name: &str,
    ax_script: &str,
    listeners: &[String],
) -> Result<(), String> {
    let eid = create_engine_and_eval(
        worker,
        format!("agent:{}", agent_name),
        None,
        Vec::new(),
        ax_script,
    )?;
    let deps = worker.borrow().deps.clone();
    {
        let mut w = worker.borrow_mut();
        w.agent_engines.insert(agent_name.to_string(), eid);
        deps.script_infos.write().push(ScriptInfo {
            name: agent_name.to_string(),
            script_type: "agent".into(),
            agent_name: agent_name.to_string(),
            path: String::new(),
        });
    }

    let targets: Vec<String> = if listeners.is_empty() {
        vec![String::new()]
    } else {
        listeners.to_vec()
    };
    for lt in targets {
        execute_register_commands(worker, eid, agent_name, &lt);
        execute_build_schema(worker, eid, agent_name, &lt);
    }
    Ok(())
}

fn execute_register_commands(worker: &WorkerRef, engine_id: u64, agent_name: &str, listener_type: &str) {
    let res = with_engine_ctx(worker, engine_id, |ctx| {
        let fn_val: JsValue = ctx
            .globals()
            .get("RegisterCommands")
            .unwrap_or_else(|_| JsValue::new_undefined(ctx.clone()));
        let Some(func) = fn_val.as_function() else {
            return Ok(None);
        };
        let out: JsValue = func
            .call((listener_type,))
            .catch(&ctx)
            .map_err(|e| format_caught(e))?;
        let Some(obj) = out.as_object() else {
            return Ok(None);
        };
        let mut extracted = Vec::new();
        for (prop, os_type) in [
            ("commands_windows", OS_WINDOWS),
            ("commands_linux", OS_LINUX),
            ("commands_macos", OS_MAC),
        ] {
            if let Ok(prop_val) = obj.get::<_, JsValue>(prop) {
                if let Some((gname, gdesc, gcmds)) = extract_group_state(&prop_val) {
                    extracted.push((os_type, gname, gdesc, gcmds));
                }
            }
        }
        Ok(Some(extracted))
    });

    match res {
        Ok(Some(items)) => {
            let deps = worker.borrow().deps.clone();
            for (os_type, gname, gdesc, gcmds) in items {
                let group = CommandGroup {
                    group_name: gname,
                    group_description: gdesc,
                    script_name: agent_name.to_string(),
                    commands: gcmds,
                    source: "agent".into(),
                    engine_id,
                };
                deps.command_store.register_groups(
                    SourceType::Agent,
                    agent_name,
                    listener_type,
                    os_type,
                    vec![group],
                    engine_id,
                );
            }
        }
        Ok(None) => {}
        Err(e) => error!("RegisterCommands error for '{}': {}", agent_name, e),
    }
}

fn execute_build_schema(worker: &WorkerRef, engine_id: u64, agent_name: &str, listener_type: &str) {
    let res = with_engine_ctx(worker, engine_id, |ctx| {
        let fn_val: JsValue = ctx
            .globals()
            .get("BuildSchema")
            .unwrap_or_else(|_| JsValue::new_undefined(ctx.clone()));
        let Some(func) = fn_val.as_function() else {
            return Ok(None);
        };
        let out: JsValue = func
            .call((listener_type,))
            .catch(&ctx)
            .map_err(|e| format_caught(e))?;
        if out.is_undefined() || out.is_null() {
            return Ok(None);
        }
        let j = js_to_json(&out);
        if j.is_object() {
            Ok(Some(j))
        } else {
            Ok(None)
        }
    });
    match res {
        Ok(Some(schema)) => {
            let key = format!("{}|{}", agent_name, listener_type);
            worker.borrow().deps.agent_schemas.write().insert(key, schema);
        }
        Ok(None) => {}
        Err(e) => error!("BuildSchema error for '{}': {}", agent_name, e),
    }
}

pub fn load_axscript_inner(
    worker: &WorkerRef,
    script_path: &str,
    parent_roots: Vec<PathBuf>,
) -> Result<(), String> {
    let abs = std::fs::canonicalize(script_path)
        .map_err(|e| format!("script file not found '{}': {}", script_path, e))?;
    let content = std::fs::read_to_string(&abs)
        .map_err(|e| format!("failed to read script '{}': {}", abs.display(), e))?;
    let eid = create_engine_and_eval(
        worker,
        format!("axscript:{}", abs.display()),
        Some(abs.clone()),
        parent_roots,
        &content,
    )?;

    let (nosave, meta_name, deps) = {
        let w = worker.borrow();
        let rec = w.engines.get(&eid).unwrap();
        (rec.metadata_nosave, rec.metadata_name.clone(), w.deps.clone())
    };
    if nosave {
        info!("Executed axscript '{}' (nosave)", script_path);
        return Ok(());
    }
    let sname = if !meta_name.is_empty() {
        meta_name
    } else {
        abs.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("script.axs")
            .to_string()
    };
    worker.borrow_mut().axscript_engines.insert(abs.clone(), eid);
    deps.script_infos.write().push(ScriptInfo {
        name: sname,
        script_type: "axscript".into(),
        agent_name: String::new(),
        path: abs.to_string_lossy().into_owned(),
    });
    info!("Loaded axscript '{}'", script_path);
    Ok(())
}

pub fn load_user_script_sync(worker: &WorkerRef, name: &str, script: &str) -> Result<(), String> {
    let eid = create_engine_and_eval(
        worker,
        format!("user:{}", name),
        None,
        Vec::new(),
        script,
    )?;
    let deps = worker.borrow().deps.clone();
    worker.borrow_mut().user_engines.insert(name.to_string(), eid);
    deps.script_infos.write().push(ScriptInfo {
        name: name.to_string(),
        script_type: "user".into(),
        agent_name: String::new(),
        path: String::new(),
    });
    Ok(())
}

pub fn unload_user_script_sync(worker: &WorkerRef, name: &str) -> Result<(), String> {
    let eid = worker
        .borrow_mut()
        .user_engines
        .remove(name)
        .ok_or_else(|| format!("user script '{}' not found", name))?;
    let deps = worker.borrow().deps.clone();
    worker.borrow_mut().engines.remove(&eid);
    deps.command_store
        .unregister_by_script_name(SourceType::User, name);
    deps.script_infos
        .write()
        .retain(|info| !(info.name == name && info.script_type == "user"));
    Ok(())
}

pub fn invoke_pre_hook_sync(
    worker: &WorkerRef,
    engine_id: u64,
    callback_id: u64,
    agent_id: &str,
    cmdline: &str,
    args: &HashMap<String, Value>,
) -> Result<(), String> {
    let args_val = Value::Object(args.iter().map(|(k, v)| (k.clone(), v.clone())).collect());
    with_engine_ctx(worker, engine_id, |ctx| {
        let persistent = {
            let w = worker.borrow();
            w.engines
                .get(&engine_id)
                .and_then(|e| e.callbacks.get(&callback_id))
                .cloned()
                .ok_or_else(|| "pre-hook callback not found".to_string())?
        };
        let func = persistent
            .restore(&ctx)
            .map_err(|e| format!("restore pre-hook failed: {}", e))?;
        let js_args = json_to_js(&ctx, &args_val).map_err(|e| e.to_string())?;
        func.call::<_, JsValue>((agent_id, cmdline, js_args))
            .catch(&ctx)
            .map_err(|e| format_caught(e))?;
        Ok(())
    })
}

pub fn invoke_post_hook_sync(
    worker: &WorkerRef,
    engine_id: u64,
    callback_id: u64,
    data: Value,
) -> Result<Value, String> {
    with_engine_ctx(worker, engine_id, |ctx| {
        let persistent = {
            let w = worker.borrow();
            w.engines
                .get(&engine_id)
                .and_then(|e| e.callbacks.get(&callback_id))
                .cloned()
                .ok_or_else(|| "post-hook callback not found".to_string())?
        };
        let func = persistent
            .restore(&ctx)
            .map_err(|e| format!("restore post-hook failed: {}", e))?;
        let js_data = json_to_js(&ctx, &data).map_err(|e| e.to_string())?;
        let out: JsValue = func
            .call((js_data,))
            .catch(&ctx)
            .map_err(|e| format_caught(e))?;
        if out.is_undefined() || out.is_null() {
            return Ok(data);
        }
        let exported = js_to_json(&out);
        if let (Some(mut orig), Some(upd)) = (data.as_object().cloned(), exported.as_object()) {
            for (k, v) in upd {
                orig.insert(k.clone(), v.clone());
            }
            return Ok(Value::Object(orig));
        }
        Ok(data)
    })
}

pub fn invoke_handler_sync(
    worker: &WorkerRef,
    engine_id: u64,
    callback_id: u64,
    data: Value,
) -> Result<(), String> {
    with_engine_ctx(worker, engine_id, |ctx| {
        let persistent = {
            let w = worker.borrow();
            w.engines
                .get(&engine_id)
                .and_then(|e| e.callbacks.get(&callback_id))
                .cloned()
                .ok_or_else(|| "handler callback not found".to_string())?
        };
        let func = persistent
            .restore(&ctx)
            .map_err(|e| format!("restore handler failed: {}", e))?;
        let js_data = json_to_js(&ctx, &data).map_err(|e| e.to_string())?;
        func.call::<_, JsValue>((js_data,))
            .catch(&ctx)
            .map_err(|e| format_caught(e))?;
        Ok(())
    })
}

fn resolve_file_args_for_engine(
    worker: &WorkerRef,
    engine_id: u64,
    parsed: &mut crate::types::ParsedCommand,
) -> Result<(), String> {
    for fa in &parsed.file_args {
        if fa.original_path.is_empty() {
            if fa.required {
                return Err(format!("missing required file argument: {}", fa.arg_name));
            }
            continue;
        }
        let data = read_file_sandboxed(worker, engine_id, &fa.original_path)?;
        parsed
            .args
            .insert(fa.arg_name.clone(), Value::String(STANDARD.encode(data)));
    }
    Ok(())
}

pub fn execute_command_sync(
    worker: &WorkerRef,
    from_engine: u64,
    agent_id: &str,
    cmdline: &str,
    post_cb: Option<u64>,
    handler_cb: Option<u64>,
) -> Result<(), String> {
    let deps = worker.borrow().deps.clone();
    let ac = deps.bridge.agent_context(agent_id)?;
    let resolved = deps.command_store.resolve_from_cmdline(
        &ac.agent_name,
        &ac.listener_reg_name,
        ac.os,
        cmdline,
    )?;
    let mut parsed = parse_command(cmdline, &resolved)?;
    resolve_file_args_for_engine(worker, from_engine, &mut parsed)?;

    let hook_id = post_cb
        .map(|cb| {
            deps.hook_store
                .register_post_hook(from_engine, cb, agent_id, "server")
        })
        .unwrap_or_default();
    let handler_id = handler_cb
        .map(|cb| {
            deps.hook_store
                .register_handler(from_engine, cb, agent_id, "server")
        })
        .unwrap_or_default();

    deps.bridge.agent_command(
        &ac.agent_name,
        agent_id,
        "server",
        &hook_id,
        &handler_id,
        cmdline,
        false,
        parsed.args,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn execute_alias_sync(
    worker: &WorkerRef,
    from_engine: u64,
    agent_id: &str,
    display_cmdline: &str,
    alias_cmdline: &str,
    message: &str,
    post_cb: Option<u64>,
    handler_cb: Option<u64>,
) -> Result<(), String> {
    let deps = worker.borrow().deps.clone();
    let ac = deps.bridge.agent_context(agent_id)?;
    let resolved = deps.command_store.resolve_from_cmdline(
        &ac.agent_name,
        &ac.listener_reg_name,
        ac.os,
        alias_cmdline,
    )?;
    let mut parsed = parse_command(alias_cmdline, &resolved)?;
    resolve_file_args_for_engine(worker, from_engine, &mut parsed)?;

    let cmd_def = resolved.effective_command().clone();
    if cmd_def.has_pre_hook {
        if let Some(cb_id) = cmd_def.pre_hook_id {
            return invoke_pre_hook_sync(
                worker,
                resolved.engine_id,
                cb_id,
                agent_id,
                alias_cmdline,
                &parsed.args,
            );
        }
    }

    let hook_id = if let Some(cb) = post_cb {
        deps.hook_store
            .register_post_hook(from_engine, cb, agent_id, "server")
    } else if cmd_def.has_post_hook {
        cmd_def
            .post_hook_id
            .map(|cb| {
                deps.hook_store
                    .register_post_hook(resolved.engine_id, cb, agent_id, "server")
            })
            .unwrap_or_default()
    } else {
        String::new()
    };

    let handler_id = if let Some(cb) = handler_cb {
        deps.hook_store
            .register_handler(from_engine, cb, agent_id, "server")
    } else if cmd_def.has_handler {
        cmd_def
            .handler_id
            .map(|cb| {
                deps.hook_store
                    .register_handler(resolved.engine_id, cb, agent_id, "server")
            })
            .unwrap_or_default()
    } else {
        String::new()
    };

    let final_display = if display_cmdline.is_empty() {
        alias_cmdline
    } else {
        display_cmdline
    };
    if !message.is_empty() {
        parsed
            .args
            .insert("message".into(), Value::String(message.to_string()));
    }
    deps.bridge.agent_command(
        &ac.agent_name,
        agent_id,
        "server",
        &hook_id,
        &handler_id,
        final_display,
        false,
        parsed.args,
    )
}

pub fn list_profile_scripts_with_content_sync(worker: &WorkerRef) -> Vec<ScriptWithContent> {
    let w = worker.borrow();
    let infos = w.deps.script_infos.read();
    let mut out = Vec::new();
    for info in infos.iter() {
        if info.script_type != "axscript" || info.path.is_empty() {
            continue;
        }
        let p = PathBuf::from(&info.path);
        let Some(&eid) = w.axscript_engines.get(&p) else {
            continue;
        };
        let Some(rec) = w.engines.get(&eid) else {
            continue;
        };
        let mut combined = String::new();
        for imp in &rec.imported_files {
            if let Ok(c) = std::fs::read_to_string(imp) {
                let base = imp.file_name().and_then(|s| s.to_str()).unwrap_or("");
                combined.push_str(&format!("/* inlined: {} */\n{}\n/* end: {} */\n\n", base, c, base));
            }
        }
        if let Ok(main_c) = std::fs::read_to_string(&p) {
            combined.push_str(&main_c);
        }
        out.push(ScriptWithContent {
            name: info.name.clone(),
            script: combined,
        });
    }
    out
}

