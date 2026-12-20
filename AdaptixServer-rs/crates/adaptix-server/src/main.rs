mod supervisor;

use adaptix_connector::Connector;
use adaptix_core::{Teamserver, SMALL_VERSION};
use adaptix_db::Dbms;
use adaptix_profile::AdaptixProfile;
use axum::routing::get;
use axum::{Json, Router};
use clap::Parser;
use serde_json::json;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use supervisor::{resolve_sidecar_binary, SidecarConfig, SidecarSupervisor};
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

const DEFAULT_PROFILE_YAML: &str = include_str!("../../../../AdaptixServer/profile.yaml");
const DEFAULT_404_HTML: &str = include_str!("../../../../AdaptixServer/404page.html");

#[derive(Parser, Debug)]
#[command(name = "adaptix-server", version, about = "AdaptixC2 Teamserver (Rust Core)")]
struct Cli {
    /// Enable debug logging
    #[arg(long, default_value_t = false)]
    debug: bool,

    /// Path to YAML profile
    #[arg(long, default_value = "profile.yaml")]
    profile: PathBuf,

    /// Enable integrated Web console (static UI from profile Web.root at Web.path)
    #[arg(long, default_value_t = false)]
    web: bool,

    /// Path to adaptix-extender-host binary
    #[arg(long)]
    sidecar: Option<PathBuf>,

    /// Data directory (default: ./data)
    #[arg(long, default_value = "data")]
    data_dir: PathBuf,

    /// Path to qqwry.ipdb
    #[arg(long)]
    ipdb: Option<PathBuf>,

    /// Run without spawning Go sidecar (for read-only DB / UI inspection)
    #[arg(long, default_value_t = false)]
    no_sidecar: bool,
}

fn normalize_go_cli_flags() -> Vec<OsString> {
    std::env::args_os()
        .enumerate()
        .map(|(i, arg)| {
            if i == 0 {
                return arg;
            }
            match arg.to_str() {
                Some("-debug") => OsString::from("--debug"),
                Some("-profile") => OsString::from("--profile"),
                Some("-web") => OsString::from("--web"),
                Some("-help") => OsString::from("--help"),
                _ => arg,
            }
        })
        .collect()
}

fn ensure_profile_from_template(path: &Path) -> Result<(), String> {
    if path.exists() {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }
    std::fs::write(path, DEFAULT_PROFILE_YAML)
        .map_err(|e| format!("write default profile '{}': {}", path.display(), e))?;
    info!("Created default profile from template: {}", path.display());
    Ok(())
}

fn init_data_dirs(data_dir: &Path) -> Result<(), String> {
    for sub in [
        "listener",
        "download",
        "downloads",
        "screenshot",
        "screenshots",
        "tmp_upload",
        "tmp_uploads",
    ] {
        let p = data_dir.join(sub);
        if sub == "tmp_upload" || sub == "tmp_uploads" {
            let _ = std::fs::remove_dir_all(&p);
        }
        std::fs::create_dir_all(&p)
            .map_err(|e| format!("create dir '{}': {}", p.display(), e))?;
    }
    Ok(())
}

fn resolve_ipdb_path(explicit: Option<&Path>, profile: &AdaptixProfile) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }
    if let Some(ref web) = profile.web {
        if !web.root.trim().is_empty() {
            let p = PathBuf::from(web.root.trim()).join("qqwry.ipdb");
            if p.is_file() {
                return p;
            }
        }
    }
    for cand in ["web/qqwry.ipdb", "qqwry.ipdb"] {
        let p = PathBuf::from(cand);
        if p.is_file() {
            return p;
        }
    }
    PathBuf::from("web/qqwry.ipdb")
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse_from(normalize_go_cli_flags());

    let filter = if cli.debug {
        EnvFilter::new("debug")
    } else {
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"))
    };
    tracing_subscriber::fmt().with_env_filter(filter).init();

    println!("\n[===== Adaptix Framework {} =====]\n", SMALL_VERSION);

    if let Err(e) = ensure_profile_from_template(&cli.profile) {
        error!("profile bootstrap: {}", e);
        std::process::exit(1);
    }

    let mut profile = AdaptixProfile::load(&cli.profile).map_err(|e| {
        error!("load profile '{}': {}", cli.profile.display(), e);
        e
    })?;

    if profile.http_server.error.page_content == "404 page not found"
        && (profile.http_server.error.page_path.is_empty()
            || !Path::new(&profile.http_server.error.page_path).exists())
    {
        profile.http_server.error.page_content = DEFAULT_404_HTML.to_string();
    }

    if let Err(e) = profile.run_tls_autogen_if_configured() {
        error!("TLS autogen: {}", e);
        std::process::exit(1);
    }
    if let Err(e) = profile.validate() {
        error!("Invalid profile: {}", e);
        std::process::exit(1);
    }

    match profile.ensure_api_token(&cli.profile) {
        Ok((tok, generated)) => {
            if generated {
                println!(
                    "[*] MCP/API static token (generated & saved to profile): {}",
                    tok
                );
            } else {
                println!("[*] MCP/API static token (from profile): {}", tok);
            }
        }
        Err(e) => {
            error!("api_token: {}", e);
            std::process::exit(1);
        }
    }

    if let Err(e) = init_data_dirs(&cli.data_dir) {
        error!("data dirs: {}", e);
        std::process::exit(1);
    }

    let db_path = cli.data_dir.join("adaptixserver.db");
    let db = Dbms::open(&db_path)?;
    let ipdb_path = resolve_ipdb_path(cli.ipdb.as_deref(), &profile);

    let ts = Teamserver::new(profile.clone(), db, cli.data_dir.clone(), ipdb_path);
    ts.enable_web.store(cli.web, Ordering::SeqCst);
    ts.start_background_tasks();
    if let Err(e) = ts.init_script_manager() {
        error!("Failed to initialize QuickJS ScriptManager: {}", e);
        std::process::exit(1);
    }
    ts.restore_state_from_db();

    // Diagnostics HTTP server on loopback only
    let ts_diag = Arc::clone(&ts);
    tokio::spawn(async move {
        let diag_app = Router::new().route(
            "/debug/health",
            get(move || {
                let ts = Arc::clone(&ts_diag);
                async move {
                    Json(json!({
                        "status": "ok",
                        "version": SMALL_VERSION,
                        "sidecar_alive": ts.get_sidecar().is_ok(),
                        "agents": ts.agents.len(),
                        "listeners": ts.listeners.len(),
                        "active_tunnels": ts.tunnels.stats.active_tunnels.load(Ordering::Relaxed),
                        "active_channels": ts.tunnels.stats.active_channels.load(Ordering::Relaxed),
                    }))
                }
            }),
        );
        if let Ok(listener) = tokio::net::TcpListener::bind("127.0.0.1:38213").await {
            let _ = axum::serve(listener, diag_app).await;
        }
    });
    println!("[*] Diagnostics -> http://127.0.0.1:38213/debug/health");

    let supervisor = if cli.no_sidecar {
        ts.axscript_load_from_profile();
        None
    } else if let Some(bin) = resolve_sidecar_binary(cli.sidecar.as_deref()) {
        Some(SidecarSupervisor::start(
            Arc::clone(&ts),
            SidecarConfig {
                binary_path: bin,
                extender_configs: profile.server.extenders.clone(),
                listener_dir: cli.data_dir.join("listener"),
            },
        ))
    } else {
        warn!("adaptix-extender-host binary not found; running without Go extenders (use --sidecar or build go-extender-host)");
        ts.axscript_load_from_profile();
        None
    };

    let connector = Connector::build(Arc::clone(&ts), cli.web)
        .map_err(|e| anyhow::anyhow!("connector init failed: {}", e))?;

    tokio::select! {
        res = connector.serve() => {
            if let Err(e) = res {
                error!("Server stopped with error: {}", e);
            }
        }
        _ = shutdown_signal() => {
            info!("Received shutdown signal, cleaning up...");
        }
    }

    if let Some(sup) = supervisor {
        sup.shutdown();
    }
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}
