use adaptix_core::{SidecarRpcHandler, Teamserver};
use adaptix_ipc::{BoundIpcListener, IpcEndpoint, IpcSession};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::watch;
use tracing::{error, info, warn};

pub struct SidecarConfig {
    pub binary_path: PathBuf,
    pub extender_configs: Vec<String>,
    pub listener_dir: PathBuf,
}

pub fn resolve_sidecar_binary(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        if p.exists() {
            return Some(p.to_path_buf());
        }
    }
    if let Ok(env_p) = std::env::var("ADAPTIX_SIDECAR_BIN") {
        let p = PathBuf::from(env_p.trim());
        if p.exists() {
            return Some(p);
        }
    }
    let exe_name = if cfg!(windows) {
        "adaptix-extender-host.exe"
    } else {
        "adaptix-extender-host"
    };
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let cand = dir.join(exe_name);
            if cand.exists() {
                return Some(cand);
            }
        }
    }
    for rel in [
        format!("./{}", exe_name),
        format!("./dist/{}", exe_name),
        format!("AdaptixServer-rs/dist/{}", exe_name),
    ] {
        let p = PathBuf::from(&rel);
        if p.exists() {
            return Some(p);
        }
    }
    None
}

pub struct SidecarSupervisor {
    ts: Arc<Teamserver>,
    cfg: SidecarConfig,
    shutdown_tx: watch::Sender<bool>,
}

impl SidecarSupervisor {
    pub fn start(ts: Arc<Teamserver>, cfg: SidecarConfig) -> Arc<Self> {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let sup = Arc::new(Self {
            ts,
            cfg,
            shutdown_tx,
        });
        let sup_bg = Arc::clone(&sup);
        tokio::spawn(async move {
            sup_bg.run_loop(shutdown_rx).await;
        });
        sup
    }

    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    async fn run_loop(&self, mut shutdown_rx: watch::Receiver<bool>) {
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            match self.launch_and_monitor(&mut shutdown_rx).await {
                Ok(()) => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                    warn!("Go extender sidecar exited; restarting in 300ms...");
                }
                Err(e) => {
                    error!("Go extender sidecar error: {}; retrying in 1s...", e);
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                        _ = shutdown_rx.changed() => { break; }
                    }
                    continue;
                }
            }
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(300)) => {}
                _ = shutdown_rx.changed() => { break; }
            }
        }
    }

    async fn launch_and_monitor(
        &self,
        shutdown_rx: &mut watch::Receiver<bool>,
    ) -> Result<(), String> {
        let endpoint = make_ipc_endpoint();
        let listener = BoundIpcListener::bind(&endpoint)
            .await
            .map_err(|e| format!("bind ipc {}: {}", endpoint.to_uri(), e))?;
        let uri = listener.connect_uri();
        info!(
            "Spawning Go extender sidecar: {} --ipc {}",
            self.cfg.binary_path.display(),
            uri
        );

        let mut cmd = Command::new(&self.cfg.binary_path);
        cmd.arg("--ipc")
            .arg(&uri)
            .arg("--listener-dir")
            .arg(&self.cfg.listener_dir)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("spawn sidecar failed: {}", e))?;

        pipe_child_logs(&mut child);

        let rpc_handler = SidecarRpcHandler::new(Arc::clone(&self.ts));
        let session = tokio::select! {
            res = tokio::time::timeout(
                Duration::from_secs(15),
                listener.accept_session(rpc_handler, Duration::from_secs(30)),
            ) => {
                match res {
                    Ok(Ok(sess)) => sess,
                    Ok(Err(e)) => {
                        let _ = child.kill().await;
                        return Err(format!("accept sidecar ipc failed: {}", e));
                    }
                    Err(_) => {
                        let _ = child.kill().await;
                        return Err("timeout waiting for sidecar IPC handshake".into());
                    }
                }
            }
            _ = shutdown_rx.changed() => {
                let _ = child.kill().await;
                return Ok(());
            }
        };

        self.ts.attach_sidecar(Arc::clone(&session));
        info!("Go extender sidecar connected via {}", uri);

        if let Err(e) = self.load_plugins_and_replay(&session).await {
            error!("Sidecar plugin bootstrap error: {}", e);
        }

        // Watchdog loop: 2s Ping/Pong + child exit watch
        let mut ping_interval = tokio::time::interval(Duration::from_secs(2));
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        info!("Stopping Go extender sidecar...");
                        let _ = child.kill().await;
                        cleanup_ipc_endpoint(&endpoint);
                        return Ok(());
                    }
                }
                status = child.wait() => {
                    self.ts.sidecar.store(None);
                    cleanup_ipc_endpoint(&endpoint);
                    warn!("Sidecar child terminated: {:?}", status);
                    return Ok(());
                }
                _ = ping_interval.tick() => {
                    if !session.is_alive() {
                        self.ts.sidecar.store(None);
                        let _ = child.kill().await;
                        cleanup_ipc_endpoint(&endpoint);
                        return Ok(());
                    }
                    if let Err(e) = session.ping().await {
                        warn!("Sidecar heartbeat ping failed: {}", e);
                        self.ts.sidecar.store(None);
                        let _ = child.kill().await;
                        cleanup_ipc_endpoint(&endpoint);
                        return Ok(());
                    }
                }
            }
        }
    }

    async fn load_plugins_and_replay(&self, session: &Arc<IpcSession>) -> Result<(), String> {
        let res = session
            .call_raw(
                "Extender.LoadPlugins",
                json!({
                    "extenders": self.cfg.extender_configs,
                    "listener_dir": self.cfg.listener_dir.to_string_lossy(),
                }),
                Some(Duration::from_secs(60)),
            )
            .await
            .map_err(|e| format!("Extender.LoadPlugins failed: {}", e))?;

        let loaded = res.get("loaded").and_then(|v| v.as_u64()).unwrap_or(0);
        info!("Go extender sidecar loaded {} plugin configs", loaded);

        // Reload profile AxScripts after agents are registered (mirrors AdaptixServer/main.go)
        self.ts.axscript_load_from_profile();
        self.ts.restore_listeners_on_sidecar().await;
        Ok(())
    }
}

fn make_ipc_endpoint() -> IpcEndpoint {
    #[cfg(unix)]
    {
        let sock = format!(
            "/tmp/adaptix-extender-{}-{}.sock",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        );
        IpcEndpoint::Unix(PathBuf::from(sock))
    }
    #[cfg(not(unix))]
    {
        IpcEndpoint::Tcp("127.0.0.1:0".to_string())
    }
}

fn cleanup_ipc_endpoint(ep: &IpcEndpoint) {
    #[cfg(unix)]
    {
        if let IpcEndpoint::Unix(p) = ep {
            let _ = std::fs::remove_file(p);
        }
    }
    #[cfg(not(unix))]
    let _ = ep;
}

fn pipe_child_logs(child: &mut Child) {
    if let Some(stdout) = child.stdout.take() {
        tokio::spawn(async move {
            let mut lines = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                info!("[sidecar] {}", line);
            }
        });
    }
    if let Some(stderr) = child.stderr.take() {
        tokio::spawn(async move {
            let mut lines = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                warn!("[sidecar:err] {}", line);
            }
        });
    }
}
