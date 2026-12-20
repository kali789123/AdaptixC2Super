use crate::frame::IpcError;
use crate::session::{IpcSession, RpcHandler};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;

/// Endpoint address for Rust Core <-> Go Sidecar IPC.
/// Supports `unix:///path/to.sock` (Linux/macOS) and `tcp://127.0.0.1:PORT` (cross-platform).
#[derive(Debug, Clone)]
pub enum IpcEndpoint {
    #[cfg(unix)]
    Unix(std::path::PathBuf),
    Tcp(String),
}

impl IpcEndpoint {
    pub fn parse(spec: &str) -> Result<Self, IpcError> {
        #[cfg(unix)]
        if let Some(p) = spec.strip_prefix("unix://") {
            return Ok(Self::Unix(std::path::PathBuf::from(p)));
        }
        if let Some(addr) = spec.strip_prefix("tcp://") {
            return Ok(Self::Tcp(addr.to_string()));
        }
        #[cfg(unix)]
        {
            Ok(Self::Unix(std::path::PathBuf::from(spec)))
        }
        #[cfg(not(unix))]
        {
            Ok(Self::Tcp(spec.to_string()))
        }
    }

    pub fn to_uri(&self) -> String {
        match self {
            #[cfg(unix)]
            Self::Unix(p) => format!("unix://{}", p.display()),
            Self::Tcp(addr) => format!("tcp://{}", addr),
        }
    }
}

pub enum BoundIpcListener {
    #[cfg(unix)]
    Unix {
        listener: tokio::net::UnixListener,
        path: std::path::PathBuf,
    },
    Tcp {
        listener: TcpListener,
        addr: String,
    },
}

impl BoundIpcListener {
    pub async fn bind(endpoint: &IpcEndpoint) -> Result<Self, IpcError> {
        match endpoint {
            #[cfg(unix)]
            IpcEndpoint::Unix(path) => {
                let _ = std::fs::remove_file(path);
                let listener = tokio::net::UnixListener::bind(path)?;
                Ok(Self::Unix {
                    listener,
                    path: path.clone(),
                })
            }
            IpcEndpoint::Tcp(addr) => {
                let listener = TcpListener::bind(addr).await?;
                let local = listener.local_addr()?.to_string();
                Ok(Self::Tcp {
                    listener,
                    addr: local,
                })
            }
        }
    }

    pub fn connect_uri(&self) -> String {
        match self {
            #[cfg(unix)]
            Self::Unix { path, .. } => format!("unix://{}", path.display()),
            Self::Tcp { addr, .. } => format!("tcp://{}", addr),
        }
    }

    pub async fn accept_session(
        &self,
        handler: Arc<dyn RpcHandler>,
        default_timeout: Duration,
    ) -> Result<Arc<IpcSession>, IpcError> {
        match self {
            #[cfg(unix)]
            Self::Unix { listener, .. } => {
                let (stream, _) = listener.accept().await?;
                let (r, w) = stream.into_split();
                Ok(IpcSession::spawn(r, w, handler, default_timeout))
            }
            Self::Tcp { listener, .. } => {
                let (stream, _) = listener.accept().await?;
                let _ = stream.set_nodelay(true);
                let (r, w) = stream.into_split();
                Ok(IpcSession::spawn(r, w, handler, default_timeout))
            }
        }
    }
}
