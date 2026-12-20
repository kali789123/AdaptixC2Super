use crate::frame::{
    decode_http_proxy_resp, decode_terminal_payload, encode_http_proxy_req,
    encode_terminal_payload, Frame, FrameKind, HttpProxyRequest, HttpProxyResponse, IpcError,
    RpcErrorPayload, RpcRequest,
};
use bytes::Bytes;
use dashmap::DashMap;
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::Value;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, error, warn};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Implemented by Rust Core to serve incoming callbacks from the Go Extender Sidecar.
pub trait RpcHandler: Send + Sync + 'static {
    fn handle_rpc<'a>(
        &'a self,
        method: &'a str,
        params: Value,
    ) -> BoxFuture<'a, Result<Value, (i32, String)>>;

    fn handle_tunnel_frame(&self, _channel_id: u32, _op: u32, _payload: Bytes) {}

    fn handle_terminal_frame(&self, _terminal_id: String, _op: u32, _payload: Bytes) {}
}

pub struct NoopHandler;
impl RpcHandler for NoopHandler {
    fn handle_rpc<'a>(
        &'a self,
        method: &'a str,
        _params: Value,
    ) -> BoxFuture<'a, Result<Value, (i32, String)>> {
        let m = method.to_string();
        Box::pin(async move { Err((-32601, format!("method not implemented: {}", m))) })
    }
}

/// Full-duplex multiplexed IPC session over UDS (Linux) or TCP loopback (Windows).
pub struct IpcSession {
    tx: mpsc::Sender<Frame>,
    pending: Arc<DashMap<u32, oneshot::Sender<Result<Frame, IpcError>>>>,
    next_id: AtomicU32,
    alive: Arc<AtomicBool>,
    default_timeout: Duration,
}

impl IpcSession {
    pub fn spawn<R, W>(
        mut reader: R,
        mut writer: W,
        handler: Arc<dyn RpcHandler>,
        default_timeout: Duration,
    ) -> Arc<Self>
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let (tx, mut rx) = mpsc::channel::<Frame>(4096);
        let pending: Arc<DashMap<u32, oneshot::Sender<Result<Frame, IpcError>>>> =
            Arc::new(DashMap::new());
        let alive = Arc::new(AtomicBool::new(true));

        let session = Arc::new(Self {
            tx: tx.clone(),
            pending: pending.clone(),
            next_id: AtomicU32::new(1),
            alive: alive.clone(),
            default_timeout,
        });

        // Writer loop
        let alive_w = alive.clone();
        let pending_w = pending.clone();
        tokio::spawn(async move {
            while let Some(frame) = rx.recv().await {
                match frame.encode() {
                    Ok(buf) => {
                        if let Err(e) = writer.write_all(&buf).await {
                            warn!("ipc writer closed: {}", e);
                            break;
                        }
                    }
                    Err(e) => {
                        error!("ipc encode error: {}", e);
                    }
                }
            }
            alive_w.store(false, Ordering::SeqCst);
            fail_all_pending(&pending_w);
        });

        // Reader loop
        let alive_r = alive.clone();
        let pending_r = pending.clone();
        let tx_r = tx.clone();
        tokio::spawn(async move {
            loop {
                match Frame::read_from(&mut reader).await {
                    Ok(frame) => {
                        match frame.kind {
                            FrameKind::RpcResp | FrameKind::RpcErr | FrameKind::HttpProxyResp => {
                                if let Some((_, wait_tx)) = pending_r.remove(&frame.stream_id) {
                                    let _ = wait_tx.send(Ok(frame));
                                }
                            }
                            FrameKind::RpcReq => {
                                let req_id = frame.stream_id;
                                let h = handler.clone();
                                let out = tx_r.clone();
                                tokio::spawn(async move {
                                    let resp_frame = match serde_json::from_slice::<RpcRequest>(&frame.payload) {
                                        Ok(req) => match h.handle_rpc(&req.method, req.params).await {
                                            Ok(val) => match serde_json::to_vec(&val) {
                                                Ok(bytes) => Frame {
                                                    kind: FrameKind::RpcResp,
                                                    stream_id: req_id,
                                                    flags: 0,
                                                    payload: Bytes::from(bytes),
                                                },
                                                Err(e) => make_err_frame(req_id, -32603, e.to_string()),
                                            },
                                            Err((code, msg)) => make_err_frame(req_id, code, msg),
                                        },
                                        Err(e) => make_err_frame(req_id, -32700, format!("bad rpc json: {}", e)),
                                    };
                                    let _ = out.send(resp_frame).await;
                                });
                            }
                            FrameKind::DataTunnel => {
                                handler.handle_tunnel_frame(frame.stream_id, frame.flags, frame.payload);
                            }
                            FrameKind::DataTerminal => {
                                match decode_terminal_payload(&frame.payload) {
                                    Ok((tid, data)) => handler.handle_terminal_frame(tid, frame.flags, data),
                                    Err(e) => warn!("bad terminal frame: {}", e),
                                }
                            }
                            FrameKind::Ping => {
                                let _ = tx_r
                                    .send(Frame {
                                        kind: FrameKind::Pong,
                                        stream_id: frame.stream_id,
                                        flags: 0,
                                        payload: Bytes::new(),
                                    })
                                    .await;
                            }
                            FrameKind::Pong => {
                                if let Some((_, wait_tx)) = pending_r.remove(&frame.stream_id) {
                                    let _ = wait_tx.send(Ok(frame));
                                }
                            }
                            FrameKind::HttpProxyReq => {
                                debug!("unexpected HttpProxyReq on Rust Core side");
                            }
                        }
                    }
                    Err(e) => {
                        warn!("ipc reader ended: {}", e);
                        break;
                    }
                }
            }
            alive_r.store(false, Ordering::SeqCst);
            fail_all_pending(&pending_r);
        });

        session
    }

    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::SeqCst)
    }

    pub async fn ping(&self) -> Result<(), IpcError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.pending.insert(id, tx);
        self.tx
            .send(Frame {
                kind: FrameKind::Ping,
                stream_id: id,
                flags: 0,
                payload: Bytes::new(),
            })
            .await
            .map_err(|_| IpcError::Closed)?;
        let _ = tokio::time::timeout(Duration::from_secs(5), rx)
            .await
            .map_err(|_| {
                self.pending.remove(&id);
                IpcError::Timeout
            })?
            .map_err(|_| IpcError::Closed)??;
        Ok(())
    }

    pub async fn call_raw(
        &self,
        method: &str,
        params: Value,
        timeout: Option<Duration>,
    ) -> Result<Value, IpcError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let req = RpcRequest {
            method: method.to_string(),
            params,
        };
        let payload = Bytes::from(serde_json::to_vec(&req)?);
        let (tx, rx) = oneshot::channel();
        self.pending.insert(id, tx);

        if self
            .tx
            .send(Frame {
                kind: FrameKind::RpcReq,
                stream_id: id,
                flags: 0,
                payload,
            })
            .await
            .is_err()
        {
            self.pending.remove(&id);
            return Err(IpcError::Closed);
        }

        let wait_dur = timeout.unwrap_or(self.default_timeout);
        let frame = tokio::time::timeout(wait_dur, rx)
            .await
            .map_err(|_| {
                self.pending.remove(&id);
                IpcError::Timeout
            })?
            .map_err(|_| IpcError::Closed)??;

        match frame.kind {
            FrameKind::RpcResp => Ok(serde_json::from_slice(&frame.payload)?),
            FrameKind::RpcErr => {
                let err: RpcErrorPayload = serde_json::from_slice(&frame.payload)?;
                Err(IpcError::Remote {
                    code: err.code,
                    message: err.message,
                })
            }
            other => Err(IpcError::InvalidPayload(format!(
                "unexpected response frame: {:?}",
                other
            ))),
        }
    }

    pub async fn call<P: Serialize, R: DeserializeOwned>(
        &self,
        method: &str,
        params: &P,
    ) -> Result<R, IpcError> {
        let val = self.call_raw(method, serde_json::to_value(params)?, None).await?;
        Ok(serde_json::from_value(val)?)
    }

    pub async fn proxy_http(&self, req: HttpProxyRequest) -> Result<HttpProxyResponse, IpcError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let payload = encode_http_proxy_req(&req)?;
        let (tx, rx) = oneshot::channel();
        self.pending.insert(id, tx);

        if self
            .tx
            .send(Frame {
                kind: FrameKind::HttpProxyReq,
                stream_id: id,
                flags: 0,
                payload,
            })
            .await
            .is_err()
        {
            self.pending.remove(&id);
            return Err(IpcError::Closed);
        }

        let frame = tokio::time::timeout(Duration::from_secs(60), rx)
            .await
            .map_err(|_| {
                self.pending.remove(&id);
                IpcError::Timeout
            })?
            .map_err(|_| IpcError::Closed)??;

        match frame.kind {
            FrameKind::HttpProxyResp => decode_http_proxy_resp(&frame.payload),
            FrameKind::RpcErr => {
                let err: RpcErrorPayload = serde_json::from_slice(&frame.payload)?;
                Err(IpcError::Remote {
                    code: err.code,
                    message: err.message,
                })
            }
            other => Err(IpcError::InvalidPayload(format!(
                "unexpected http proxy frame: {:?}",
                other
            ))),
        }
    }

    pub async fn send_tunnel_frame(
        &self,
        channel_id: u32,
        op: u32,
        payload: Bytes,
    ) -> Result<(), IpcError> {
        self.tx
            .send(Frame {
                kind: FrameKind::DataTunnel,
                stream_id: channel_id,
                flags: op,
                payload,
            })
            .await
            .map_err(|_| IpcError::Closed)
    }

    pub async fn send_terminal_frame(
        &self,
        terminal_id: &str,
        op: u32,
        data: &[u8],
    ) -> Result<(), IpcError> {
        let payload = encode_terminal_payload(terminal_id, data)?;
        self.tx
            .send(Frame {
                kind: FrameKind::DataTerminal,
                stream_id: 0,
                flags: op,
                payload,
            })
            .await
            .map_err(|_| IpcError::Closed)
    }
}

fn make_err_frame(stream_id: u32, code: i32, message: String) -> Frame {
    let payload = serde_json::to_vec(&RpcErrorPayload { code, message })
        .unwrap_or_else(|_| b"{\"code\":-32603,\"message\":\"encode error\"}".to_vec());
    Frame {
        kind: FrameKind::RpcErr,
        stream_id,
        flags: 0,
        payload: Bytes::from(payload),
    }
}

fn fail_all_pending(pending: &DashMap<u32, oneshot::Sender<Result<Frame, IpcError>>>) {
    let keys: Vec<u32> = pending.iter().map(|e| *e.key()).collect();
    for k in keys {
        if let Some((_, tx)) = pending.remove(&k) {
            let _ = tx.send(Err(IpcError::Closed));
        }
    }
}
