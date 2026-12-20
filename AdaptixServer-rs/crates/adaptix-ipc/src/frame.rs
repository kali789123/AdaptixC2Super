use bytes::{BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const FRAME_MAGIC: [u8; 2] = *b"AX";
pub const FRAME_VERSION: u8 = 1;
pub const FRAME_HEADER_LEN: usize = 16;
pub const MAX_FRAME_PAYLOAD: usize = 64 * 1024 * 1024; // 64 MiB

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameKind {
    RpcReq = 0x01,
    RpcResp = 0x02,
    RpcErr = 0x03,
    DataTunnel = 0x10,
    DataTerminal = 0x11,
    HttpProxyReq = 0x12,
    HttpProxyResp = 0x13,
    Ping = 0x20,
    Pong = 0x21,
}

impl FrameKind {
    pub fn from_u8(v: u8) -> Result<Self, IpcError> {
        match v {
            0x01 => Ok(Self::RpcReq),
            0x02 => Ok(Self::RpcResp),
            0x03 => Ok(Self::RpcErr),
            0x10 => Ok(Self::DataTunnel),
            0x11 => Ok(Self::DataTerminal),
            0x12 => Ok(Self::HttpProxyReq),
            0x13 => Ok(Self::HttpProxyResp),
            0x20 => Ok(Self::Ping),
            0x21 => Ok(Self::Pong),
            other => Err(IpcError::InvalidFrameKind(other)),
        }
    }
}

pub const STREAM_OP_DATA: u32 = 1;
pub const STREAM_OP_PAUSE: u32 = 2;
pub const STREAM_OP_RESUME: u32 = 3;
pub const STREAM_OP_CLOSE: u32 = 4;
pub const STREAM_OP_HALT: u32 = 5;

#[derive(Debug, Clone)]
pub struct Frame {
    pub kind: FrameKind,
    pub stream_id: u32,
    pub flags: u32,
    pub payload: Bytes,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcRequest {
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcErrorPayload {
    pub code: i32,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpProxyRequestMeta {
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub query: String,
    #[serde(default)]
    pub headers: HashMap<String, Vec<String>>,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub public: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpProxyResponseMeta {
    pub status: u16,
    #[serde(default)]
    pub headers: HashMap<String, Vec<String>>,
}

#[derive(Debug, Clone)]
pub struct HttpProxyRequest {
    pub meta: HttpProxyRequestMeta,
    pub body: Bytes,
}

#[derive(Debug, Clone)]
pub struct HttpProxyResponse {
    pub meta: HttpProxyResponseMeta,
    pub body: Bytes,
}

#[derive(Debug, Error)]
pub enum IpcError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid frame magic")]
    InvalidMagic,
    #[error("unsupported frame version: {0}")]
    UnsupportedVersion(u8),
    #[error("invalid frame kind: {0}")]
    InvalidFrameKind(u8),
    #[error("frame payload too large: {0} bytes")]
    PayloadTooLarge(usize),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("rpc error ({code}): {message}")]
    Remote { code: i32, message: String },
    #[error("ipc connection closed")]
    Closed,
    #[error("rpc timeout waiting for response")]
    Timeout,
    #[error("invalid binary payload: {0}")]
    InvalidPayload(String),
}

impl Frame {
    pub fn encode(&self) -> Result<Bytes, IpcError> {
        if self.payload.len() > MAX_FRAME_PAYLOAD {
            return Err(IpcError::PayloadTooLarge(self.payload.len()));
        }
        let mut buf = BytesMut::with_capacity(FRAME_HEADER_LEN + self.payload.len());
        buf.put_slice(&FRAME_MAGIC);
        buf.put_u8(FRAME_VERSION);
        buf.put_u8(self.kind as u8);
        buf.put_u32(self.stream_id);
        buf.put_u32(self.flags);
        buf.put_u32(self.payload.len() as u32);
        buf.put_slice(&self.payload);
        Ok(buf.freeze())
    }

    pub async fn read_from<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self, IpcError> {
        let mut hdr = [0u8; FRAME_HEADER_LEN];
        reader.read_exact(&mut hdr).await?;
        if hdr[0..2] != FRAME_MAGIC {
            return Err(IpcError::InvalidMagic);
        }
        if hdr[2] != FRAME_VERSION {
            return Err(IpcError::UnsupportedVersion(hdr[2]));
        }
        let kind = FrameKind::from_u8(hdr[3])?;
        let stream_id = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
        let flags = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
        let len = u32::from_be_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]) as usize;
        if len > MAX_FRAME_PAYLOAD {
            return Err(IpcError::PayloadTooLarge(len));
        }
        let mut payload = vec![0u8; len];
        if len > 0 {
            reader.read_exact(&mut payload).await?;
        }
        Ok(Self {
            kind,
            stream_id,
            flags,
            payload: Bytes::from(payload),
        })
    }

    pub async fn write_to<W: AsyncWrite + Unpin>(&self, writer: &mut W) -> Result<(), IpcError> {
        let encoded = self.encode()?;
        writer.write_all(&encoded).await?;
        writer.flush().await?;
        Ok(())
    }
}

/// Encode binary terminal frame payload: [id_len: u16 BE][terminal_id][raw data]
pub fn encode_terminal_payload(terminal_id: &str, data: &[u8]) -> Result<Bytes, IpcError> {
    let id_bytes = terminal_id.as_bytes();
    if id_bytes.len() > u16::MAX as usize {
        return Err(IpcError::InvalidPayload("terminal_id too long".into()));
    }
    let mut buf = BytesMut::with_capacity(2 + id_bytes.len() + data.len());
    buf.put_u16(id_bytes.len() as u16);
    buf.put_slice(id_bytes);
    buf.put_slice(data);
    Ok(buf.freeze())
}

pub fn decode_terminal_payload(payload: &Bytes) -> Result<(String, Bytes), IpcError> {
    if payload.len() < 2 {
        return Err(IpcError::InvalidPayload("truncated terminal frame".into()));
    }
    let id_len = u16::from_be_bytes([payload[0], payload[1]]) as usize;
    if payload.len() < 2 + id_len {
        return Err(IpcError::InvalidPayload("truncated terminal id".into()));
    }
    let id = String::from_utf8(payload[2..2 + id_len].to_vec())
        .map_err(|e| IpcError::InvalidPayload(e.to_string()))?;
    let data = payload.slice(2 + id_len..);
    Ok((id, data))
}

pub fn encode_http_proxy_req(req: &HttpProxyRequest) -> Result<Bytes, IpcError> {
    let meta_bytes = serde_json::to_vec(&req.meta)?;
    let mut buf = BytesMut::with_capacity(4 + meta_bytes.len() + req.body.len());
    buf.put_u32(meta_bytes.len() as u32);
    buf.put_slice(&meta_bytes);
    buf.put_slice(&req.body);
    Ok(buf.freeze())
}

pub fn decode_http_proxy_resp(payload: &Bytes) -> Result<HttpProxyResponse, IpcError> {
    if payload.len() < 4 {
        return Err(IpcError::InvalidPayload("truncated http proxy resp".into()));
    }
    let meta_len = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
    if payload.len() < 4 + meta_len {
        return Err(IpcError::InvalidPayload("truncated http proxy meta".into()));
    }
    let meta: HttpProxyResponseMeta = serde_json::from_slice(&payload[4..4 + meta_len])?;
    let body = payload.slice(4 + meta_len..);
    Ok(HttpProxyResponse { meta, body })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn frame_roundtrip() {
        let f = Frame {
            kind: FrameKind::DataTunnel,
            stream_id: 42,
            flags: STREAM_OP_DATA,
            payload: Bytes::from_static(b"hello tunnel"),
        };
        let encoded = f.encode().unwrap();
        let mut cursor = std::io::Cursor::new(encoded);
        let decoded = Frame::read_from(&mut cursor).await.unwrap();
        assert_eq!(decoded.kind, FrameKind::DataTunnel);
        assert_eq!(decoded.stream_id, 42);
        assert_eq!(decoded.flags, STREAM_OP_DATA);
        assert_eq!(decoded.payload, Bytes::from_static(b"hello tunnel"));
    }

    #[test]
    fn terminal_payload_roundtrip() {
        let p = encode_terminal_payload("term-01", b"whoami\n").unwrap();
        let (id, data) = decode_terminal_payload(&p).unwrap();
        assert_eq!(id, "term-01");
        assert_eq!(&data[..], b"whoami\n");
    }
}
