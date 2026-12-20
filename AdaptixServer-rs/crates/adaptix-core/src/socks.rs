use adaptix_protocol::{
    ADDRESS_TYPE_DOMAIN, ADDRESS_TYPE_IPV4, ADDRESS_TYPE_IPV6, SOCKS5_COMMAND_NOT_SUPPORTED,
    TUNNEL_TYPE_SOCKS4, TUNNEL_TYPE_SOCKS5,
};
use std::net::{Ipv4Addr, Ipv6Addr};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[derive(Debug, Clone)]
pub struct SocksHandshake {
    pub socks_type: i32,
    pub is_udp: bool,
    pub address_type: i32,
    pub address: String,
    pub port: u16,
}

pub fn detect_addr_type(addr: &str) -> i32 {
    if let Ok(ip) = addr.parse::<std::net::IpAddr>() {
        match ip {
            std::net::IpAddr::V4(_) => ADDRESS_TYPE_IPV4,
            std::net::IpAddr::V6(_) => ADDRESS_TYPE_IPV6,
        }
    } else {
        ADDRESS_TYPE_DOMAIN
    }
}

pub fn socks4_reply_bytes(success: bool) -> &'static [u8] {
    if success {
        &[0x00, 0x5a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
    } else {
        &[0x00, 0x5b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
    }
}

pub fn socks5_reply_bytes(rep: u8) -> [u8; 10] {
    [0x05, rep, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
}

pub async fn handshake_socks4<S>(stream: &mut S) -> Result<SocksHandshake, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut hdr = [0u8; 8];
    if stream.read_exact(&mut hdr).await.is_err() || hdr[0] != 0x04 || hdr[1] != 0x01 {
        let _ = stream.write_all(socks4_reply_bytes(false)).await;
        return Err("invalid socks4 header".into());
    }
    let port = u16::from_be_bytes([hdr[2], hdr[3]]);
    let ip = Ipv4Addr::new(hdr[4], hdr[5], hdr[6], hdr[7]);

    // Drain null-terminated USERID
    let mut b = [0u8; 1];
    for _ in 0..256 {
        if stream.read_exact(&mut b).await.is_err() {
            break;
        }
        if b[0] == 0 {
            break;
        }
    }

    // SOCKS4a domain support (0.0.0.x where x != 0)
    let (addr_type, address) = if hdr[4] == 0 && hdr[5] == 0 && hdr[6] == 0 && hdr[7] != 0 {
        let mut dom = Vec::new();
        for _ in 0..256 {
            if stream.read_exact(&mut b).await.is_err() || b[0] == 0 {
                break;
            }
            dom.push(b[0]);
        }
        (
            ADDRESS_TYPE_DOMAIN,
            String::from_utf8_lossy(&dom).into_owned(),
        )
    } else {
        (ADDRESS_TYPE_IPV4, ip.to_string())
    };

    Ok(SocksHandshake {
        socks_type: TUNNEL_TYPE_SOCKS4,
        is_udp: false,
        address_type: addr_type,
        address,
        port,
    })
}

pub async fn handshake_socks5<S>(
    stream: &mut S,
    require_auth: bool,
    expected_user: &str,
    expected_pass: &str,
) -> Result<SocksHandshake, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut ver_nm = [0u8; 2];
    if stream.read_exact(&mut ver_nm).await.is_err() || ver_nm[0] != 0x05 {
        let _ = stream.write_all(&[0x05, 0xff]).await;
        return Err("invalid socks5 version".into());
    }
    let mut methods = vec![0u8; ver_nm[1] as usize];
    if stream.read_exact(&mut methods).await.is_err() {
        let _ = stream.write_all(&[0x05, 0xff]).await;
        return Err("truncated socks5 methods".into());
    }

    if require_auth {
        if !methods.contains(&0x02) {
            let _ = stream.write_all(&[0x05, 0xff]).await;
            return Err("no supported auth method".into());
        }
        stream
            .write_all(&[0x05, 0x02])
            .await
            .map_err(|e| e.to_string())?;
        let mut auth_hdr = [0u8; 2];
        if stream.read_exact(&mut auth_hdr).await.is_err() || auth_hdr[0] != 0x01 {
            let _ = stream.write_all(&[0x01, 0x01]).await;
            return Err("invalid auth subnegotiation".into());
        }
        let mut ubuf = vec![0u8; auth_hdr[1] as usize];
        if stream.read_exact(&mut ubuf).await.is_err() {
            let _ = stream.write_all(&[0x01, 0x01]).await;
            return Err("auth username read failed".into());
        }
        let mut plen = [0u8; 1];
        if stream.read_exact(&mut plen).await.is_err() {
            let _ = stream.write_all(&[0x01, 0x01]).await;
            return Err("auth passlen read failed".into());
        }
        let mut pbuf = vec![0u8; plen[0] as usize];
        if stream.read_exact(&mut pbuf).await.is_err() {
            let _ = stream.write_all(&[0x01, 0x01]).await;
            return Err("auth pass read failed".into());
        }
        if ubuf != expected_user.as_bytes() || pbuf != expected_pass.as_bytes() {
            let _ = stream.write_all(&[0x01, 0x01]).await;
            return Err("authentication failed".into());
        }
        stream
            .write_all(&[0x01, 0x00])
            .await
            .map_err(|e| e.to_string())?;
    } else {
        if !methods.contains(&0x00) {
            let _ = stream.write_all(&[0x05, 0xff]).await;
            return Err("no no-auth method".into());
        }
        stream
            .write_all(&[0x05, 0x00])
            .await
            .map_err(|e| e.to_string())?;
    }

    let mut req = [0u8; 4];
    if stream.read_exact(&mut req).await.is_err() || req[0] != 0x05 || (req[1] != 0x01 && req[1] != 0x03) {
        let _ = stream
            .write_all(&socks5_reply_bytes(SOCKS5_COMMAND_NOT_SUPPORTED))
            .await;
        return Err("unsupported socks5 command".into());
    }
    let is_udp = req[1] == 0x03;

    let (address_type, address) = match req[3] {
        0x01 => {
            let mut b = [0u8; 4];
            if stream.read_exact(&mut b).await.is_err() {
                let _ = stream
                    .write_all(&socks5_reply_bytes(SOCKS5_COMMAND_NOT_SUPPORTED))
                    .await;
                return Err("truncated ipv4".into());
            }
            (ADDRESS_TYPE_IPV4, Ipv4Addr::from(b).to_string())
        }
        0x03 => {
            let mut len = [0u8; 1];
            if stream.read_exact(&mut len).await.is_err() {
                let _ = stream
                    .write_all(&socks5_reply_bytes(SOCKS5_COMMAND_NOT_SUPPORTED))
                    .await;
                return Err("truncated domain len".into());
            }
            let mut dom = vec![0u8; len[0] as usize];
            if stream.read_exact(&mut dom).await.is_err() {
                let _ = stream
                    .write_all(&socks5_reply_bytes(SOCKS5_COMMAND_NOT_SUPPORTED))
                    .await;
                return Err("truncated domain".into());
            }
            (
                ADDRESS_TYPE_DOMAIN,
                String::from_utf8_lossy(&dom).into_owned(),
            )
        }
        0x04 => {
            let mut b = [0u8; 16];
            if stream.read_exact(&mut b).await.is_err() {
                let _ = stream
                    .write_all(&socks5_reply_bytes(SOCKS5_COMMAND_NOT_SUPPORTED))
                    .await;
                return Err("truncated ipv6".into());
            }
            (ADDRESS_TYPE_IPV6, Ipv6Addr::from(b).to_string())
        }
        _ => {
            let _ = stream
                .write_all(&socks5_reply_bytes(SOCKS5_COMMAND_NOT_SUPPORTED))
                .await;
            return Err("unsupported address type".into());
        }
    };

    let mut pbuf = [0u8; 2];
    if stream.read_exact(&mut pbuf).await.is_err() {
        let _ = stream
            .write_all(&socks5_reply_bytes(SOCKS5_COMMAND_NOT_SUPPORTED))
            .await;
        return Err("truncated port".into());
    }
    let port = u16::from_be_bytes(pbuf);

    Ok(SocksHandshake {
        socks_type: TUNNEL_TYPE_SOCKS5,
        is_udp,
        address_type,
        address,
        port,
    })
}
