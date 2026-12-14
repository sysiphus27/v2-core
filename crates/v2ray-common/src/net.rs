use crate::error::{V2Error, V2Result};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use v2ray_proto::v2ray::core::common::net as proto_net;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum Network {
    Tcp = 2,
    Udp = 3,
    Unix = 4,
}

impl Network {
    pub fn from_proto(n: i32) -> Option<Self> {
        match proto_net::Network::try_from(n).ok()? {
            proto_net::Network::Tcp | proto_net::Network::RawTcp => Some(Self::Tcp),
            proto_net::Network::Udp => Some(Self::Udp),
            proto_net::Network::Unix => Some(Self::Unix),
            proto_net::Network::Unknown => None,
        }
    }

    pub fn to_proto(self) -> i32 {
        match self {
            Self::Tcp => proto_net::Network::Tcp as i32,
            Self::Udp => proto_net::Network::Udp as i32,
            Self::Unix => proto_net::Network::Unix as i32,
        }
    }

    #[inline]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Unix => "unix",
        }
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Address {
    Ip(IpAddr),
    Domain(Arc<str>),
}

impl Address {
    pub fn parse(s: &str) -> Self {
        let trimmed = s.trim();
        let unbracketed = trimmed
            .strip_prefix('[')
            .and_then(|r| r.strip_suffix(']'))
            .unwrap_or(trimmed);
        if let Ok(ip) = unbracketed.parse::<IpAddr>() {
            Self::Ip(ip)
        } else {
            Self::Domain(Arc::from(trimmed))
        }
    }

    #[inline]
    pub fn localhost_v4() -> Self {
        Self::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST))
    }

    #[inline]
    pub fn any_v4() -> Self {
        Self::Ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
    }

    #[inline]
    pub fn as_ip(&self) -> Option<IpAddr> {
        match self {
            Self::Ip(ip) => Some(*ip),
            Self::Domain(_) => None,
        }
    }

    #[inline]
    pub fn as_domain(&self) -> Option<&str> {
        match self {
            Self::Domain(d) => Some(d.as_ref()),
            Self::Ip(_) => None,
        }
    }

    pub fn from_proto(pb: &proto_net::IpOrDomain) -> V2Result<Self> {
        match &pb.address {
            Some(proto_net::ip_or_domain::Address::Ip(bytes)) => match bytes.len() {
                4 => {
                    let arr: [u8; 4] = bytes.as_slice().try_into().unwrap();
                    Ok(Self::Ip(IpAddr::V4(Ipv4Addr::from(arr))))
                }
                16 => {
                    let arr: [u8; 16] = bytes.as_slice().try_into().unwrap();
                    Ok(Self::Ip(IpAddr::V6(Ipv6Addr::from(arr))))
                }
                n => Err(V2Error::config(format!("invalid IP byte length in IpOrDomain: {n}"))),
            },
            Some(proto_net::ip_or_domain::Address::Domain(d)) => {
                Ok(Self::Domain(Arc::from(d.as_str())))
            }
            None => Ok(Self::any_v4()),
        }
    }

    pub fn to_proto(&self) -> proto_net::IpOrDomain {
        let address = match self {
            Self::Ip(IpAddr::V4(v4)) => {
                Some(proto_net::ip_or_domain::Address::Ip(v4.octets().to_vec()))
            }
            Self::Ip(IpAddr::V6(v6)) => {
                Some(proto_net::ip_or_domain::Address::Ip(v6.octets().to_vec()))
            }
            Self::Domain(d) => Some(proto_net::ip_or_domain::Address::Domain(d.to_string())),
        };
        proto_net::IpOrDomain { address }
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(IpAddr::V4(v4)) => write!(f, "{v4}"),
            Self::Ip(IpAddr::V6(v6)) => write!(f, "[{v6}]"),
            Self::Domain(d) => f.write_str(d),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Destination {
    pub network: Network,
    pub address: Address,
    pub port: u16,
}

impl Destination {
    #[inline]
    pub fn new(network: Network, address: Address, port: u16) -> Self {
        Self {
            network,
            address,
            port,
        }
    }

    #[inline]
    pub fn tcp(address: Address, port: u16) -> Self {
        Self::new(Network::Tcp, address, port)
    }

    #[inline]
    pub fn udp(address: Address, port: u16) -> Self {
        Self::new(Network::Udp, address, port)
    }

    #[inline]
    pub fn from_socket_addr(network: Network, addr: SocketAddr) -> Self {
        Self::new(network, Address::Ip(addr.ip()), addr.port())
    }

    #[inline]
    pub fn to_socket_addr(&self) -> Option<SocketAddr> {
        self.address.as_ip().map(|ip| SocketAddr::new(ip, self.port))
    }

    pub fn host_port_string(&self) -> String {
        format!("{}:{}", self.address, self.port)
    }

    pub fn from_proto(pb: &proto_net::Endpoint) -> V2Result<Self> {
        let network = Network::from_proto(pb.network).unwrap_or(Network::Tcp);
        let address = match &pb.address {
            Some(a) => Address::from_proto(a)?,
            None => Address::any_v4(),
        };
        let port = u16::try_from(pb.port).map_err(|_| V2Error::config("port out of u16 range"))?;
        Ok(Self {
            network,
            address,
            port,
        })
    }

    pub fn to_proto(&self) -> proto_net::Endpoint {
        proto_net::Endpoint {
            network: self.network.to_proto(),
            address: Some(self.address.to_proto()),
            port: u32::from(self.port),
        }
    }
}

impl fmt::Display for Destination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}:{}", self.network, self.address, self.port)
    }
}

// ============================================================================
// Wire Address Codecs: Port-then-Address (VMess/VLESS/Mux) & Address-then-Port (SOCKS5/Trojan/SS/PacketAddr)
// ============================================================================

use std::io;
use tokio::io::{AsyncRead, AsyncReadExt};

/// Customizable address family discriminator bytes mirroring Go `common/protocol/address.go`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddrFamilyBytes {
    pub ipv4: u8,
    pub domain: Option<u8>,
    pub ipv6: u8,
}

impl AddrFamilyBytes {
    /// VMess / VLESS / Mux.Cool address family discriminators (`1 = IPv4, 2 = Domain, 3 = IPv6`).
    pub const VMESS_VLESS_MUX: Self = Self {
        ipv4: 0x01,
        domain: Some(0x02),
        ipv6: 0x03,
    };

    /// SOCKS5 / Trojan / Shadowsocks / Shadowsocks-2022 discriminators (`1 = IPv4, 3 = Domain, 4 = IPv6`).
    pub const SOCKS5: Self = Self {
        ipv4: 0x01,
        domain: Some(0x03),
        ipv6: 0x04,
    };

    /// V2Ray PacketAddr (`sp./st.packet-addr.v2fly.arpa`) discriminators (`1 = IPv4, 2 = IPv6`, no domain).
    pub const PACKET_ADDR: Self = Self {
        ipv4: 0x01,
        domain: None,
        ipv6: 0x02,
    };
}

impl Default for AddrFamilyBytes {
    fn default() -> Self {
        Self::VMESS_VLESS_MUX
    }
}

#[inline]
fn maybe_ip_prefix(b: u8) -> bool {
    b == b'[' || b.is_ascii_digit()
}

#[inline]
fn is_valid_wire_domain(d: &str) -> bool {
    !d.is_empty()
        && d.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'.' || c == b'_')
}

fn parse_decoded_domain_bytes(raw: &[u8]) -> V2Result<Address> {
    if raw.is_empty() {
        return Err(V2Error::protocol("empty domain name in wire address"));
    }
    let s = std::str::from_utf8(raw)
        .map_err(|_| V2Error::protocol("non-UTF8 domain name in wire address"))?;
    if maybe_ip_prefix(raw[0]) {
        let parsed = Address::parse(s);
        if parsed.as_ip().is_some() {
            return Ok(parsed);
        }
    }
    if !is_valid_wire_domain(s) {
        return Err(V2Error::protocol(format!("invalid wire domain name: {s}")));
    }
    Ok(Address::Domain(Arc::from(s)))
}

fn encode_addr_only(out: &mut Vec<u8>, addr: &Address, families: AddrFamilyBytes) -> V2Result<()> {
    match addr {
        Address::Ip(IpAddr::V4(v4)) => {
            out.push(families.ipv4);
            out.extend_from_slice(&v4.octets());
        }
        Address::Ip(IpAddr::V6(v6)) => {
            out.push(families.ipv6);
            out.extend_from_slice(&v6.octets());
        }
        Address::Domain(d) => {
            let Some(domain_tag) = families.domain else {
                return Err(V2Error::protocol("domain address is not supported by this codec"));
            };
            if d.is_empty() || d.len() > 255 {
                return Err(V2Error::protocol(format!(
                    "invalid wire domain length {} (must be 1..=255)",
                    d.len()
                )));
            }
            out.push(domain_tag);
            out.push(d.len() as u8);
            out.extend_from_slice(d.as_bytes());
        }
    }
    Ok(())
}

fn decode_addr_only(
    input: &[u8],
    families: AddrFamilyBytes,
    mask_atyp_low_nibble: bool,
) -> V2Result<(Address, usize)> {
    if input.is_empty() {
        return Err(V2Error::Io(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "unexpected EOF reading address type",
        )));
    }
    let raw_atyp = input[0];
    let atyp = if mask_atyp_low_nibble {
        raw_atyp & 0x0F
    } else {
        raw_atyp
    };

    if atyp == families.ipv4 {
        if input.len() < 1 + 4 {
            return Err(V2Error::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF reading IPv4 address",
            )));
        }
        let octets: [u8; 4] = input[1..5].try_into().unwrap();
        Ok((Address::Ip(IpAddr::V4(Ipv4Addr::from(octets))), 5))
    } else if atyp == families.ipv6 {
        if input.len() < 1 + 16 {
            return Err(V2Error::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF reading IPv6 address",
            )));
        }
        let octets: [u8; 16] = input[1..17].try_into().unwrap();
        Ok((Address::Ip(IpAddr::V6(Ipv6Addr::from(octets))), 17))
    } else if families.domain == Some(atyp) {
        if input.len() < 2 {
            return Err(V2Error::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF reading domain length",
            )));
        }
        let dlen = input[1] as usize;
        if input.len() < 2 + dlen {
            return Err(V2Error::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF reading domain bytes",
            )));
        }
        let addr = parse_decoded_domain_bytes(&input[2..2 + dlen])?;
        Ok((addr, 2 + dlen))
    } else {
        Err(V2Error::protocol(format!("unknown wire address type: 0x{atyp:02x}")))
    }
}

async fn read_addr_only_async<R: AsyncRead + Unpin>(
    reader: &mut R,
    families: AddrFamilyBytes,
    mask_atyp_low_nibble: bool,
) -> V2Result<Address> {
    let raw_atyp = reader.read_u8().await?;
    let atyp = if mask_atyp_low_nibble {
        raw_atyp & 0x0F
    } else {
        raw_atyp
    };

    if atyp == families.ipv4 {
        let mut octets = [0u8; 4];
        reader.read_exact(&mut octets).await?;
        Ok(Address::Ip(IpAddr::V4(Ipv4Addr::from(octets))))
    } else if atyp == families.ipv6 {
        let mut octets = [0u8; 16];
        reader.read_exact(&mut octets).await?;
        Ok(Address::Ip(IpAddr::V6(Ipv6Addr::from(octets))))
    } else if families.domain == Some(atyp) {
        let dlen = reader.read_u8().await? as usize;
        let mut buf = vec![0u8; dlen];
        reader.read_exact(&mut buf).await?;
        parse_decoded_domain_bytes(&buf)
    } else {
        Err(V2Error::protocol(format!("unknown wire address type: 0x{atyp:02x}")))
    }
}

/// Encodes **Port-then-Address** (`[2B port BE][1B atyp][addr]`), used by VMess, VLESS, and Mux.Cool.
pub fn encode_port_then_addr(
    out: &mut Vec<u8>,
    addr: &Address,
    port: u16,
    families: AddrFamilyBytes,
) -> V2Result<()> {
    out.extend_from_slice(&port.to_be_bytes());
    encode_addr_only(out, addr, families)
}

/// Decodes **Port-then-Address** (`[2B port BE][1B atyp][addr]`), returning `(address, port, bytes_consumed)`.
pub fn decode_port_then_addr(
    input: &[u8],
    families: AddrFamilyBytes,
) -> V2Result<(Address, u16, usize)> {
    if input.len() < 3 {
        return Err(V2Error::Io(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "unexpected EOF reading port-then-address header",
        )));
    }
    let port = u16::from_be_bytes([input[0], input[1]]);
    let (addr, addr_consumed) = decode_addr_only(&input[2..], families, false)?;
    Ok((addr, port, 2 + addr_consumed))
}

/// Asynchronously reads **Port-then-Address** from an `AsyncRead` stream.
pub async fn read_port_then_addr<R: AsyncRead + Unpin>(
    reader: &mut R,
    families: AddrFamilyBytes,
) -> V2Result<(Address, u16)> {
    let port = reader.read_u16().await?;
    let addr = read_addr_only_async(reader, families, false).await?;
    Ok((addr, port))
}

/// Encodes customizable **Address-then-Port** (`[1B atyp][addr][2B port BE]`).
pub fn encode_addr_then_port(
    out: &mut Vec<u8>,
    addr: &Address,
    port: u16,
    families: AddrFamilyBytes,
) -> V2Result<()> {
    encode_addr_only(out, addr, families)?;
    out.extend_from_slice(&port.to_be_bytes());
    Ok(())
}

/// Decodes customizable **Address-then-Port** (`[1B atyp][addr][2B port BE]`), returning `(address, port, bytes_consumed)`.
pub fn decode_addr_then_port(
    input: &[u8],
    families: AddrFamilyBytes,
    mask_atyp_low_nibble: bool,
) -> V2Result<(Address, u16, usize)> {
    let (addr, addr_len) = decode_addr_only(input, families, mask_atyp_low_nibble)?;
    if input.len() < addr_len + 2 {
        return Err(V2Error::Io(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "unexpected EOF reading trailing port",
        )));
    }
    let port = u16::from_be_bytes([input[addr_len], input[addr_len + 1]]);
    Ok((addr, port, addr_len + 2))
}

/// Asynchronously reads customizable **Address-then-Port** from an `AsyncRead` stream.
pub async fn read_addr_then_port<R: AsyncRead + Unpin>(
    reader: &mut R,
    families: AddrFamilyBytes,
    mask_atyp_low_nibble: bool,
) -> V2Result<(Address, u16)> {
    let addr = read_addr_only_async(reader, families, mask_atyp_low_nibble).await?;
    let port = reader.read_u16().await?;
    Ok((addr, port))
}

/// Encodes SOCKS5 **Address-then-Port** (`1=IPv4, 3=Domain(1B len), 4=IPv6`, `[atyp][addr][2B port BE]`),
/// used by SOCKS5, Trojan, Shadowsocks, and Shadowsocks-2022.
#[inline]
pub fn encode_socks5_addr_port(out: &mut Vec<u8>, addr: &Address, port: u16) -> V2Result<()> {
    encode_addr_then_port(out, addr, port, AddrFamilyBytes::SOCKS5)
}

/// Decodes SOCKS5 **Address-then-Port** (`1=IPv4, 3=Domain(1B len), 4=IPv6`), with optional
/// `mask_atyp_low_nibble` (`atyp & 0x0F`) for classic Shadowsocks OTA/flag masking.
#[inline]
pub fn decode_socks5_addr_port(
    input: &[u8],
    mask_atyp_low_nibble: bool,
) -> V2Result<(Address, u16, usize)> {
    decode_addr_then_port(input, AddrFamilyBytes::SOCKS5, mask_atyp_low_nibble)
}

/// Asynchronously reads SOCKS5 **Address-then-Port** from an `AsyncRead` stream.
#[inline]
pub async fn read_socks5_addr_port<R: AsyncRead + Unpin>(
    reader: &mut R,
    mask_atyp_low_nibble: bool,
) -> V2Result<(Address, u16)> {
    read_addr_then_port(reader, AddrFamilyBytes::SOCKS5, mask_atyp_low_nibble).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_then_addr_roundtrip_all_families() {
        let cases = [
            (Address::Ip("8.8.8.8".parse().unwrap()), 53u16),
            (Address::Domain("v2fly.org".into()), 443u16),
            (Address::Ip("2001:4860:4860::8888".parse().unwrap()), 853u16),
        ];
        for (addr, port) in cases {
            let mut wire = Vec::new();
            encode_port_then_addr(&mut wire, &addr, port, AddrFamilyBytes::VMESS_VLESS_MUX)
                .unwrap();
            // Verify port is big-endian in first 2 bytes
            assert_eq!(&wire[..2], &port.to_be_bytes());
            wire.extend_from_slice(b"trailing");
            let (dec_addr, dec_port, used) =
                decode_port_then_addr(&wire, AddrFamilyBytes::VMESS_VLESS_MUX).unwrap();
            assert_eq!(dec_addr, addr);
            assert_eq!(dec_port, port);
            assert_eq!(&wire[used..], b"trailing");
        }
    }

    #[test]
    fn socks5_addr_port_roundtrip_and_shadowsocks_nibble_mask() {
        let addr = Address::Domain("example.com".into());
        let mut wire = Vec::new();
        encode_socks5_addr_port(&mut wire, &addr, 8080).unwrap();
        assert_eq!(wire[0], 0x03);

        let (dec_addr, dec_port, used) = decode_socks5_addr_port(&wire, false).unwrap();
        assert_eq!(dec_addr, addr);
        assert_eq!(dec_port, 8080);
        assert_eq!(used, wire.len());

        // Set high nibble flag (e.g. classic Shadowsocks 0x10 OTA bit -> 0x13)
        wire[0] |= 0x10;
        assert!(decode_socks5_addr_port(&wire, false).is_err());
        let (masked_addr, masked_port, _) = decode_socks5_addr_port(&wire, true).unwrap();
        assert_eq!(masked_addr, addr);
        assert_eq!(masked_port, 8080);
    }

    #[test]
    fn ip_literal_inside_domain_field_normalizes_to_ip_and_bad_domain_rejected() {
        // Go `address.go:211-216` normalizes IP string encoded as Domain into IP Address
        let mut wire = vec![0x03, 9];
        wire.extend_from_slice(b"127.0.0.1");
        wire.extend_from_slice(&80u16.to_be_bytes());
        let (addr, port, _) = decode_socks5_addr_port(&wire, false).unwrap();
        assert_eq!(addr, Address::localhost_v4());
        assert_eq!(port, 80);

        // Empty 0-length domain safely errors instead of panicking
        let empty_dom = [0x03, 0x00, 0x00, 0x50];
        assert!(decode_socks5_addr_port(&empty_dom, false).is_err());

        // Invalid domain character (space / slash) rejected
        let mut bad_dom = vec![0x03, 7];
        bad_dom.extend_from_slice(b"bad/dom");
        bad_dom.extend_from_slice(&80u16.to_be_bytes());
        assert!(decode_socks5_addr_port(&bad_dom, false).is_err());
    }
}

