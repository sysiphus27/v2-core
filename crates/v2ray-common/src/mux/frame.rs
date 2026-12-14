use crate::buf::{
    multi_buffer_len, multi_buffer_split_size, IoBuffer, MultiBuffer, BUF_SIZE,
};
use crate::error::{V2Error, V2Result};
use crate::net::{
    decode_port_then_addr, encode_port_then_addr, AddrFamilyBytes, Destination, Network,
};
use std::ops::{BitOr, BitOrAssign};
use tokio::io::{AsyncRead, AsyncReadExt};

pub const MAX_META_LEN: usize = 512;
pub const MAX_TCP_CHUNK_SIZE: usize = 8192;
pub const MAX_UDP_CHUNK_SIZE: usize = BUF_SIZE; // 2048 B

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SessionStatus {
    New = 0x01,
    Keep = 0x02,
    End = 0x03,
    KeepAlive = 0x04,
}

impl SessionStatus {
    pub fn from_u8(v: u8) -> V2Result<Self> {
        match v {
            0x01 => Ok(Self::New),
            0x02 => Ok(Self::Keep),
            0x03 => Ok(Self::End),
            0x04 => Ok(Self::KeepAlive),
            other => Err(V2Error::protocol(format!(
                "unknown mux SessionStatus: 0x{other:02x}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
pub struct OptionFlag(pub u8);

impl OptionFlag {
    pub const NONE: Self = Self(0x00);
    pub const DATA: Self = Self(0x01);
    pub const ERROR: Self = Self(0x02);

    #[inline]
    pub const fn has_data(self) -> bool {
        (self.0 & Self::DATA.0) != 0
    }

    #[inline]
    pub const fn has_error(self) -> bool {
        (self.0 & Self::ERROR.0) != 0
    }

    #[inline]
    pub const fn with_data(self) -> Self {
        Self(self.0 | Self::DATA.0)
    }

    #[inline]
    pub const fn with_error(self) -> Self {
        Self(self.0 | Self::ERROR.0)
    }
}

impl BitOr for OptionFlag {
    type Output = Self;
    #[inline]
    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for OptionFlag {
    #[inline]
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TargetNetwork {
    Tcp = 0x01,
    Udp = 0x02,
}

impl TargetNetwork {
    pub fn from_u8(v: u8) -> V2Result<Network> {
        match v {
            0x01 => Ok(Network::Tcp),
            0x02 => Ok(Network::Udp),
            other => Err(V2Error::protocol(format!(
                "unknown mux TargetNetwork: 0x{other:02x}"
            ))),
        }
    }

    pub fn from_network(net: Network) -> V2Result<Self> {
        match net {
            Network::Tcp => Ok(Self::Tcp),
            Network::Udp => Ok(Self::Udp),
            Network::Unix => Err(V2Error::protocol("mux does not support unix domain target")),
        }
    }
}

/// Mux.Cool binary frame metadata (`common/mux/frame.go:FrameMetadata`).
/// Note: `Target` uses **Port (2B BE) BEFORE Address** (`1=IPv4, 2=Domain, 3=IPv6`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameMetadata {
    pub session_id: u16,
    pub status: SessionStatus,
    pub option: OptionFlag,
    pub target: Option<Destination>,
    /// Optional 8-byte XUDP `GlobalID` appended to UDP `SessionStatus::New` metadata.
    pub global_id: Option<[u8; 8]>,
}

impl FrameMetadata {
    pub fn new_subsession(
        session_id: u16,
        target: Destination,
        option: OptionFlag,
        global_id: Option<[u8; 8]>,
    ) -> Self {
        Self {
            session_id,
            status: SessionStatus::New,
            option,
            target: Some(target),
            global_id,
        }
    }

    pub fn keep(session_id: u16, has_data: bool) -> Self {
        Self {
            session_id,
            status: SessionStatus::Keep,
            option: if has_data {
                OptionFlag::DATA
            } else {
                OptionFlag::NONE
            },
            target: None,
            global_id: None,
        }
    }

    pub fn end(session_id: u16, has_error: bool) -> Self {
        Self {
            session_id,
            status: SessionStatus::End,
            option: if has_error {
                OptionFlag::ERROR
            } else {
                OptionFlag::NONE
            },
            target: None,
            global_id: None,
        }
    }

    pub fn keep_alive() -> Self {
        Self {
            session_id: 0,
            status: SessionStatus::KeepAlive,
            option: OptionFlag::NONE,
            target: None,
            global_id: None,
        }
    }

    /// Encodes `[2B meta_len BE][2B session_id BE][1B status][1B option][optional target + global_id]`.
    pub fn encode(&self, out: &mut Vec<u8>) -> V2Result<()> {
        let len_pos = out.len();
        out.extend_from_slice(&[0u8, 0u8]);
        let body_start = out.len();

        out.extend_from_slice(&self.session_id.to_be_bytes());
        out.push(self.status as u8);
        out.push(self.option.0);

        if self.status == SessionStatus::New {
            let target = self.target.as_ref().ok_or_else(|| {
                V2Error::protocol("mux SessionStatus::New requires a target destination")
            })?;
            let net_tag = TargetNetwork::from_network(target.network)?;
            out.push(net_tag as u8);
            encode_port_then_addr(
                out,
                &target.address,
                target.port,
                AddrFamilyBytes::VMESS_VLESS_MUX,
            )?;
            if target.network == Network::Udp {
                if let Some(gid) = &self.global_id {
                    out.extend_from_slice(gid);
                }
            }
        }

        let meta_len = out.len() - body_start;
        if meta_len > MAX_META_LEN {
            return Err(V2Error::protocol(format!(
                "mux metadata length {meta_len} exceeds {MAX_META_LEN}"
            )));
        }
        let len_bytes = (meta_len as u16).to_be_bytes();
        out[len_pos] = len_bytes[0];
        out[len_pos + 1] = len_bytes[1];
        Ok(())
    }

    pub fn encode_to_iobuf(&self) -> V2Result<IoBuffer> {
        let mut tmp = Vec::with_capacity(64);
        self.encode(&mut tmp)?;
        Ok(IoBuffer::from_slice(&tmp))
    }

    /// Decodes `FrameMetadata` from the metadata body slice (excluding the 2-byte `meta_len` prefix).
    pub fn decode_from_meta_bytes(meta_bytes: &[u8]) -> V2Result<Self> {
        if meta_bytes.len() < 4 {
            return Err(V2Error::protocol(format!(
                "insufficient mux metadata buffer: {}",
                meta_bytes.len()
            )));
        }

        let session_id = u16::from_be_bytes([meta_bytes[0], meta_bytes[1]]);
        let status = SessionStatus::from_u8(meta_bytes[2])?;
        let option = OptionFlag(meta_bytes[3]);
        let mut target = None;
        let mut global_id = None;

        if status == SessionStatus::New {
            if meta_bytes.len() < 8 {
                return Err(V2Error::protocol(format!(
                    "insufficient mux New metadata buffer: {}",
                    meta_bytes.len()
                )));
            }
            let network = TargetNetwork::from_u8(meta_bytes[4])?;
            let (addr, port, consumed) =
                decode_port_then_addr(&meta_bytes[5..], AddrFamilyBytes::VMESS_VLESS_MUX)?;
            target = Some(Destination::new(network, addr, port));

            let trailing = &meta_bytes[5 + consumed..];
            if network == Network::Udp && trailing.len() == 8 {
                let mut gid = [0u8; 8];
                gid.copy_from_slice(trailing);
                global_id = Some(gid);
            }
        }

        Ok(Self {
            session_id,
            status,
            option,
            target,
            global_id,
        })
    }

    /// Reads the 2-byte `meta_len` and unmarshals `FrameMetadata` from `reader`.
    /// Returns `Ok(None)` on clean EOF before the first byte of `meta_len`.
    pub async fn read_from<R: AsyncRead + Unpin>(reader: &mut R) -> V2Result<Option<Self>> {
        let mut len_buf = [0u8; 2];
        match reader.read(&mut len_buf[..1]).await? {
            0 => return Ok(None),
            1 => {
                reader.read_exact(&mut len_buf[1..2]).await?;
            }
            _ => unreachable!(),
        }
        let meta_len = u16::from_be_bytes(len_buf) as usize;
        if meta_len > MAX_META_LEN {
            return Err(V2Error::protocol(format!("invalid mux metalen {meta_len}")));
        }
        let mut buf = [0u8; MAX_META_LEN];
        reader.read_exact(&mut buf[..meta_len]).await?;
        Ok(Some(Self::decode_from_meta_bytes(&buf[..meta_len])?))
    }
}

/// Reads the `[2B data_len BE][payload]` block following a `FrameMetadata` with `OptionFlag::DATA`.
pub async fn read_frame_payload<R: AsyncRead + Unpin>(
    reader: &mut R,
    is_udp: bool,
    udp_endpoint: Option<&Destination>,
) -> V2Result<MultiBuffer> {
    let data_len = reader.read_u16().await? as usize;
    if is_udp {
        if data_len > MAX_UDP_CHUNK_SIZE {
            return Err(V2Error::protocol(format!(
                "mux UDP packet size too large: {data_len} > {MAX_UDP_CHUNK_SIZE}"
            )));
        }
        let mut pkt = IoBuffer::new();
        if data_len > 0 {
            reader.read_exact(pkt.extend(data_len)).await?;
        }
        pkt.endpoint = udp_endpoint.cloned();
        let mut mb = MultiBuffer::new();
        mb.push(pkt);
        return Ok(mb);
    }

    let mut mb = MultiBuffer::new();
    let mut rem = data_len;
    while rem > 0 {
        let take = rem.min(BUF_SIZE);
        let mut chunk = IoBuffer::new();
        reader.read_exact(chunk.extend(take)).await?;
        mb.push(chunk);
        rem -= take;
    }
    Ok(mb)
}

/// Drains and discards `[2B data_len BE][payload]` from `reader` without heap allocation,
/// keeping the Mux trunk stream aligned when a sub-session is already closed or unknown.
pub async fn discard_frame_payload<R: AsyncRead + Unpin>(reader: &mut R) -> V2Result<()> {
    let mut rem = reader.read_u16().await? as usize;
    let mut sink = [0u8; 2048];
    while rem > 0 {
        let take = rem.min(sink.len());
        reader.read_exact(&mut sink[..take]).await?;
        rem -= take;
    }
    Ok(())
}

fn push_framed_chunk(
    out: &mut MultiBuffer,
    meta: &FrameMetadata,
    chunk: MultiBuffer,
) -> V2Result<()> {
    let chunk_len = multi_buffer_len(&chunk);
    if chunk_len > u16::MAX as usize {
        return Err(V2Error::protocol("mux chunk exceeds u16::MAX"));
    }
    let mut hdr_vec = Vec::with_capacity(64);
    meta.encode(&mut hdr_vec)?;
    hdr_vec.extend_from_slice(&(chunk_len as u16).to_be_bytes());
    out.push(IoBuffer::from_slice(&hdr_vec));
    out.extend(chunk);
    Ok(())
}

/// Encodes a `MultiBuffer` into one or more Mux frames (`<= 8192 B` per frame for TCP stream,
/// `<= 2048 B` per packet frame for UDP), ready for a single atomic `PipeWriter::write_multi_buffer`.
pub fn encode_mux_data_frames(
    session_id: u16,
    mut first_status: SessionStatus,
    mut first_target: Option<Destination>,
    mut first_global_id: Option<[u8; 8]>,
    network: Network,
    mut mb: MultiBuffer,
) -> V2Result<MultiBuffer> {
    let mut out = MultiBuffer::new();

    if mb.is_empty() || (network != Network::Udp && multi_buffer_len(&mb) == 0) {
        let meta = FrameMetadata {
            session_id,
            status: first_status,
            option: OptionFlag::NONE,
            target: first_target,
            global_id: first_global_id,
        };
        out.push(meta.encode_to_iobuf()?);
        return Ok(out);
    }

    if network == Network::Udp {
        for pkt in mb {
            if pkt.len() <= MAX_UDP_CHUNK_SIZE {
                let meta = FrameMetadata {
                    session_id,
                    status: first_status,
                    option: OptionFlag::DATA,
                    target: first_target.take(),
                    global_id: first_global_id.take(),
                };
                first_status = SessionStatus::Keep;
                let mut single = MultiBuffer::new();
                single.push(pkt);
                push_framed_chunk(&mut out, &meta, single)?;
            } else {
                for slice in pkt.as_slice().chunks(MAX_UDP_CHUNK_SIZE) {
                    let meta = FrameMetadata {
                        session_id,
                        status: first_status,
                        option: OptionFlag::DATA,
                        target: first_target.take(),
                        global_id: first_global_id.take(),
                    };
                    first_status = SessionStatus::Keep;
                    let mut single = MultiBuffer::new();
                    single.push(IoBuffer::from_slice(slice));
                    push_framed_chunk(&mut out, &meta, single)?;
                }
            }
        }
    } else {
        while multi_buffer_len(&mb) > 0 {
            let chunk = multi_buffer_split_size(&mut mb, MAX_TCP_CHUNK_SIZE);
            let meta = FrameMetadata {
                session_id,
                status: first_status,
                option: OptionFlag::DATA,
                target: first_target.take(),
                global_id: first_global_id.take(),
            };
            first_status = SessionStatus::Keep;
            push_framed_chunk(&mut out, &meta, chunk)?;
        }
    }

    Ok(out)
}
