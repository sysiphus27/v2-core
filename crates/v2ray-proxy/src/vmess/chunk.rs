//! VMess body chunk stream cipher & size parser (`common/crypto/{auth,chunk}.go` & `vmess/encoding/{auth,client,server}.go`).
//!
//! Preserves both ground-truth wire quirks:
//! 1. `Shake128` MUST draw 2B `padding = u16 % 64` BEFORE 2B `mask` on every chunk when `GlobalPadding` is enabled.
//! 2. When `AuthenticatedLength` (`0x10`) is enabled, even the S2C response stream derives its
//!    length AEAD key (`KDF16(req_body_key, "auth_len")`) and nonce (`req_body_iv`) from the
//!    **request** key/IV, while `GlobalPadding` still draws from `Shake128(resp_body_iv)`!

use super::kdf::{fnv1a_32, generate_chacha20_poly1305_key, vmess_kdf16};
use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes128Gcm, KeyInit as GcmKeyInit, Nonce as GcmNonce};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce};
use rand::RngCore;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake128;
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use v2ray_common::{IoBuffer, MultiBuffer, V2Error, V2Result, BUF_SIZE};

pub const OPT_CHUNK_STREAM: u8 = 0x01;
pub const OPT_CONNECTION_REUSE: u8 = 0x02;
pub const OPT_CHUNK_MASKING: u8 = 0x04;
pub const OPT_GLOBAL_PADDING: u8 = 0x08;
pub const OPT_AUTHENTICATED_LENGTH: u8 = 0x10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum VmessWireSecurity {
    Legacy = 1,
    Aes128Gcm = 3,
    Chacha20Poly1305 = 4,
    None = 5,
}

impl VmessWireSecurity {
    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            0 | 1 => Some(Self::Legacy),
            3 => Some(Self::Aes128Gcm),
            4 => Some(Self::Chacha20Poly1305),
            5 => Some(Self::None),
            _ => None,
        }
    }
}

/// Incrementing 12-byte chunk AEAD nonce (`GenerateChunkNonce`, `vmess/encoding/client.go:401-409`).
/// Overwrites the first 2 bytes of `base_iv[..12]` with big-endian `count = 0, 1, 2, ...`.
#[derive(Clone)]
pub struct VmessChunkNonce {
    buf: [u8; 12],
    count: u16,
}

impl VmessChunkNonce {
    pub fn new(iv_16b: &[u8; 16]) -> Self {
        let mut buf = [0u8; 12];
        buf.copy_from_slice(&iv_16b[..12]);
        Self { buf, count: 0 }
    }

    #[inline]
    pub fn next_nonce(&mut self) -> [u8; 12] {
        let be = self.count.to_be_bytes();
        self.buf[0] = be[0];
        self.buf[1] = be[1];
        self.count = self.count.wrapping_add(1);
        self.buf
    }
}

/// Strictly ordered `SHAKE128` stream reader for `GlobalPadding` and `ChunkMasking`.
pub struct VmessShakeStream {
    reader: <Shake128 as ExtendableOutput>::Reader,
}

impl VmessShakeStream {
    pub fn new(iv_16b: &[u8; 16]) -> Self {
        let mut hasher = Shake128::default();
        Update::update(&mut hasher, iv_16b);
        Self {
            reader: hasher.finalize_xof(),
        }
    }

    #[inline]
    pub fn next_u16(&mut self) -> u16 {
        let mut buf = [0u8; 2];
        self.reader.read(&mut buf);
        u16::from_be_bytes(buf)
    }

    #[inline]
    pub fn next_padding_len(&mut self) -> usize {
        (self.next_u16() % 64) as usize
    }

    /// Encode chunk frame length when `AuthenticatedLength` is NOT active.
    /// Draws `padding` FIRST (if `global_padding`), then `mask`, returning `(wire_u16, pad_len)`.
    #[inline]
    pub fn next_frame_encode(
        &mut self,
        cipher_len_with_tag: u16,
        global_padding: bool,
    ) -> (u16, usize) {
        let pad_len = if global_padding {
            self.next_padding_len()
        } else {
            0
        };
        let mask = self.next_u16();
        let total = cipher_len_with_tag.wrapping_add(pad_len as u16);
        (mask ^ total, pad_len)
    }

    /// Decode chunk frame length when `AuthenticatedLength` is NOT active.
    /// Draws `padding` FIRST (if `global_padding`), then `mask`, returning `(total_len_with_tag_and_pad, pad_len)`.
    #[inline]
    pub fn next_frame_decode(&mut self, wire_len: u16, global_padding: bool) -> (usize, usize) {
        let pad_len = if global_padding {
            self.next_padding_len()
        } else {
            0
        };
        let mask = self.next_u16();
        let total = (mask ^ wire_len) as usize;
        (total, pad_len)
    }
}

enum ChunkCipher {
    AesGcm {
        aead: Box<Aes128Gcm>,
        nonce: VmessChunkNonce,
    },
    ChaChaPoly {
        aead: Box<ChaCha20Poly1305>,
        nonce: VmessChunkNonce,
    },
    #[allow(dead_code)]
    Fnv,
    NoOp,
}

impl ChunkCipher {
    fn overhead(&self) -> usize {
        match self {
            Self::AesGcm { .. } | Self::ChaChaPoly { .. } => 16,
            Self::Fnv => 4,
            Self::NoOp => 0,
        }
    }

    fn seal_into(&mut self, plain: &[u8], out: &mut Vec<u8>) -> V2Result<()> {
        match self {
            Self::AesGcm { aead, nonce } => {
                let n = nonce.next_nonce();
                let start = out.len();
                out.extend_from_slice(plain);
                let tag = aead
                    .encrypt_in_place_detached(GcmNonce::from_slice(&n), &[], &mut out[start..])
                    .map_err(|_| V2Error::crypto("VMess AES-128-GCM chunk seal failed"))?;
                out.extend_from_slice(&tag);
                Ok(())
            }
            Self::ChaChaPoly { aead, nonce } => {
                let n = nonce.next_nonce();
                let start = out.len();
                out.extend_from_slice(plain);
                let tag = aead
                    .encrypt_in_place_detached(ChaChaNonce::from_slice(&n), &[], &mut out[start..])
                    .map_err(|_| V2Error::crypto("VMess ChaCha20-Poly1305 chunk seal failed"))?;
                out.extend_from_slice(&tag);
                Ok(())
            }
            Self::Fnv => {
                let csum = fnv1a_32(plain);
                out.extend_from_slice(&csum.to_be_bytes());
                out.extend_from_slice(plain);
                Ok(())
            }
            Self::NoOp => {
                out.extend_from_slice(plain);
                Ok(())
            }
        }
    }

    fn open_in_place<'a>(&mut self, buf: &'a mut [u8]) -> V2Result<&'a [u8]> {
        match self {
            Self::AesGcm { aead, nonce } => {
                if buf.len() < 16 {
                    return Err(V2Error::crypto("VMess AES-GCM chunk shorter than 16B tag"));
                }
                let n = nonce.next_nonce();
                let (ct, tag_bytes) = buf.split_at_mut(buf.len() - 16);
                let tag = aes_gcm::Tag::from_slice(tag_bytes);
                aead.decrypt_in_place_detached(GcmNonce::from_slice(&n), &[], ct, tag)
                    .map_err(|_| V2Error::crypto("VMess AES-128-GCM chunk tag mismatch"))?;
                Ok(ct)
            }
            Self::ChaChaPoly { aead, nonce } => {
                if buf.len() < 16 {
                    return Err(V2Error::crypto(
                        "VMess ChaCha20-Poly1305 chunk shorter than 16B tag",
                    ));
                }
                let n = nonce.next_nonce();
                let (ct, tag_bytes) = buf.split_at_mut(buf.len() - 16);
                let tag = chacha20poly1305::Tag::from_slice(tag_bytes);
                aead.decrypt_in_place_detached(ChaChaNonce::from_slice(&n), &[], ct, tag)
                    .map_err(|_| V2Error::crypto("VMess ChaCha20-Poly1305 chunk tag mismatch"))?;
                Ok(ct)
            }
            Self::Fnv => {
                if buf.len() < 4 {
                    return Err(V2Error::crypto("VMess FNV chunk shorter than 4B"));
                }
                let expected = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
                let actual = fnv1a_32(&buf[4..]);
                if expected != actual {
                    return Err(V2Error::crypto("VMess FNV chunk checksum mismatch"));
                }
                Ok(&buf[4..])
            }
            Self::NoOp => Ok(buf),
        }
    }
}

enum SizeCodec {
    Plain,
    Shake,
    AuthLen(ChunkCipher),
}

impl SizeCodec {
    fn size_bytes(&self) -> usize {
        match self {
            Self::Plain | Self::Shake => 2,
            Self::AuthLen(c) => 2 + c.overhead(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmessTransferType {
    Stream,
    Packet,
}

/// Complete configuration needed to construct a C2S or S2C VMess body reader/writer.
#[derive(Clone, Copy)]
pub struct VmessBodyCryptoParams {
    pub security: VmessWireSecurity,
    pub option: u8,
    pub transfer_type: VmessTransferType,
    /// Active stream key (`req_body_key` for C2S, `resp_body_key` for S2C).
    pub stream_body_key: [u8; 16],
    /// Active stream IV (`req_body_iv` for C2S, `resp_body_iv` for S2C).
    pub stream_body_iv: [u8; 16],
    /// Original request body key (required for `AuthenticatedLength` even on S2C!).
    pub req_body_key: [u8; 16],
    /// Original request body IV (required for `AuthenticatedLength` even on S2C!).
    pub req_body_iv: [u8; 16],
}

enum BodyMode {
    /// Raw unframed stream (`Zero` / `None` without `OPT_CHUNK_STREAM`).
    Raw,
    /// `Security == None` with `OPT_CHUNK_STREAM` and `TransferType::Stream` (`ChunkStreamWriter/Reader`).
    PlainChunkStream {
        shake: Option<VmessShakeStream>,
        leftover: usize,
    },
    /// Authenticated/padded chunk framing (`AES-128-GCM`, `ChaCha20-Poly1305`, or `None` + `Packet`).
    Authenticated {
        cipher: ChunkCipher,
        size_codec: SizeCodec,
        shake: Option<VmessShakeStream>,
        global_padding: bool,
        transfer_type: VmessTransferType,
        eof_seen: bool,
    },
}

impl BodyMode {
    fn build(p: &VmessBodyCryptoParams) -> V2Result<Self> {
        let has_chunk_stream = (p.option & OPT_CHUNK_STREAM) != 0;
        let has_masking = (p.option & OPT_CHUNK_MASKING) != 0;
        let has_global_padding = (p.option & OPT_GLOBAL_PADDING) != 0;
        let has_auth_len = (p.option & OPT_AUTHENTICATED_LENGTH) != 0;

        if has_global_padding && !has_masking {
            return Err(V2Error::protocol(
                "VMess GlobalPadding requires ChunkMasking ShakeSizeParser",
            ));
        }

        let shake = if has_masking {
            Some(VmessShakeStream::new(&p.stream_body_iv))
        } else {
            None
        };

        match p.security {
            VmessWireSecurity::None => {
                if !has_chunk_stream {
                    return Ok(Self::Raw);
                }
                if p.transfer_type == VmessTransferType::Stream {
                    return Ok(Self::PlainChunkStream { shake, leftover: 0 });
                }
                Ok(Self::Authenticated {
                    cipher: ChunkCipher::NoOp,
                    size_codec: if has_masking {
                        SizeCodec::Shake
                    } else {
                        SizeCodec::Plain
                    },
                    shake,
                    global_padding: has_global_padding,
                    transfer_type: p.transfer_type,
                    eof_seen: false,
                })
            }
            VmessWireSecurity::Aes128Gcm => {
                let aead = Box::new(
                    Aes128Gcm::new_from_slice(&p.stream_body_key).expect("16B AES-128-GCM key"),
                );
                let cipher = ChunkCipher::AesGcm {
                    aead,
                    nonce: VmessChunkNonce::new(&p.stream_body_iv),
                };
                let size_codec = if has_auth_len {
                    // Go quirk (`client.go:364-371` & `server.go:504-511`):
                    // Both C2S and S2C derive length AEAD from `req_body_key` and `req_body_iv`!
                    let len_key = vmess_kdf16(&p.req_body_key, &[b"auth_len"]);
                    let len_aead =
                        Box::new(Aes128Gcm::new_from_slice(&len_key).expect("16B length key"));
                    SizeCodec::AuthLen(ChunkCipher::AesGcm {
                        aead: len_aead,
                        nonce: VmessChunkNonce::new(&p.req_body_iv),
                    })
                } else if has_masking {
                    SizeCodec::Shake
                } else {
                    SizeCodec::Plain
                };
                Ok(Self::Authenticated {
                    cipher,
                    size_codec,
                    shake,
                    global_padding: has_global_padding,
                    transfer_type: p.transfer_type,
                    eof_seen: false,
                })
            }
            VmessWireSecurity::Chacha20Poly1305 => {
                let k32 = generate_chacha20_poly1305_key(&p.stream_body_key);
                let aead =
                    Box::new(ChaCha20Poly1305::new_from_slice(&k32).expect("32B ChaCha20 key"));
                let cipher = ChunkCipher::ChaChaPoly {
                    aead,
                    nonce: VmessChunkNonce::new(&p.stream_body_iv),
                };
                let size_codec = if has_auth_len {
                    let len_key16 = vmess_kdf16(&p.req_body_key, &[b"auth_len"]);
                    let len_key32 = generate_chacha20_poly1305_key(&len_key16);
                    let len_aead = Box::new(
                        ChaCha20Poly1305::new_from_slice(&len_key32).expect("32B length key"),
                    );
                    SizeCodec::AuthLen(ChunkCipher::ChaChaPoly {
                        aead: len_aead,
                        nonce: VmessChunkNonce::new(&p.req_body_iv),
                    })
                } else if has_masking {
                    SizeCodec::Shake
                } else {
                    SizeCodec::Plain
                };
                Ok(Self::Authenticated {
                    cipher,
                    size_codec,
                    shake,
                    global_padding: has_global_padding,
                    transfer_type: p.transfer_type,
                    eof_seen: false,
                })
            }
            VmessWireSecurity::Legacy => Err(V2Error::Unsupported(
                "VMess Legacy AES-CFB stream cipher is deprecated in VMess AEAD".into(),
            )),
        }
    }
}

pub struct VmessBodyWriter {
    mode: BodyMode,
    scratch: Vec<u8>,
}

impl VmessBodyWriter {
    pub fn new(params: &VmessBodyCryptoParams) -> V2Result<Self> {
        Ok(Self {
            mode: BodyMode::build(params)?,
            scratch: Vec::with_capacity(BUF_SIZE),
        })
    }

    pub async fn write_multi_buffer<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        mb: &MultiBuffer,
    ) -> V2Result<()> {
        match &mut self.mode {
            BodyMode::Raw => {
                for b in mb {
                    if !b.is_empty() {
                        writer.write_all(b.as_slice()).await?;
                    }
                }
                writer.flush().await?;
                Ok(())
            }
            BodyMode::PlainChunkStream { shake, .. } => {
                for b in mb {
                    for piece in b.as_slice().chunks(8192) {
                        if piece.is_empty() {
                            continue;
                        }
                        let raw_len = piece.len() as u16;
                        let wire_len = match shake {
                            Some(s) => s.next_u16() ^ raw_len,
                            None => raw_len,
                        };
                        writer.write_all(&wire_len.to_be_bytes()).await?;
                        writer.write_all(piece).await?;
                    }
                }
                writer.flush().await?;
                Ok(())
            }
            BodyMode::Authenticated {
                cipher,
                size_codec,
                shake,
                global_padding,
                transfer_type,
                ..
            } => {
                let max_pad = if *global_padding { 64 } else { 0 };
                let max_payload = BUF_SIZE - cipher.overhead() - size_codec.size_bytes() - max_pad;
                self.scratch.clear();

                if *transfer_type == VmessTransferType::Stream {
                    for b in mb {
                        for piece in b.as_slice().chunks(max_payload) {
                            if piece.is_empty() {
                                continue;
                            }
                            seal_one_authenticated_chunk(
                                piece,
                                cipher,
                                size_codec,
                                shake.as_mut(),
                                *global_padding,
                                &mut self.scratch,
                            )?;
                        }
                    }
                } else {
                    for b in mb {
                        if b.is_empty() {
                            continue;
                        }
                        let slice = b.as_slice();
                        if slice.len() > max_payload {
                            return Err(V2Error::protocol(format!(
                                "VMess UDP datagram length {} exceeds maximum chunk payload {}",
                                slice.len(),
                                max_payload
                            )));
                        }
                        seal_one_authenticated_chunk(
                            slice,
                            cipher,
                            size_codec,
                            shake.as_mut(),
                            *global_padding,
                            &mut self.scratch,
                        )?;
                    }
                }

                if !self.scratch.is_empty() {
                    writer.write_all(&self.scratch).await?;
                    writer.flush().await?;
                }
                Ok(())
            }
        }
    }

    /// Emit the VMess chunk-stream EOF termination frame (`WriteMultiBuffer(empty)`).
    pub async fn write_eof<W: AsyncWrite + Unpin>(&mut self, writer: &mut W) -> V2Result<()> {
        match &mut self.mode {
            BodyMode::Raw => Ok(()),
            BodyMode::PlainChunkStream { shake, .. } => {
                let wire_len = match shake {
                    Some(s) => s.next_u16(), // mask ^ 0
                    None => 0u16,
                };
                writer.write_all(&wire_len.to_be_bytes()).await?;
                writer.flush().await?;
                Ok(())
            }
            BodyMode::Authenticated {
                cipher,
                size_codec,
                shake,
                global_padding,
                ..
            } => {
                self.scratch.clear();
                seal_one_authenticated_chunk(
                    &[],
                    cipher,
                    size_codec,
                    shake.as_mut(),
                    *global_padding,
                    &mut self.scratch,
                )?;
                writer.write_all(&self.scratch).await?;
                writer.flush().await?;
                Ok(())
            }
        }
    }
}

fn seal_one_authenticated_chunk(
    plain: &[u8],
    cipher: &mut ChunkCipher,
    size_codec: &mut SizeCodec,
    mut shake: Option<&mut VmessShakeStream>,
    global_padding: bool,
    out: &mut Vec<u8>,
) -> V2Result<()> {
    let encrypted_size = plain.len() + cipher.overhead();
    let pad_len = match size_codec {
        SizeCodec::Shake => {
            let s = shake
                .as_deref_mut()
                .expect("SizeCodec::Shake requires Shake128 instance");
            let (wire_u16, pad) = s.next_frame_encode(encrypted_size as u16, global_padding);
            out.extend_from_slice(&wire_u16.to_be_bytes());
            pad
        }
        SizeCodec::Plain => {
            let pad = if global_padding {
                shake
                    .as_deref_mut()
                    .map_or(0, VmessShakeStream::next_padding_len)
            } else {
                0
            };
            let total = (encrypted_size + pad) as u16;
            out.extend_from_slice(&total.to_be_bytes());
            pad
        }
        SizeCodec::AuthLen(len_cipher) => {
            // Note: `padding` MUST still be drawn from `Shake128(stream_body_iv)` first!
            let pad = if global_padding {
                shake
                    .as_deref_mut()
                    .map_or(0, VmessShakeStream::next_padding_len)
            } else {
                0
            };
            // `AEADChunkSizeParser.Encode`: encodes `total - len_cipher.overhead()` (`= plain.len() + pad`)
            let total = encrypted_size + pad;
            let raw_u16 = (total - len_cipher.overhead()) as u16;
            len_cipher.seal_into(&raw_u16.to_be_bytes(), out)?;
            pad
        }
    };

    cipher.seal_into(plain, out)?;
    if pad_len > 0 {
        let start = out.len();
        out.resize(start + pad_len, 0);
        // Go `auth.go:271-275`: padding bytes are sent in clear text and MUST come from CSPRNG!
        rand::thread_rng().fill_bytes(&mut out[start..start + pad_len]);
    }
    Ok(())
}

pub struct VmessBodyReader {
    mode: BodyMode,
    frame_buf: Vec<u8>,
}

impl VmessBodyReader {
    pub fn new(params: &VmessBodyCryptoParams) -> V2Result<Self> {
        Ok(Self {
            mode: BodyMode::build(params)?,
            frame_buf: Vec::with_capacity(BUF_SIZE),
        })
    }

    /// Read the next decoded chunk (or raw slice) as an `IoBuffer`, returning `Ok(None)` on clean VMess EOF.
    pub async fn read_chunk<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> V2Result<Option<IoBuffer>> {
        match &mut self.mode {
            BodyMode::Raw => {
                self.frame_buf.resize(8192, 0);
                let n = reader.read(&mut self.frame_buf).await?;
                if n == 0 {
                    return Ok(None);
                }
                Ok(Some(IoBuffer::from_slice(&self.frame_buf[..n])))
            }
            BodyMode::PlainChunkStream { shake, leftover } => {
                if *leftover == 0 {
                    let mut size_b = [0u8; 2];
                    match reader.read_exact(&mut size_b).await {
                        Ok(_) => {}
                        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
                        Err(e) => return Err(V2Error::Io(e)),
                    }
                    let wire = u16::from_be_bytes(size_b);
                    let decoded = match shake {
                        Some(s) => (s.next_u16() ^ wire) as usize,
                        None => wire as usize,
                    };
                    if decoded == 0 {
                        return Ok(None);
                    }
                    *leftover = decoded;
                }
                let to_read = (*leftover).min(8192);
                self.frame_buf.resize(to_read, 0);
                let n = reader.read(&mut self.frame_buf[..to_read]).await?;
                if n == 0 {
                    return Err(V2Error::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "unexpected EOF inside VMess plain chunk",
                    )));
                }
                *leftover -= n;
                Ok(Some(IoBuffer::from_slice(&self.frame_buf[..n])))
            }
            BodyMode::Authenticated {
                cipher,
                size_codec,
                shake,
                global_padding,
                eof_seen,
                ..
            } => {
                if *eof_seen {
                    return Ok(None);
                }
                let size_len = size_codec.size_bytes();
                let mut size_raw = [0u8; 18];
                match reader.read_exact(&mut size_raw[..size_len]).await {
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                        *eof_seen = true;
                        return Ok(None);
                    }
                    Err(e) => return Err(V2Error::Io(e)),
                }

                let (total_size, pad_len) = match size_codec {
                    SizeCodec::Shake => {
                        let wire_u16 = u16::from_be_bytes([size_raw[0], size_raw[1]]);
                        let s = shake
                            .as_mut()
                            .expect("SizeCodec::Shake requires Shake128 instance");
                        s.next_frame_decode(wire_u16, *global_padding)
                    }
                    SizeCodec::Plain => {
                        let pad = if *global_padding {
                            shake
                                .as_mut()
                                .map_or(0, VmessShakeStream::next_padding_len)
                        } else {
                            0
                        };
                        let total = u16::from_be_bytes([size_raw[0], size_raw[1]]) as usize;
                        (total, pad)
                    }
                    SizeCodec::AuthLen(len_cipher) => {
                        let pad = if *global_padding {
                            shake
                                .as_mut()
                                .map_or(0, VmessShakeStream::next_padding_len)
                        } else {
                            0
                        };
                        let plain_len_bytes = len_cipher.open_in_place(&mut size_raw[..size_len])?;
                        let inner_u16 =
                            u16::from_be_bytes([plain_len_bytes[0], plain_len_bytes[1]]) as usize;
                        (inner_u16 + len_cipher.overhead(), pad)
                    }
                };

                let min_valid = cipher.overhead() + pad_len;
                if total_size < min_valid {
                    return Err(V2Error::protocol(format!(
                        "invalid VMess chunk size {total_size} < overhead+padding ({min_valid})"
                    )));
                }
                if total_size == min_valid {
                    *eof_seen = true;
                    // Drain the trailing empty-tag + padding bytes if immediately buffered or until EOF
                    // when multiplexed over in-memory pipes, without failing if peer already half-closed.
                    self.frame_buf.resize(total_size, 0);
                    let _ = reader.read_exact(&mut self.frame_buf).await;
                    return Ok(None);
                }

                self.frame_buf.resize(total_size, 0);
                reader.read_exact(&mut self.frame_buf).await?;
                let cipher_end = total_size - pad_len;
                let plain = cipher.open_in_place(&mut self.frame_buf[..cipher_end])?;
                Ok(Some(IoBuffer::from_slice(plain)))
            }
        }
    }
}
