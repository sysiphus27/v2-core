use crate::{sockopt, tagged, tcp, tls};
use async_trait::async_trait;
use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD as BASE64_URL_NOPAD};
use base64::Engine as _;
use bytes::Bytes;
use dashmap::mapref::entry::Entry;
use dashmap::DashMap;
use hkdf::Hkdf;
use http::{header, Method, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as HyperAutoServerBuilder;
use parking_lot::Mutex;
use prost::{Message, Name};
use prost_types::Any;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use url::Url;
use v2ray_common::{
    Address, ConnectionMeta, Destination, Link, LinkAsyncStream, SessionContext, V2Error, V2Result,
};
use v2ray_core::features::{OutboundHandler, OutboundManager};
use v2ray_core::{
    BoxedTransportStream, InstanceHandle, SecurityEngine, TransientLifecycle, TransportEnv,
};
use v2ray_proto::v2ray::core::transport::internet::{
    request::roundtripper::httprt::{
        ClientConfig as HttpRtClientConfig, ServerConfig as HttpRtServerConfig,
    },
    tls::Config as TlsConfig,
    tlsmirror::{
        mirrorenrollment::{
            roundtripperenrollmentconfirmation::{
                ClientConfig as RttClientConfig, ServerConfig as RttServerConfig,
                ServerInverseRoleConfig as RttServerInverseRoleConfig,
            },
            Config as EnrollmentConfig,
        },
        EnrollmentConfirmationReq, EnrollmentConfirmationResp,
    },
};
use v2ray_proto::{strip_type_url, unpack_any};

// ============================================================================
// 1. Constants & RFC 4648 Base32Hex Control Hostname
// ============================================================================

/// Exact MIME type used in TLSMirror enrollment `data:` URLs (`mirrorenrollment/enrollmentlink.go:14`).
pub const ENROLLMENT_DATA_MIME: &str = "application/vnd.v2ray.tlsmirror-enrollment";

/// Exact canonical prefix produced by `link_from_any` (`mirrorenrollment/enrollmentlink.go:31`).
pub const ENROLLMENT_LINK_PREFIX: &str =
    "data:application/vnd.v2ray.tlsmirror-enrollment;base64,";

/// Control connection hostname suffix (`tlsmirror/interface.go:59`).
pub const ENROLLMENT_CONTROL_HOST_POSTFIX: &str = ".tlsmirror-controlconnection.v2fly.arpa";

/// Control connection cleartext HTTP/2 port (`httpenrollmentconfirmation/clientbuilder.go:121`).
pub const ENROLLMENT_CONTROL_PORT: u16 = 80;

/// HKDF-Expand-Only info suffix for per-connection enrollment keys (`mirrorenrollment/keyderivation.go:14`).
pub const ENROLLMENT_KEY_TAG: &str = ":connection-enrollment-re78HQNM-CmpRnPbr-PNJVRMhu";

/// HKDF-Expand-Only info suffix for server identifier (`mirrorenrollment/keyderivation.go:30`).
pub const ENROLLMENT_SERVER_ID_TAG: &str =
    ":connection-enrollment-server-identifier-av38NNGF-TJvRw7C3-p8KM8yKd";

/// Primary h2c round-trip timeout (`httpenrollmentconfirmation/clientbuilder.go:86`).
pub const ENROLLMENT_PRIMARY_TIMEOUT: Duration = Duration::from_secs(30);

/// Bootstrap HTTP round-trip timeout for forward confirmation requests.
pub const ENROLLMENT_BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(30);

/// Bootstrap inverse-role long-poll timeout (must exceed relay's 60s wait).
pub const ENROLLMENT_INVERSE_POLL_TIMEOUT: Duration = Duration::from_secs(70);

/// Maximum HTTP body size accepted for enrollment confirmation messages.
pub const MAX_ENROLLMENT_BODY_BYTES: usize = 4 * 1024 * 1024;

/// SessionContext attribute key prefix for per-server loopback prevention.
pub const ATTR_ENROLLMENT_LOOPBACK_PREFIX: &str = "tlsmirror.enrollment.loopback.";
/// SessionContext attribute key storing the active enrollment control server identifier (hex).
pub const ATTR_ENROLLMENT_SERVER_ID: &str = "tlsmirror.enrollment.server_id";
/// SessionContext attribute key granting one-time primary self-dial allowance (`"true"`).
pub const ATTR_ENROLLMENT_ALLOW_SELF_PRIMARY: &str = "tlsmirror.enrollment.allow_self_primary";

const BASE32HEX_LOWER_ALPHABET: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";

/// Encode bytes with RFC 4648 Section 7 Extended Hex Base32 alphabet in lowercase with NO padding,
/// matching Go `base32.NewEncoding("0123456789abcdefghijklmnopqrstuv").WithPadding(base32.NoPadding)`.
pub fn encode_base32hex_lower_nopad(input: &[u8]) -> String {
    if input.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity((input.len() * 8).div_ceil(5));
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &b in input {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((acc >> bits) & 0x1f) as usize;
            out.push(BASE32HEX_LOWER_ALPHABET[idx] as char);
        }
    }
    if bits > 0 {
        let idx = ((acc << (5 - bits)) & 0x1f) as usize;
        out.push(BASE32HEX_LOWER_ALPHABET[idx] as char);
    }
    out
}

/// Format the primary h2c control hostname: `<base32hex_lower_nopad(server_id)>.tlsmirror-controlconnection.v2fly.arpa`.
pub fn control_hostname_for_server_id(server_identifier: &[u8]) -> String {
    format!(
        "{}{}",
        encode_base32hex_lower_nopad(server_identifier),
        ENROLLMENT_CONTROL_HOST_POSTFIX
    )
}

// ============================================================================
// 2. Enrollment Link Encoding (`mirrorenrollment/enrollmentlink.go`)
// ============================================================================

/// Encode a `prost_types::Any` into a TLSMirror enrollment data URL:
/// `data:application/vnd.v2ray.tlsmirror-enrollment;base64,<standard_padded_base64(protobuf)>`.
pub fn link_from_any(any: &Any) -> String {
    let encoded = BASE64_STD.encode(any.encode_to_vec());
    format!("{ENROLLMENT_LINK_PREFIX}{encoded}")
}

/// Strictly parse a TLSMirror enrollment data URL back into `prost_types::Any`.
///
/// Mirrors Go `mirrorenrollment/enrollmentlink.go:37-91`:
/// - Must start with `data:`
/// - Metadata before the first `,` must have `;`-delimited parameters where the first parameter
///   matches `application/vnd.v2ray.tlsmirror-enrollment` (case-sensitive) and at least one
///   subsequent parameter equals `base64`
/// - Payload after the first `,` is decoded strictly with standard base64 WITH `=` padding
///   (no whitespace trimming, no URL percent-decoding, no raw/unpadded URL-safe base64).
pub fn any_from_link(link: &str) -> V2Result<Any> {
    if link.is_empty() {
        return Err(V2Error::config("empty enrollment link"));
    }
    let Some(rest) = link.strip_prefix("data:") else {
        return Err(V2Error::config("enrollment link must be a data URL"));
    };
    let Some(comma) = rest.find(',') else {
        return Err(V2Error::config(
            "invalid enrollment data URL: missing comma/payload",
        ));
    };
    let meta = &rest[..comma];
    let payload = &rest[comma + 1..];
    if payload.is_empty() {
        return Err(V2Error::config(
            "invalid enrollment data URL: missing payload",
        ));
    }

    let meta_parts: Vec<&str> = meta.split(';').collect();
    if meta_parts.len() < 2 {
        return Err(V2Error::config("invalid enrollment data URL metadata"));
    }
    if meta_parts[0] != ENROLLMENT_DATA_MIME {
        return Err(V2Error::config(format!(
            "unexpected MIME type in enrollment data URL: {}",
            meta_parts[0]
        )));
    }
    if !meta_parts[1..].contains(&"base64") {
        return Err(V2Error::config(
            "enrollment data URL must specify base64 encoding",
        ));
    }

    let raw = BASE64_STD.decode(payload).map_err(|e| {
        V2Error::config(format!(
            "failed to base64-decode enrollment data URL payload: {e}"
        ))
    })?;
    Any::decode(raw.as_slice()).map_err(|e| {
        V2Error::config(format!(
            "failed to decode protobuf Any from enrollment data URL: {e}"
        ))
    })
}

// ============================================================================
// 3. HKDF-Expand-Only Key Derivation (`mirrorenrollment/keyderivation.go`)
// ============================================================================

/// Derived per-connection enrollment keys (`mirrorenrollment/keyderivation.go:7-10`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnrollmentKey {
    pub enrollment_request_key: [u8; 16],
    pub enrollment_response_key: [u8; 12],
}

/// Derive both `EnrollmentRequestKey` (16B) and `EnrollmentResponseKey` (12B) using Expand-only
/// HKDF-SHA256 over the 96-byte PRK `primary_key[32] || client_random[32] || server_random[32]`.
pub fn derive_enrollment_key_pair(
    primary_key: &[u8],
    client_random: &[u8; 32],
    server_random: &[u8; 32],
) -> V2Result<EnrollmentKey> {
    if primary_key.len() != 32 {
        return Err(V2Error::config(format!(
            "invalid primary key size: expected 32 bytes, got {}",
            primary_key.len()
        )));
    }
    let mut combined = [0u8; 96];
    combined[0..32].copy_from_slice(primary_key);
    combined[32..64].copy_from_slice(client_random);
    combined[64..96].copy_from_slice(server_random);

    // CRITICAL: Expand-only HKDF (NO Extract/Salt!) matching Go `crypto/hkdf.Expand(sha256.New, combined, ...)`.
    let hk = Hkdf::<Sha256>::from_prk(&combined)
        .map_err(|_| V2Error::crypto("HKDF from_prk failed on 96-byte enrollment secret"))?;

    let req_info = format!("v2ray-sp76YMKM-EkGrFUNL-rTJRJMkU:tlsmirror-encryption{ENROLLMENT_KEY_TAG}");
    let mut enrollment_request_key = [0u8; 16];
    hk.expand(req_info.as_bytes(), &mut enrollment_request_key)
        .map_err(|_| V2Error::crypto("HKDF expand failed for enrollment request key"))?;

    let resp_info =
        format!("v2ray-sp76YMKM-EkGrFUNL-rTJRJMkU:tlsmirror-noncemask{ENROLLMENT_KEY_TAG}");
    let mut enrollment_response_key = [0u8; 12];
    hk.expand(resp_info.as_bytes(), &mut enrollment_response_key)
        .map_err(|_| V2Error::crypto("HKDF expand failed for enrollment response key"))?;

    Ok(EnrollmentKey {
        enrollment_request_key,
        enrollment_response_key,
    })
}

/// Derive the 16-byte per-connection `EnrollmentRequestKey` via Expand-only HKDF-SHA256.
pub fn derive_enrollment_key_with_client_and_server_random(
    primary_key: &[u8],
    client_random: &[u8; 32],
    server_random: &[u8; 32],
) -> V2Result<[u8; 16]> {
    Ok(derive_enrollment_key_pair(primary_key, client_random, server_random)?.enrollment_request_key)
}

/// Derive the 16-byte `EnrollmentServerIdentifier` from the 32-byte `primary_key` via Expand-only
/// HKDF-SHA256 (`mirrorenrollment/keyderivation.go:24-36`).
pub fn derive_enrollment_server_identifier(primary_key: &[u8]) -> V2Result<[u8; 16]> {
    if primary_key.len() != 32 {
        return Err(V2Error::config(format!(
            "invalid primary key size: expected 32 bytes, got {}",
            primary_key.len()
        )));
    }
    let hk = Hkdf::<Sha256>::from_prk(primary_key)
        .map_err(|_| V2Error::crypto("HKDF from_prk failed on 32-byte primary key"))?;
    let info = format!("v2ray-sv77RCEY-e8AhYsbD-BmFC7XRK:tlsmirror-secondary{ENROLLMENT_SERVER_ID_TAG}");
    let mut out = [0u8; 16];
    hk.expand(info.as_bytes(), &mut out)
        .map_err(|_| V2Error::crypto("HKDF expand failed for enrollment server identifier"))?;
    Ok(out)
}

// ============================================================================
// 4. Loopback Protection (`mirrorcommon/loopback_protect.go`)
// ============================================================================

fn loopback_attr_key(server_id: &[u8]) -> String {
    format!("{ATTR_ENROLLMENT_LOOPBACK_PREFIX}{}", hex::encode(server_id))
}

/// Mark `ctx` with strict loopback protection for `server_id`: any attempt to dial a TLSMirror
/// client with the same `server_id` will be rejected immediately.
pub fn set_loopback_protection(ctx: &mut SessionContext, server_id: &[u8]) {
    let hex_id = hex::encode(server_id);
    ctx.content
        .attributes
        .insert(loopback_attr_key(server_id), "block".to_owned());
    ctx.content
        .attributes
        .insert(ATTR_ENROLLMENT_SERVER_ID.to_owned(), hex_id);
    ctx.content
        .attributes
        .remove(ATTR_ENROLLMENT_ALLOW_SELF_PRIMARY);
}

/// Mark `ctx` with secondary loopback protection (single permitted primary self-dial when
/// `primary_egress_outbound` is empty; upgraded to strict `"block"` on entry into `dial_stream`).
pub fn set_secondary_loopback_protection(ctx: &mut SessionContext, server_id: &[u8]) {
    let hex_id = hex::encode(server_id);
    ctx.content
        .attributes
        .insert(loopback_attr_key(server_id), "allow_once".to_owned());
    ctx.content
        .attributes
        .insert(ATTR_ENROLLMENT_SERVER_ID.to_owned(), hex_id);
    ctx.content.attributes.insert(
        ATTR_ENROLLMENT_ALLOW_SELF_PRIMARY.to_owned(),
        "true".to_owned(),
    );
}

/// Returns `true` if `ctx` strictly forbids dialing back into the TLSMirror client with `server_id`.
pub fn is_loopback_protection_enabled(ctx: &SessionContext, server_id: &[u8]) -> bool {
    if let Some(state) = ctx.content.attributes.get(&loopback_attr_key(server_id)) {
        return state == "block";
    }
    let hex_id = hex::encode(server_id);
    ctx.content
        .attributes
        .get(ATTR_ENROLLMENT_SERVER_ID)
        .is_some_and(|v| v == &hex_id)
        && ctx
            .content
            .attributes
            .get(ATTR_ENROLLMENT_ALLOW_SELF_PRIMARY)
            .map(String::as_str)
            != Some("true")
}

/// Returns `true` if `ctx` carries the one-time primary self-dial allowance for `server_id`.
pub fn is_secondary_loopback_protection_enabled(ctx: &SessionContext, server_id: &[u8]) -> bool {
    if let Some(state) = ctx.content.attributes.get(&loopback_attr_key(server_id)) {
        return state == "allow_once";
    }
    let hex_id = hex::encode(server_id);
    ctx.content
        .attributes
        .get(ATTR_ENROLLMENT_SERVER_ID)
        .is_some_and(|v| v == &hex_id)
        && ctx
            .content
            .attributes
            .get(ATTR_ENROLLMENT_ALLOW_SELF_PRIMARY)
            .map(String::as_str)
            == Some("true")
}

/// Enforce loopback protection on entry to `TlsMirrorEngine::dial_stream`, returning a child
/// `SessionContext` with any one-time self-dial allowance flipped to strict `"block"` so nested
/// recursion cannot occur.
pub fn check_and_prepare_dial_context(
    ctx: &SessionContext,
    server_id: &[u8],
) -> V2Result<SessionContext> {
    if is_loopback_protection_enabled(ctx, server_id) {
        return Err(V2Error::protocol(
            "tlsmirror loopback protection: refusing to dial self",
        ));
    }
    let mut next_ctx = ctx.clone();
    if is_secondary_loopback_protection_enabled(ctx, server_id) {
        set_loopback_protection(&mut next_ctx, server_id);
    }
    Ok(next_ctx)
}

// ============================================================================
// 5. ServerEnrollmentProcessor & RAII EnrollmentGuard
// ============================================================================

/// Thread-safe registry of active carrier TLS connections enrolled on a TLSMirror server
/// (`mirrorenrollment/serverenrollmentprocessor.go`).
pub struct ServerEnrollmentProcessor {
    primary_key: [u8; 32],
    server_identifier: [u8; 16],
    active_connections: DashMap<[u8; 16], ()>,
}

/// RAII guard that automatically removes a carrier connection's enrollment key on drop.
pub struct EnrollmentGuard {
    processor: Option<Arc<ServerEnrollmentProcessor>>,
    key: [u8; 16],
}

impl EnrollmentGuard {
    /// Explicitly deregister this connection prior to drop.
    pub fn deregister(mut self) {
        if let Some(proc) = self.processor.take() {
            proc.active_connections.remove(&self.key);
        }
    }

    #[inline]
    pub fn key(&self) -> &[u8; 16] {
        &self.key
    }
}

impl Drop for EnrollmentGuard {
    fn drop(&mut self) {
        if let Some(proc) = self.processor.take() {
            proc.active_connections.remove(&self.key);
        }
    }
}

impl ServerEnrollmentProcessor {
    pub fn new(primary_key: &[u8]) -> V2Result<Self> {
        let pk: [u8; 32] = primary_key.try_into().map_err(|_| {
            V2Error::config(format!(
                "TLSMirror enrollment primary_key must be 32 bytes, got {}",
                primary_key.len()
            ))
        })?;
        let server_identifier = derive_enrollment_server_identifier(&pk)?;
        Ok(Self {
            primary_key: pk,
            server_identifier,
            active_connections: DashMap::new(),
        })
    }

    #[inline]
    pub fn server_identifier(&self) -> &[u8; 16] {
        &self.server_identifier
    }

    #[inline]
    pub fn active_count(&self) -> usize {
        self.active_connections.len()
    }

    /// Register a carrier TLS connection once its `ClientRandom` and `ServerRandom` are observed.
    /// Returns an RAII [`EnrollmentGuard`] that automatically removes the entry when dropped.
    pub fn register_connection(
        self: &Arc<Self>,
        client_random: &[u8; 32],
        server_random: &[u8; 32],
    ) -> V2Result<EnrollmentGuard> {
        let key = derive_enrollment_key_with_client_and_server_random(
            &self.primary_key,
            client_random,
            server_random,
        )?;
        match self.active_connections.entry(key) {
            Entry::Occupied(_) => Err(V2Error::protocol(
                "TLSMirror connection enrollment key already registered",
            )),
            Entry::Vacant(v) => {
                v.insert(());
                Ok(EnrollmentGuard {
                    processor: Some(Arc::clone(self)),
                    key,
                })
            }
        }
    }

    /// Verify an incoming [`EnrollmentConfirmationReq`] against active carrier connections.
    pub fn verify(&self, req: &EnrollmentConfirmationReq) -> V2Result<EnrollmentConfirmationResp> {
        let client_random: &[u8; 32] = req
            .carrier_tls_connection_client_random
            .as_slice()
            .try_into()
            .map_err(|_| {
                V2Error::protocol(format!(
                    "invalid or missing carrier_tls_connection_client_random (len={})",
                    req.carrier_tls_connection_client_random.len()
                ))
            })?;
        let server_random: &[u8; 32] = req
            .carrier_tls_connection_server_random
            .as_slice()
            .try_into()
            .map_err(|_| {
                V2Error::protocol(format!(
                    "invalid or missing carrier_tls_connection_server_random (len={})",
                    req.carrier_tls_connection_server_random.len()
                ))
            })?;

        if req.server_identifier.len() != 16
            || req
                .server_identifier
                .as_slice()
                .ct_eq(&self.server_identifier)
                .unwrap_u8()
                == 0
        {
            return Ok(EnrollmentConfirmationResp { enrolled: false });
        }

        let key = derive_enrollment_key_with_client_and_server_random(
            &self.primary_key,
            client_random,
            server_random,
        )?;
        let enrolled = self.active_connections.contains_key(&key);
        Ok(EnrollmentConfirmationResp { enrolled })
    }
}

// ============================================================================
// 6. Confirmation Client Trait
// ============================================================================

#[async_trait]
pub trait EnrollmentConfirmor: Send + Sync + 'static {
    async fn verify_connection_enrollment(
        &self,
        req: &EnrollmentConfirmationReq,
    ) -> V2Result<EnrollmentConfirmationResp>;
}

// ============================================================================
// 7. Primary Confirmation (`httpenrollmentconfirmation`, h2c Prior Knowledge)
// ============================================================================

async fn send_h2_bytes(
    send_stream: &mut h2::SendStream<Bytes>,
    mut data: Bytes,
) -> V2Result<()> {
    while !data.is_empty() {
        send_stream.reserve_capacity(data.len());
        let cap = std::future::poll_fn(|cx| send_stream.poll_capacity(cx))
            .await
            .ok_or_else(|| V2Error::other("h2 send stream closed before capacity ready"))?
            .map_err(|e| V2Error::protocol(format!("h2 flow control error: {e}")))?;
        if cap == 0 {
            continue;
        }
        let chunk = data.split_to(cap.min(data.len()));
        let eos = data.is_empty();
        send_stream
            .send_data(chunk, eos)
            .map_err(|e| V2Error::protocol(format!("h2 send_data failed: {e}")))?;
    }
    Ok(())
}

/// Serve a single HTTP/2 cleartext (h2c prior-knowledge) enrollment confirmation connection
/// (`httpenrollmentconfirmation/hub.go` + `server.go`).
pub async fn serve_h2c_enrollment_connection<IO>(
    io: IO,
    processor: Arc<ServerEnrollmentProcessor>,
    cancel: CancellationToken,
) -> V2Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut h2_conn = tokio::select! {
        _ = cancel.cancelled() => return Ok(()),
        res = h2::server::handshake(io) => {
            res.map_err(|e| V2Error::protocol(format!("h2c enrollment server handshake failed: {e}")))?
        }
    };

    loop {
        let next = tokio::select! {
            _ = cancel.cancelled() => break,
            item = h2_conn.accept() => item,
        };
        let Some(stream_res) = next else {
            break;
        };
        let (request, mut respond) = match stream_res {
            Ok(pair) => pair,
            Err(e) => {
                tracing::debug!("h2c enrollment server accept error: {e}");
                break;
            }
        };
        let proc_cloned = Arc::clone(&processor);
        tokio::spawn(async move {
            let mut recv_body = request.into_body();
            let mut req_bytes = Vec::new();
            let mut read_err = None;
            while let Some(chunk_res) = recv_body.data().await {
                match chunk_res {
                    Ok(chunk) => {
                        let _ = recv_body.flow_control().release_capacity(chunk.len());
                        if req_bytes.len() + chunk.len() > MAX_ENROLLMENT_BODY_BYTES {
                            read_err = Some((
                                StatusCode::PAYLOAD_TOO_LARGE,
                                "enrollment request body exceeds limit".to_owned(),
                            ));
                            break;
                        }
                        req_bytes.extend_from_slice(&chunk);
                    }
                    Err(e) => {
                        read_err = Some((
                            StatusCode::INTERNAL_SERVER_ERROR,
                            format!("failed to read request body: {e}"),
                        ));
                        break;
                    }
                }
            }

            if let Some((status, msg)) = read_err {
                let body = Bytes::from(msg);
                if let Ok(resp) = Response::builder()
                    .status(status)
                    .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
                    .header(header::CONTENT_LENGTH, body.len().to_string())
                    .body(())
                {
                    if let Ok(mut send) = respond.send_response(resp, body.is_empty()) {
                        if !body.is_empty() {
                            let _ = send_h2_bytes(&mut send, body).await;
                        }
                    }
                }
                return;
            }

            let enrollment_req = match EnrollmentConfirmationReq::decode(req_bytes.as_slice()) {
                Ok(r) => r,
                Err(e) => {
                    let body = Bytes::from(format!("failed to decode request: {e}"));
                    if let Ok(resp) = Response::builder()
                        .status(StatusCode::BAD_REQUEST)
                        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
                        .header(header::CONTENT_LENGTH, body.len().to_string())
                        .body(())
                    {
                        if let Ok(mut send) = respond.send_response(resp, false) {
                            let _ = send_h2_bytes(&mut send, body).await;
                        }
                    }
                    return;
                }
            };

            let enrollment_resp = match proc_cloned.verify(&enrollment_req) {
                Ok(r) => r,
                Err(e) => {
                    let body = Bytes::from(format!("failed to verify enrollment: {e}"));
                    if let Ok(resp) = Response::builder()
                        .status(StatusCode::INTERNAL_SERVER_ERROR)
                        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
                        .header(header::CONTENT_LENGTH, body.len().to_string())
                        .body(())
                    {
                        if let Ok(mut send) = respond.send_response(resp, false) {
                            let _ = send_h2_bytes(&mut send, body).await;
                        }
                    }
                    return;
                }
            };

            let resp_bytes = Bytes::from(enrollment_resp.encode_to_vec());
            let eos = resp_bytes.is_empty();
            if let Ok(http_resp) = Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .header(header::CONTENT_LENGTH, resp_bytes.len().to_string())
                .body(())
            {
                if let Ok(mut send) = respond.send_response(http_resp, eos) {
                    if !eos {
                        let _ = send_h2_bytes(&mut send, resp_bytes).await;
                    }
                }
            }
        });
    }
    Ok(())
}

/// Virtual `OutboundHandler` registered under `config.primary_ingress_outbound` in `OutboundManager`
/// (`tlsmirror/server/server.go:150-191` + `outbound.go`).
pub struct PrimaryIngressOutbound {
    tag: String,
    processor: Arc<ServerEnrollmentProcessor>,
    cancel: CancellationToken,
    closed: AtomicBool,
}

impl PrimaryIngressOutbound {
    pub fn new(
        tag: impl Into<String>,
        processor: Arc<ServerEnrollmentProcessor>,
        cancel: CancellationToken,
    ) -> Self {
        Self {
            tag: tag.into(),
            processor,
            cancel,
            closed: AtomicBool::new(false),
        }
    }
}

#[async_trait]
impl OutboundHandler for PrimaryIngressOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn start(&self) -> V2Result<()> {
        self.closed.store(false, Ordering::Release);
        Ok(())
    }

    async fn close(&self) -> V2Result<()> {
        self.closed.store(true, Ordering::Release);
        self.cancel.cancel();
        Ok(())
    }

    async fn dispatch(&self, _ctx: SessionContext, link: Link) -> V2Result<()> {
        if self.closed.load(Ordering::Acquire) || self.cancel.is_cancelled() {
            return Err(V2Error::other("primary enrollment ingress outbound closed"));
        }
        let stream = LinkAsyncStream::new(link);
        serve_h2c_enrollment_connection(stream, Arc::clone(&self.processor), self.cancel.clone())
            .await
    }
}

/// Custom dial callback type used for unit testing `PrimaryHttpEnrollmentClient`.
pub type PrimaryDialFn = Arc<
    dyn Fn(
            Destination,
            SessionContext,
        ) -> Pin<Box<dyn Future<Output = V2Result<BoxedTransportStream>> + Send>>
        + Send
        + Sync,
>;

struct H2ControlClient {
    sender: h2::client::SendRequest<Bytes>,
    conn_cancel: CancellationToken,
}

impl H2ControlClient {
    fn abort(&self) {
        self.conn_cancel.cancel();
    }
}

struct PendingDialGuard<'a> {
    counter: &'a AtomicUsize,
}

impl Drop for PendingDialGuard<'_> {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Persistent single-connection h2c primary confirmation client
/// (`httpenrollmentconfirmation/client.go` + `clientbuilder.go`).
pub struct PrimaryHttpEnrollmentClient {
    server_identifier: [u8; 16],
    control_host: String,
    primary_egress_outbound: String,
    env: TransportEnv,
    instance: InstanceHandle,
    custom_dialer: Option<PrimaryDialFn>,
    current_conn: Mutex<Option<Arc<H2ControlClient>>>,
    pending_new_conn: AtomicUsize,
    cancel: CancellationToken,
}

impl PrimaryHttpEnrollmentClient {
    pub fn new(
        server_identifier: [u8; 16],
        primary_egress_outbound: String,
        env: TransportEnv,
        instance: InstanceHandle,
    ) -> Self {
        let control_host = control_hostname_for_server_id(&server_identifier);
        let cancel = env.instance_cancel().child_token();
        Self {
            server_identifier,
            control_host,
            primary_egress_outbound,
            env,
            instance,
            custom_dialer: None,
            current_conn: Mutex::new(None),
            pending_new_conn: AtomicUsize::new(0),
            cancel,
        }
    }

    pub fn with_custom_dialer(
        server_identifier: [u8; 16],
        dialer: PrimaryDialFn,
    ) -> Self {
        let control_host = control_hostname_for_server_id(&server_identifier);
        Self {
            server_identifier,
            control_host,
            primary_egress_outbound: String::new(),
            env: TransportEnv::standalone(),
            instance: InstanceHandle::detached(),
            custom_dialer: Some(dialer),
            current_conn: Mutex::new(None),
            pending_new_conn: AtomicUsize::new(0),
            cancel: CancellationToken::new(),
        }
    }

    pub fn is_creating_secondary_new_connection(&self) -> bool {
        self.pending_new_conn.load(Ordering::Acquire) >= 1
    }

    pub fn close(&self) {
        self.cancel.cancel();
        if let Some(conn) = self.current_conn.lock().take() {
            conn.abort();
        }
    }

    fn resolve_primary_egress_tag(&self) -> V2Result<(String, bool)> {
        if !self.primary_egress_outbound.is_empty() {
            return Ok((self.primary_egress_outbound.clone(), false));
        }
        let raw_proxy_tag = self.env.proxy_tag();
        if raw_proxy_tag.is_empty() {
            return Err(V2Error::config(
                "primary enrollment confirmation requires primary_egress_outbound or TransportEnv proxy_tag",
            ));
        }
        if let Some(om) = self.instance.get_feature::<dyn OutboundManager>() {
            if om.get_handler(raw_proxy_tag).is_some() {
                return Ok((raw_proxy_tag.to_owned(), true));
            }
            if let Some(stripped) = raw_proxy_tag.strip_prefix('o') {
                if !stripped.is_empty() && om.get_handler(stripped).is_some() {
                    return Ok((stripped.to_owned(), true));
                }
            }
        }
        let candidate = raw_proxy_tag
            .strip_prefix('o')
            .filter(|s| !s.is_empty())
            .unwrap_or(raw_proxy_tag);
        Ok((candidate.to_owned(), true))
    }

    async fn dial_primary_stream(&self) -> V2Result<BoxedTransportStream> {
        let dest = Destination::tcp(
            Address::Domain(Arc::from(self.control_host.as_str())),
            ENROLLMENT_CONTROL_PORT,
        );
        if let Some(dialer) = &self.custom_dialer {
            let mut ctx = SessionContext::new();
            if self.primary_egress_outbound.is_empty() {
                set_secondary_loopback_protection(&mut ctx, &self.server_identifier);
            } else {
                set_loopback_protection(&mut ctx, &self.server_identifier);
            }
            return dialer(dest, ctx).await;
        }

        let (tag, is_self_dial) = self.resolve_primary_egress_tag()?;
        let mut dial_ctx = SessionContext::new();
        if is_self_dial {
            set_secondary_loopback_protection(&mut dial_ctx, &self.server_identifier);
        } else {
            set_loopback_protection(&mut dial_ctx, &self.server_identifier);
        }
        let (stream, _meta) =
            tagged::dial_tagged_outbound(&dial_ctx, dest, &tag, &self.instance).await?;
        Ok(stream)
    }

    async fn open_h2_client(&self) -> V2Result<Arc<H2ControlClient>> {
        let stream = tokio::time::timeout(ENROLLMENT_PRIMARY_TIMEOUT, self.dial_primary_stream())
            .await
            .map_err(|_| V2Error::Timeout)??;
        let (sender, h2_conn) =
            tokio::time::timeout(ENROLLMENT_PRIMARY_TIMEOUT, h2::client::handshake(stream))
                .await
                .map_err(|_| V2Error::Timeout)?
                .map_err(|e| V2Error::protocol(format!("h2c enrollment handshake failed: {e}")))?;

        let conn_cancel = self.cancel.child_token();
        let driver_cancel = conn_cancel.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = driver_cancel.cancelled() => {}
                res = h2_conn => {
                    if let Err(e) = res {
                        tracing::debug!("h2c enrollment control connection closed: {e}");
                    }
                }
            }
        });

        let client = Arc::new(H2ControlClient {
            sender,
            conn_cancel,
        });
        let mut g = self.current_conn.lock();
        if let Some(prev) = g.replace(Arc::clone(&client)) {
            prev.abort();
        }
        Ok(client)
    }

    fn invalidate_if_current(&self, failed: &Arc<H2ControlClient>) {
        let mut g = self.current_conn.lock();
        if g.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, failed)) {
            if let Some(old) = g.take() {
                old.abort();
            }
        }
    }

    async fn send_over_h2(
        &self,
        client: &Arc<H2ControlClient>,
        req: &EnrollmentConfirmationReq,
    ) -> V2Result<EnrollmentConfirmationResp> {
        let server_host = if req.server_identifier.is_empty() {
            self.control_host.clone()
        } else {
            control_hostname_for_server_id(&req.server_identifier)
        };
        let uri: Uri = format!("http://{server_host}/")
            .parse()
            .map_err(|e| V2Error::protocol(format!("invalid enrollment control URI: {e}")))?;
        let req_bytes = Bytes::from(req.encode_to_vec());
        let eos = req_bytes.is_empty();

        let fut = async move {
            let mut ready = client
                .sender
                .clone()
                .ready()
                .await
                .map_err(|e| V2Error::protocol(format!("h2c sender not ready: {e}")))?;
            let http_req = Request::builder()
                .method(Method::POST)
                .uri(uri)
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .header(header::CONTENT_LENGTH, req_bytes.len().to_string())
                .body(())
                .map_err(|e| V2Error::protocol(format!("failed to build h2c request: {e}")))?;
            let (resp_fut, mut send_stream) = ready
                .send_request(http_req, eos)
                .map_err(|e| V2Error::protocol(format!("failed to send h2c request: {e}")))?;
            if !eos {
                send_h2_bytes(&mut send_stream, req_bytes).await?;
            }
            let response = resp_fut
                .await
                .map_err(|e| V2Error::protocol(format!("h2c response error: {e}")))?;
            if response.status() != StatusCode::OK {
                return Err(V2Error::protocol(format!(
                    "unexpected primary enrollment HTTP status: {}",
                    response.status()
                )));
            }
            let mut recv_body = response.into_body();
            let mut out = Vec::new();
            while let Some(chunk_res) = recv_body.data().await {
                let chunk = chunk_res
                    .map_err(|e| V2Error::protocol(format!("h2c response body read error: {e}")))?;
                let _ = recv_body.flow_control().release_capacity(chunk.len());
                if out.len() + chunk.len() > MAX_ENROLLMENT_BODY_BYTES {
                    return Err(V2Error::protocol(
                        "primary enrollment response exceeds size limit",
                    ));
                }
                out.extend_from_slice(&chunk);
            }
            EnrollmentConfirmationResp::decode(out.as_slice()).map_err(|e| {
                V2Error::protocol(format!(
                    "failed to decode EnrollmentConfirmationResp: {e}"
                ))
            })
        };

        tokio::time::timeout(ENROLLMENT_PRIMARY_TIMEOUT, fut)
            .await
            .map_err(|_| V2Error::Timeout)?
    }
}

#[async_trait]
impl EnrollmentConfirmor for PrimaryHttpEnrollmentClient {
    async fn verify_connection_enrollment(
        &self,
        req: &EnrollmentConfirmationReq,
    ) -> V2Result<EnrollmentConfirmationResp> {
        if self.cancel.is_cancelled() {
            return Err(V2Error::other("primary enrollment client closed"));
        }
        if self.is_creating_secondary_new_connection() {
            return Err(V2Error::protocol(
                "another connection is being established, cannot create a secondary connection",
            ));
        }

        let existing_opt = { self.current_conn.lock().clone() };
        if let Some(existing) = existing_opt {
            match self.send_over_h2(&existing, req).await {
                Ok(resp) => return Ok(resp),
                Err(e) => {
                    self.invalidate_if_current(&existing);
                    return Err(e);
                }
            }
        }

        let prev = self.pending_new_conn.fetch_add(1, Ordering::AcqRel);
        let _guard = PendingDialGuard {
            counter: &self.pending_new_conn,
        };
        if prev >= 1 {
            return Err(V2Error::protocol(
                "another connection is being established, cannot create a secondary connection",
            ));
        }

        let cached_opt = { self.current_conn.lock().clone() };
        let client = match cached_opt {
            Some(c) => c,
            None => self.open_h2_client().await?,
        };
        match self.send_over_h2(&client, req).await {
            Ok(resp) => Ok(resp),
            Err(e) => {
                self.invalidate_if_current(&client);
                Err(e)
            }
        }
    }
}

// ============================================================================
// 8. Self-Contained `httprt` Helper & Bootstrap RoundTripper Confirmation
// ============================================================================

/// Parse Go `v2net.ParseDestination` address strings (`"127.0.0.1:8080"`, `"tcp:[::1]:443"`, `"example.com:443"`).
pub fn parse_enrollment_destination(raw: &str) -> V2Result<Destination> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("tcp:")
        .or_else(|| trimmed.strip_prefix("TCP:"))
        .unwrap_or(trimmed);
    if stripped.is_empty() {
        return Err(V2Error::config("empty enrollment destination address"));
    }
    if let Ok(sa) = stripped.parse::<SocketAddr>() {
        return Ok(Destination::tcp(Address::Ip(sa.ip()), sa.port()));
    }
    let (host, port_str) = if let Some(rest) = stripped.strip_prefix('[') {
        let (h, p) = rest
            .split_once("]:")
            .ok_or_else(|| V2Error::config(format!("invalid bracketed IPv6 dest `{raw}`")))?;
        (h, p)
    } else {
        stripped
            .rsplit_once(':')
            .ok_or_else(|| V2Error::config(format!("missing port in dest `{raw}`")))?
    };
    let port: u16 = port_str
        .parse()
        .map_err(|_| V2Error::config(format!("invalid port `{port_str}` in dest `{raw}`")))?;
    if host.is_empty() {
        return Err(V2Error::config(format!("empty host in dest `{raw}`")));
    }
    Ok(Destination::tcp(Address::parse(host), port))
}

async fn dial_with_optional_security(
    dest: Destination,
    outbound_tag: &str,
    security_config: Option<&Any>,
    loopback_server_id: Option<&[u8]>,
    env: &TransportEnv,
    instance: &InstanceHandle,
) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
    let mut dial_ctx = SessionContext::new();
    if let Some(sid) = loopback_server_id {
        set_loopback_protection(&mut dial_ctx, sid);
    }

    let (stream, meta) = if !outbound_tag.is_empty() {
        tagged::dial_tagged_outbound(&dial_ctx, dest.clone(), outbound_tag, instance).await?
    } else {
        let tcp = sockopt::dial_tcp_with_sockopt(&dial_ctx, &dest, None, instance).await?;
        let meta = ConnectionMeta {
            local_addr: tcp.local_addr().ok(),
            remote_addr: tcp.peer_addr().ok(),
            ..Default::default()
        };
        (Box::new(tcp) as BoxedTransportStream, meta)
    };

    let Some(sec_any) = security_config else {
        return Ok((stream, meta));
    };
    let bare = strip_type_url(&sec_any.type_url);
    if bare.is_empty() || bare.eq_ignore_ascii_case("none") {
        return Ok((stream, meta));
    }

    let sni_fallback = dest.address.as_domain();
    if let Some(reg) = instance.registry() {
        if let Some(sec_engine) = reg.get_security(bare) {
            return sec_engine
                .wrap_client(stream, meta, sec_any, sni_fallback, env, instance)
                .await;
        }
    }
    if bare == TlsConfig::full_name() || bare.eq_ignore_ascii_case("tls") {
        return tls::TlsSecurityEngine::new()
            .wrap_client(stream, meta, sec_any, sni_fallback, env, instance)
            .await;
    }
    Err(V2Error::NotFound(format!(
        "security engine `{bare}` not registered for bootstrap enrollment"
    )))
}

fn resolve_httprt_target(
    httprt_cfg: &HttpRtClientConfig,
    dest: &Destination,
) -> V2Result<(String, String, bool)> {
    let raw_url = httprt_cfg
        .http
        .as_ref()
        .map(|h| format!("{}{}", h.url_prefix, h.path))
        .unwrap_or_default();

    let default_authority = match &dest.address {
        Address::Ip(ip) if ip.is_ipv6() => format!("[{ip}]:{}", dest.port),
        Address::Ip(ip) => format!("{ip}:{}", dest.port),
        Address::Domain(d) => format!("{d}:{}", dest.port),
    };

    if raw_url.is_empty() {
        return Ok((default_authority, "/".to_owned(), false));
    }

    if let Ok(parsed) = Url::parse(&raw_url) {
        let is_https = parsed.scheme().eq_ignore_ascii_case("https");
        if parsed.scheme().eq_ignore_ascii_case("http") && !httprt_cfg.allow_http {
            return Err(V2Error::config(
                "plain HTTP bootstrap roundtripper disallowed when httprt allow_http is false",
            ));
        }
        let authority = match (parsed.host_str(), parsed.port()) {
            (Some(h), Some(p)) => format!("{h}:{p}"),
            (Some(h), None) => h.to_owned(),
            (None, _) => default_authority,
        };
        let mut path_and_q = if parsed.path().is_empty() {
            "/".to_owned()
        } else {
            parsed.path().to_owned()
        };
        if let Some(q) = parsed.query() {
            path_and_q.push('?');
            path_and_q.push_str(q);
        }
        return Ok((authority, path_and_q, is_https));
    }

    let path = if raw_url.starts_with('/') {
        raw_url
    } else {
        format!("/{raw_url}")
    };
    Ok((default_authority, path, false))
}

/// Perform a single Go-compatible `httprt` POST round-trip carrying `X-Session-ID: <URL_SAFE_NO_PAD(tag)>`.
pub async fn httprt_post_roundtrip(
    httprt_cfg: &HttpRtClientConfig,
    dest: &Destination,
    stream: BoxedTransportStream,
    meta: &ConnectionMeta,
    connection_tag: &[u8],
    body: Vec<u8>,
    timeout: Duration,
) -> V2Result<Vec<u8>> {
    let (authority, path_and_q, is_https) = resolve_httprt_target(httprt_cfg, dest)?;
    let session_id = BASE64_URL_NOPAD.encode(connection_tag);
    let use_h2 = meta.negotiated_alpn.as_deref() == Some("h2");
    let body_len = body.len();

    let fut = async move {
        let response = if use_h2 {
            let scheme = if is_https { "https" } else { "http" };
            let uri: Uri = format!("{scheme}://{authority}{path_and_q}")
                .parse()
                .map_err(|e| V2Error::protocol(format!("invalid httprt H2 URI: {e}")))?;
            let (mut sender, conn) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                    .await
                    .map_err(|e| V2Error::protocol(format!("httprt H2 handshake failed: {e}")))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let req = Request::builder()
                .method(Method::POST)
                .uri(uri)
                .header("X-Session-ID", session_id)
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .header(header::CONTENT_LENGTH, body_len.to_string())
                .body(Full::new(Bytes::from(body)))
                .map_err(|e| V2Error::protocol(format!("httprt H2 request build failed: {e}")))?;
            sender
                .send_request(req)
                .await
                .map_err(|e| V2Error::protocol(format!("httprt H2 send failed: {e}")))?
        } else {
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
                .await
                .map_err(|e| V2Error::protocol(format!("httprt H1 handshake failed: {e}")))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let req = Request::builder()
                .method(Method::POST)
                .uri(path_and_q)
                .header(header::HOST, authority)
                .header("X-Session-ID", session_id)
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .header(header::CONTENT_LENGTH, body_len.to_string())
                .body(Full::new(Bytes::from(body)))
                .map_err(|e| V2Error::protocol(format!("httprt H1 request build failed: {e}")))?;
            sender
                .send_request(req)
                .await
                .map_err(|e| V2Error::protocol(format!("httprt H1 send failed: {e}")))?
        };

        if response.status() != StatusCode::OK {
            return Err(V2Error::protocol(format!(
                "httprt enrollment unexpected HTTP status: {}",
                response.status()
            )));
        }
        let limited = Limited::new(response.into_body(), MAX_ENROLLMENT_BODY_BYTES);
        let collected = limited
            .collect()
            .await
            .map_err(|e| V2Error::protocol(format!("httprt response body read failed: {e}")))?;
        Ok(collected.to_bytes().to_vec())
    };

    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| V2Error::Timeout)?
}

/// Decode `round_tripper_client` Any as `httprt::ClientConfig`.
fn decode_httprt_client_config(any_opt: Option<&Any>) -> V2Result<HttpRtClientConfig> {
    let any = any_opt.ok_or_else(|| {
        V2Error::config("missing round_tripper_client in roundtripperenrollmentconfirmation config")
    })?;
    let bare = strip_type_url(&any.type_url);
    if bare == HttpRtClientConfig::full_name() || bare.eq_ignore_ascii_case("httprt") {
        HttpRtClientConfig::decode(any.value.as_slice())
            .map_err(|e| V2Error::config(format!("invalid httprt ClientConfig: {e}")))
    } else {
        Err(V2Error::Unsupported(format!(
            "unsupported round_tripper_client type `{bare}` (expected httprt.ClientConfig)"
        )))
    }
}

/// Decode `round_tripper_server` Any as `httprt::ServerConfig`.
fn decode_httprt_server_config(any_opt: Option<&Any>) -> V2Result<HttpRtServerConfig> {
    let any = any_opt.ok_or_else(|| {
        V2Error::config("missing round_tripper_server in roundtripperenrollmentconfirmation config")
    })?;
    let bare = strip_type_url(&any.type_url);
    if bare == HttpRtServerConfig::full_name() || bare.eq_ignore_ascii_case("httprt") {
        HttpRtServerConfig::decode(any.value.as_slice())
            .map_err(|e| V2Error::config(format!("invalid httprt ServerConfig: {e}")))
    } else {
        Err(V2Error::Unsupported(format!(
            "unsupported round_tripper_server type `{bare}` (expected httprt.ServerConfig)"
        )))
    }
}

/// Bootstrap RoundTripper confirmation client (`roundtripperenrollmentconfirmation/client.go`).
pub struct RoundTripperEnrollmentClient {
    config: RttClientConfig,
    httprt_cfg: HttpRtClientConfig,
    client_temporary_identifier: [u8; 16],
    default_outbound_tag: String,
    server_identifier: [u8; 16],
    env: TransportEnv,
    instance: InstanceHandle,
}

impl RoundTripperEnrollmentClient {
    pub fn new(
        config: RttClientConfig,
        default_outbound_tag: String,
        server_identifier: [u8; 16],
        env: TransportEnv,
        instance: InstanceHandle,
    ) -> V2Result<Self> {
        let httprt_cfg = decode_httprt_client_config(config.round_tripper_client.as_ref())?;
        // Validate destination syntax eagerly.
        let _ = parse_enrollment_destination(&config.dest)?;
        let mut client_temporary_identifier = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut client_temporary_identifier);
        Ok(Self {
            config,
            httprt_cfg,
            client_temporary_identifier,
            default_outbound_tag,
            server_identifier,
            env,
            instance,
        })
    }
}

#[async_trait]
impl EnrollmentConfirmor for RoundTripperEnrollmentClient {
    async fn verify_connection_enrollment(
        &self,
        req: &EnrollmentConfirmationReq,
    ) -> V2Result<EnrollmentConfirmationResp> {
        let server_id_bytes: &[u8] = if !self.config.server_identity.is_empty() {
            &self.config.server_identity
        } else {
            &req.server_identifier
        };
        let mut reply_address_tag = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut reply_address_tag);

        let mut connection_tag = Vec::with_capacity(16 + server_id_bytes.len());
        connection_tag.extend_from_slice(&reply_address_tag);
        connection_tag.extend_from_slice(server_id_bytes);

        let mut wire_req = req.clone();
        wire_req.client_identifier = self.client_temporary_identifier.to_vec();
        wire_req.reply_address_tag = reply_address_tag.to_vec();

        let dest = parse_enrollment_destination(&self.config.dest)?;
        let effective_outbound = if !self.config.outbound_tag.is_empty() {
            self.config.outbound_tag.as_str()
        } else {
            self.default_outbound_tag.as_str()
        };

        let (stream, meta) = dial_with_optional_security(
            dest.clone(),
            effective_outbound,
            self.config.security_config.as_ref(),
            Some(&self.server_identifier),
            &self.env,
            &self.instance,
        )
        .await?;

        let resp_bytes = httprt_post_roundtrip(
            &self.httprt_cfg,
            &dest,
            stream,
            &meta,
            &connection_tag,
            wire_req.encode_to_vec(),
            ENROLLMENT_BOOTSTRAP_TIMEOUT,
        )
        .await?;

        EnrollmentConfirmationResp::decode(resp_bytes.as_slice()).map_err(|e| {
            V2Error::protocol(format!(
                "failed to decode bootstrap EnrollmentConfirmationResp: {e}"
            ))
        })
    }
}

/// Spawn a forward bootstrap `httprt` enrollment confirmation server
/// (`roundtripperenrollmentconfirmation/server.go`).
pub async fn start_roundtripper_bootstrap_server(
    config: &RttServerConfig,
    processor: Arc<ServerEnrollmentProcessor>,
    cancel: CancellationToken,
) -> V2Result<SocketAddr> {
    let httprt_cfg = decode_httprt_server_config(config.round_tripper_server.as_ref())?;
    let listen_dest = parse_enrollment_destination(&config.listen)?;
    let sa = tcp::bind_destination_to_socket_addr(&listen_dest);
    let listener = TcpListener::bind(sa).await?;
    let local_addr = listener.local_addr()?;
    let no_decoding = httprt_cfg.no_decoding_session_tag;

    tokio::spawn(async move {
        loop {
            let accept_res = tokio::select! {
                _ = cancel.cancelled() => break,
                res = listener.accept() => res,
            };
            let Ok((tcp_stream, _peer)) = accept_res else {
                continue;
            };
            let _ = tcp_stream.set_nodelay(true);
            let proc_c = Arc::clone(&processor);
            let conn_cancel = cancel.child_token();
            tokio::spawn(async move {
                let service = service_fn(move |req: Request<Incoming>| {
                    let proc_req = Arc::clone(&proc_c);
                    async move {
                        let session_hdr = req
                            .headers()
                            .get("X-Session-ID")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        if !no_decoding && !session_hdr.is_empty() {
                            if BASE64_URL_NOPAD.decode(session_hdr).is_err() {
                                return Ok::<_, hyper::Error>(
                                    Response::builder()
                                        .status(StatusCode::BAD_REQUEST)
                                        .body(Full::new(Bytes::from_static(
                                            b"invalid X-Session-ID",
                                        )))
                                        .unwrap(),
                                );
                            }
                        }

                        let body_bytes = match Limited::new(req.into_body(), MAX_ENROLLMENT_BODY_BYTES)
                            .collect()
                            .await
                        {
                            Ok(c) => c.to_bytes(),
                            Err(_) => {
                                return Ok(Response::builder()
                                    .status(StatusCode::BAD_REQUEST)
                                    .body(Full::new(Bytes::from_static(
                                        b"failed to read request body",
                                    )))
                                    .unwrap());
                            }
                        };

                        let enrollment_req =
                            match EnrollmentConfirmationReq::decode(body_bytes.as_ref()) {
                                Ok(r) => r,
                                Err(_) => {
                                    return Ok(Response::builder()
                                        .status(StatusCode::BAD_REQUEST)
                                        .body(Full::new(Bytes::from_static(
                                            b"invalid EnrollmentConfirmationReq",
                                        )))
                                        .unwrap());
                                }
                            };

                        match proc_req.verify(&enrollment_req) {
                            Ok(resp) => {
                                let out = Bytes::from(resp.encode_to_vec());
                                Ok(Response::builder()
                                    .status(StatusCode::OK)
                                    .header(header::CONTENT_TYPE, "application/octet-stream")
                                    .header(header::CONTENT_LENGTH, out.len().to_string())
                                    .body(Full::new(out))
                                    .unwrap())
                            }
                            Err(_) => Ok(Response::builder()
                                .status(StatusCode::INTERNAL_SERVER_ERROR)
                                .body(Full::new(Bytes::from_static(
                                    b"enrollment verification failed",
                                )))
                                .unwrap()),
                        }
                    }
                });

                let builder = HyperAutoServerBuilder::new(TokioExecutor::new());
                let conn_fut = builder.serve_connection(TokioIo::new(tcp_stream), service);
                tokio::pin!(conn_fut);
                tokio::select! {
                    _ = conn_cancel.cancelled() => {
                        conn_fut.as_mut().graceful_shutdown();
                    }
                    _ = &mut conn_fut => {}
                }
            });
        }
    });

    Ok(local_addr)
}

/// Start a NAT-friendly inverse-role bootstrap server polling task
/// (`roundtripperenrollmentconfirmation/serverinverserole.go`).
pub fn start_roundtripper_inverse_role_server(
    config: RttServerInverseRoleConfig,
    processor: Arc<ServerEnrollmentProcessor>,
    env: TransportEnv,
    instance: InstanceHandle,
    cancel: CancellationToken,
) -> V2Result<()> {
    let httprt_cfg = decode_httprt_client_config(config.round_tripper_client.as_ref())?;
    let dest = parse_enrollment_destination(&config.dest)?;

    tokio::spawn(async move {
        while !cancel.is_cancelled() {
            let poll_res = tokio::select! {
                _ = cancel.cancelled() => break,
                res = poll_once_inverse_role(
                    &config,
                    &httprt_cfg,
                    &dest,
                    &processor,
                    &env,
                    &instance,
                ) => res,
            };
            if let Err(e) = poll_res {
                tracing::debug!("TLSMirror inverse-role enrollment poll error: {e}");
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = tokio::time::sleep(Duration::from_millis(200)) => {}
                }
            }
        }
    });

    Ok(())
}

async fn poll_once_inverse_role(
    config: &RttServerInverseRoleConfig,
    httprt_cfg: &HttpRtClientConfig,
    dest: &Destination,
    processor: &ServerEnrollmentProcessor,
    env: &TransportEnv,
    instance: &InstanceHandle,
) -> V2Result<()> {
    // 1. Poll relay with ConnectionTag = server_identity, empty body.
    let (poll_stream, poll_meta) = dial_with_optional_security(
        dest.clone(),
        &config.outbound_tag,
        config.security_config.as_ref(),
        None,
        env,
        instance,
    )
    .await?;
    let req_bytes = httprt_post_roundtrip(
        httprt_cfg,
        dest,
        poll_stream,
        &poll_meta,
        &config.server_identity,
        Vec::new(),
        ENROLLMENT_INVERSE_POLL_TIMEOUT,
    )
    .await?;

    if req_bytes.is_empty() {
        // Relay long-poll returned cleanly with no pending request; loop immediately.
        return Ok(());
    }

    let enrollment_req = EnrollmentConfirmationReq::decode(req_bytes.as_slice()).map_err(|e| {
        V2Error::protocol(format!(
            "inverse-role server failed to decode EnrollmentConfirmationReq: {e}"
        ))
    })?;
    let enrollment_resp = processor.verify(&enrollment_req)?;
    let resp_bytes = enrollment_resp.encode_to_vec();

    // 2. Post verification response back with ConnectionTag = server_identity || req.reply_address_tag.
    let mut reply_tag =
        Vec::with_capacity(config.server_identity.len() + enrollment_req.reply_address_tag.len());
    reply_tag.extend_from_slice(&config.server_identity);
    reply_tag.extend_from_slice(&enrollment_req.reply_address_tag);

    let (reply_stream, reply_meta) = dial_with_optional_security(
        dest.clone(),
        &config.outbound_tag,
        config.security_config.as_ref(),
        None,
        env,
        instance,
    )
    .await?;
    let _ = httprt_post_roundtrip(
        httprt_cfg,
        dest,
        reply_stream,
        &reply_meta,
        &reply_tag,
        resp_bytes,
        ENROLLMENT_BOOTSTRAP_TIMEOUT,
    )
    .await?;
    Ok(())
}

// ============================================================================
// 9. Composite Client & Server Enrollment Runtimes
// ============================================================================

/// Client-side composite enrollment confirmor (`mirrorenrollment/client.go`):
/// tries primary h2c confirmation first; returns immediately on any `Ok(resp)` (even when
/// `resp.enrolled == false`!), and falls back to bootstrap confirmors ONLY on transport error.
pub struct ClientEnrollmentConfirmor {
    server_identifier: [u8; 16],
    primary: Arc<dyn EnrollmentConfirmor>,
    primary_h2c: Option<Arc<PrimaryHttpEnrollmentClient>>,
    bootstraps: Vec<Arc<dyn EnrollmentConfirmor>>,
}

impl ClientEnrollmentConfirmor {
    pub fn new(
        primary_key: &[u8],
        config: &EnrollmentConfig,
        env: &TransportEnv,
        instance: &InstanceHandle,
    ) -> V2Result<Self> {
        let server_identifier = derive_enrollment_server_identifier(primary_key)?;
        let primary_h2c = Arc::new(PrimaryHttpEnrollmentClient::new(
            server_identifier,
            config.primary_egress_outbound.clone(),
            env.clone(),
            instance.clone(),
        ));

        let mut egress_anys = config.bootstrap_egress_config.clone();
        for link in &config.bootstrap_egress_url {
            let decoded = any_from_link(link)?;
            egress_anys.push(decoded);
        }

        let mut bootstraps: Vec<Arc<dyn EnrollmentConfirmor>> =
            Vec::with_capacity(egress_anys.len());
        for any in &egress_anys {
            let bare = strip_type_url(&any.type_url);
            if bare == RttClientConfig::full_name() {
                let rtt_cfg = unpack_any::<RttClientConfig>(any)?;
                let client = RoundTripperEnrollmentClient::new(
                    rtt_cfg,
                    config.bootstrap_egress_outbound.clone(),
                    server_identifier,
                    env.clone(),
                    instance.clone(),
                )?;
                bootstraps.push(Arc::new(client));
            } else {
                return Err(V2Error::Unsupported(format!(
                    "unsupported bootstrap egress confirmation config type `{bare}`"
                )));
            }
        }

        Ok(Self {
            server_identifier,
            primary: Arc::clone(&primary_h2c) as Arc<dyn EnrollmentConfirmor>,
            primary_h2c: Some(primary_h2c),
            bootstraps,
        })
    }

    /// Construct a confirmor with explicit primary and bootstrap implementations (useful for tests).
    pub fn from_confirmors(
        server_identifier: [u8; 16],
        primary: Arc<dyn EnrollmentConfirmor>,
        bootstraps: Vec<Arc<dyn EnrollmentConfirmor>>,
    ) -> Self {
        Self {
            server_identifier,
            primary,
            primary_h2c: None,
            bootstraps,
        }
    }

    #[inline]
    pub fn server_identifier(&self) -> &[u8; 16] {
        &self.server_identifier
    }

    pub fn close(&self) {
        if let Some(p) = &self.primary_h2c {
            p.close();
        }
    }

    /// Confirm a carrier TLS connection identified by `(client_random, server_random)`.
    pub async fn confirm(
        &self,
        client_random: &[u8; 32],
        server_random: &[u8; 32],
    ) -> V2Result<EnrollmentConfirmationResp> {
        let req = EnrollmentConfirmationReq {
            server_identifier: self.server_identifier.to_vec(),
            carrier_tls_connection_client_random: client_random.to_vec(),
            carrier_tls_connection_server_random: server_random.to_vec(),
            client_identifier: Vec::new(),
            reply_address_tag: Vec::new(),
        };
        self.verify_connection_enrollment(&req).await
    }
}

#[async_trait]
impl EnrollmentConfirmor for ClientEnrollmentConfirmor {
    async fn verify_connection_enrollment(
        &self,
        req: &EnrollmentConfirmationReq,
    ) -> V2Result<EnrollmentConfirmationResp> {
        let mut last_err = match self.primary.verify_connection_enrollment(req).await {
            Ok(resp) => {
                // CRITICAL: return immediately on ANY `Ok(resp)`, even when `!resp.enrolled`!
                return Ok(resp);
            }
            Err(e) => {
                tracing::debug!("TLSMirror primary enrollment confirmation failed: {e}");
                e
            }
        };

        for bs in &self.bootstraps {
            match bs.verify_connection_enrollment(req).await {
                Ok(resp) => return Ok(resp),
                Err(e) => {
                    tracing::debug!("TLSMirror bootstrap enrollment confirmation failed: {e}");
                    last_err = e;
                }
            }
        }

        Err(V2Error::protocol(format!(
            "all enrollment confirmation clients failed: {last_err}"
        )))
    }
}

/// Lifecycle slot stored inside `TransportEnv::transient_storage()` so persistent primary h2c
/// control connections & single-flight anti-reentrancy state are shared across dials!
struct CachedClientEnrollmentSlot {
    cell: tokio::sync::OnceCell<Arc<ClientEnrollmentConfirmor>>,
}

impl CachedClientEnrollmentSlot {
    fn new() -> Self {
        Self {
            cell: tokio::sync::OnceCell::new(),
        }
    }
}

#[async_trait]
impl TransientLifecycle for CachedClientEnrollmentSlot {
    fn as_any(&self) -> &(dyn std::any::Any + Send + Sync) {
        self
    }

    async fn close_transient(&self) -> V2Result<()> {
        if let Some(confirmor) = self.cell.get() {
            confirmor.close();
        }
        Ok(())
    }
}

/// Obtain (or atomically initialize and cache) the `ClientEnrollmentConfirmor` for `(primary_key, cfg)`
/// in `env.transient_storage()`.
pub async fn get_or_create_client_confirmor(
    primary_key: &[u8; 32],
    config: &EnrollmentConfig,
    env: &TransportEnv,
    instance: &InstanceHandle,
) -> V2Result<Arc<ClientEnrollmentConfirmor>> {
    let mut hasher = Sha256::new();
    hasher.update(primary_key);
    hasher.update(config.encode_to_vec());
    let cache_key = format!(
        "tlsmirror-enrollment-client:{}",
        hex::encode(hasher.finalize())
    );

    let slot = env
        .transient_storage()
        .get_or_insert_lifecycle(&cache_key, || Arc::new(CachedClientEnrollmentSlot::new()));

    let confirmor = slot
        .cell
        .get_or_try_init(|| async {
            Ok::<Arc<ClientEnrollmentConfirmor>, V2Error>(Arc::new(
                ClientEnrollmentConfirmor::new(primary_key, config, env, instance)?,
            ))
        })
        .await?;
    Ok(Arc::clone(confirmor))
}

/// Server-side enrollment runtime tying together `ServerEnrollmentProcessor`, optional
/// `PrimaryIngressOutbound`, and all bootstrap forward / inverse-role confirmation listeners.
pub struct ServerEnrollmentRuntime {
    processor: Arc<ServerEnrollmentProcessor>,
    primary_outbound_tag: Option<String>,
    primary_outbound: Option<Arc<PrimaryIngressOutbound>>,
    bootstrap_listen_addrs: Vec<SocketAddr>,
    instance: InstanceHandle,
    cancel: CancellationToken,
    shut_down: AtomicBool,
}

impl ServerEnrollmentRuntime {
    pub async fn start(
        primary_key: &[u8],
        config: &EnrollmentConfig,
        env: &TransportEnv,
        instance: &InstanceHandle,
        cancel: CancellationToken,
    ) -> V2Result<Self> {
        let processor = Arc::new(ServerEnrollmentProcessor::new(primary_key)?);

        let mut primary_outbound_tag = None;
        let mut primary_outbound = None;
        if !config.primary_ingress_outbound.is_empty() {
            if let Some(om) = instance.get_feature::<dyn OutboundManager>() {
                let tag = config.primary_ingress_outbound.clone();
                let handler = Arc::new(PrimaryIngressOutbound::new(
                    tag.clone(),
                    Arc::clone(&processor),
                    cancel.child_token(),
                ));
                handler.start().await?;
                let _ = om.remove_handler(&tag).await;
                om.add_handler(Arc::clone(&handler) as Arc<dyn OutboundHandler>)
                    .await?;
                primary_outbound_tag = Some(tag);
                primary_outbound = Some(handler);
            } else {
                tracing::debug!(
                    "OutboundManager unavailable; skipping registration of PrimaryIngressOutbound `{}`",
                    config.primary_ingress_outbound
                );
            }
        }

        let mut ingress_anys = config.bootstrap_ingress_config.clone();
        for link in &config.bootstrap_ingress_url {
            let decoded = any_from_link(link)?;
            ingress_anys.push(decoded);
        }

        let mut bootstrap_listen_addrs = Vec::new();
        for any in &ingress_anys {
            let bare = strip_type_url(&any.type_url);
            if bare == RttServerConfig::full_name() {
                let srv_cfg = unpack_any::<RttServerConfig>(any)?;
                let addr = start_roundtripper_bootstrap_server(
                    &srv_cfg,
                    Arc::clone(&processor),
                    cancel.child_token(),
                )
                .await?;
                bootstrap_listen_addrs.push(addr);
            } else if bare == RttServerInverseRoleConfig::full_name() {
                let inv_cfg = unpack_any::<RttServerInverseRoleConfig>(any)?;
                start_roundtripper_inverse_role_server(
                    inv_cfg,
                    Arc::clone(&processor),
                    env.clone(),
                    instance.clone(),
                    cancel.child_token(),
                )?;
            } else {
                cancel.cancel();
                return Err(V2Error::Unsupported(format!(
                    "unsupported bootstrap ingress confirmation config type `{bare}`"
                )));
            }
        }

        Ok(Self {
            processor,
            primary_outbound_tag,
            primary_outbound,
            bootstrap_listen_addrs,
            instance: instance.clone(),
            cancel,
            shut_down: AtomicBool::new(false),
        })
    }

    #[inline]
    pub fn processor(&self) -> &Arc<ServerEnrollmentProcessor> {
        &self.processor
    }

    #[inline]
    pub fn bootstrap_listen_addrs(&self) -> &[SocketAddr] {
        &self.bootstrap_listen_addrs
    }

    pub async fn shutdown(&self) {
        if self.shut_down.swap(true, Ordering::AcqRel) {
            return;
        }
        self.cancel.cancel();
        if let Some(ref handler) = self.primary_outbound {
            let _ = handler.close().await;
        }
        if let (Some(ref tag), Some(om)) = (
            &self.primary_outbound_tag,
            self.instance.get_feature::<dyn OutboundManager>(),
        ) {
            let _ = om.remove_handler(tag).await;
        }
    }
}

// ============================================================================
// 10. Comprehensive Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use hmac::{Hmac, Mac};
    use std::collections::HashMap;
    use tokio::sync::mpsc;
    use v2ray_core::features::Feature;
    use v2ray_proto::pack_any;
    use v2ray_proto::v2ray::core::transport::internet::request::roundtripper::httprt::HttpConfig as HttpRtHttpConfig;
    use v2ray_proto::v2ray::core::Config as MasterConfig;

    // --- 1. Enrollment Link Encoding Tests ---

    #[test]
    fn test_enrollment_link_roundtrip_and_strict_validation() {
        let orig = Any {
            type_url: "types.v2fly.org/v2ray.core.transport.internet.tlsmirror.mirrorenrollment.roundtripperenrollmentconfirmation.ClientConfig".into(),
            value: b"sample-payload-bytes".to_vec(),
        };
        let link = link_from_any(&orig);
        assert!(link.starts_with(ENROLLMENT_LINK_PREFIX));
        let decoded = any_from_link(&link).unwrap();
        assert_eq!(decoded, orig);

        // Extra metadata params accepted (matches Go TestAcceptExtraParams)
        let b64 = BASE64_STD.encode(orig.encode_to_vec());
        let with_params = format!("data:{ENROLLMENT_DATA_MIME};v=1;base64;foo=bar,{b64}");
        assert_eq!(any_from_link(&with_params).unwrap(), orig);

        // Reject wrong MIME, uppercase MIME, missing base64 param, legacy scheme, raw base64,
        // unpadded base64, percent-encoded payload, empty link
        assert!(any_from_link("").is_err());
        assert!(any_from_link(&format!("data:application/octet-stream;base64,{b64}")).is_err());
        assert!(any_from_link(&format!(
            "data:{};base64,{b64}",
            ENROLLMENT_DATA_MIME.to_uppercase()
        ))
        .is_err());
        assert!(any_from_link(&format!("data:{ENROLLMENT_DATA_MIME},{b64}")).is_err());
        let unpadded_orig = Any {
            type_url: "type.test/rawurl".into(),
            value: b"raw".to_vec(), // encoded len = 23 (mod 3 == 2 -> requires '=' padding!)
        };
        let raw_url_unpadded = BASE64_URL_NOPAD.encode(unpadded_orig.encode_to_vec());
        assert!(any_from_link(&format!("tlsmirror-enrollment:{raw_url_unpadded}")).is_err());
        assert!(any_from_link(&b64).is_err());
        assert!(any_from_link(&format!("{ENROLLMENT_LINK_PREFIX}{raw_url_unpadded}")).is_err());

        let url_chars_orig = Any {
            type_url: "type.test/urlchars".into(),
            value: vec![0xFB, 0xFF, 0xFE], // base64url emits '-'/'_' instead of '+'/'/'
        };
        let raw_url_chars = BASE64_URL_NOPAD.encode(url_chars_orig.encode_to_vec());
        assert!(any_from_link(&format!("{ENROLLMENT_LINK_PREFIX}{raw_url_chars}")).is_err());
        assert!(any_from_link(&format!("{ENROLLMENT_LINK_PREFIX}%20{b64}")).is_err());
    }

    // --- 2. HKDF-Expand-Only & Base32Hex Hostname Vectors ---

    #[test]
    fn test_hkdf_expand_only_vectors_and_base32hex_hostname() {
        // RFC 4648 Section 10 base32hex lowercase no-pad vectors
        assert_eq!(encode_base32hex_lower_nopad(b""), "");
        assert_eq!(encode_base32hex_lower_nopad(b"f"), "co");
        assert_eq!(encode_base32hex_lower_nopad(b"fo"), "cpng");
        assert_eq!(encode_base32hex_lower_nopad(b"foo"), "cpnmu");
        assert_eq!(encode_base32hex_lower_nopad(b"foob"), "cpnmuog");
        assert_eq!(encode_base32hex_lower_nopad(b"fooba"), "cpnmuoj1");
        assert_eq!(encode_base32hex_lower_nopad(b"foobar"), "cpnmuoj1e8");

        let primary_key = [0x42u8; 32];
        let client_random = [0x11u8; 32];
        let server_random = [0x22u8; 32];

        // Manual RFC 5869 HKDF-Expand (T(1) = HMAC-SHA256(PRK, info || 0x01)[..16])
        let mut combined = [0u8; 96];
        combined[0..32].copy_from_slice(&primary_key);
        combined[32..64].copy_from_slice(&client_random);
        combined[64..96].copy_from_slice(&server_random);

        let req_info = b"v2ray-sp76YMKM-EkGrFUNL-rTJRJMkU:tlsmirror-encryption:connection-enrollment-re78HQNM-CmpRnPbr-PNJVRMhu";
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&combined).unwrap();
        mac.update(req_info);
        mac.update(&[0x01]);
        let expected_req_key: [u8; 16] = mac.finalize().into_bytes()[..16].try_into().unwrap();

        let derived_req_key = derive_enrollment_key_with_client_and_server_random(
            &primary_key,
            &client_random,
            &server_random,
        )
        .unwrap();
        assert_eq!(derived_req_key, expected_req_key);

        // Verify Expand-only differs from Extract+Expand!
        let (_, extracted) = Hkdf::<Sha256>::extract(None, &combined);
        let mut extracted_key = [0u8; 16];
        extracted.expand(req_info, &mut extracted_key).unwrap();
        assert_ne!(derived_req_key, extracted_key);

        // Server identifier derivation vs manual HMAC-SHA256(primary_key, info || 0x01)[..16]
        let sid_info = b"v2ray-sv77RCEY-e8AhYsbD-BmFC7XRK:tlsmirror-secondary:connection-enrollment-server-identifier-av38NNGF-TJvRw7C3-p8KM8yKd";
        let mut mac_sid = <Hmac<Sha256> as Mac>::new_from_slice(&primary_key).unwrap();
        mac_sid.update(sid_info);
        mac_sid.update(&[0x01]);
        let expected_sid: [u8; 16] = mac_sid.finalize().into_bytes()[..16].try_into().unwrap();

        let sid = derive_enrollment_server_identifier(&primary_key).unwrap();
        assert_eq!(sid, expected_sid);

        let host = control_hostname_for_server_id(&sid);
        assert!(host.ends_with(".tlsmirror-controlconnection.v2fly.arpa"));
        let label = host.strip_suffix(ENROLLMENT_CONTROL_HOST_POSTFIX).unwrap();
        assert_eq!(label.len(), 26); // ceil(128 / 5) = 26 base32hex chars
        assert!(label
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'v')));

        // Reject invalid primary key length
        assert!(derive_enrollment_server_identifier(&[0u8; 16]).is_err());
        assert!(
            derive_enrollment_key_with_client_and_server_random(&[0u8; 16], &client_random, &server_random)
                .is_err()
        );
    }

    // --- 3. ServerEnrollmentProcessor & RAII Guard Tests ---

    #[test]
    fn test_server_enrollment_processor_lifecycle_and_raii_drop() {
        let pk = [0xA5u8; 32];
        let sid = derive_enrollment_server_identifier(&pk).unwrap();
        let proc = Arc::new(ServerEnrollmentProcessor::new(&pk).unwrap());
        let cr = [0x10u8; 32];
        let sr = [0x20u8; 32];

        let req = EnrollmentConfirmationReq {
            server_identifier: sid.to_vec(),
            carrier_tls_connection_client_random: cr.to_vec(),
            carrier_tls_connection_server_random: sr.to_vec(),
            ..Default::default()
        };

        // Not yet registered
        assert!(!proc.verify(&req).unwrap().enrolled);
        assert_eq!(proc.active_count(), 0);

        {
            let _guard = proc.register_connection(&cr, &sr).unwrap();
            assert_eq!(proc.active_count(), 1);
            // Duplicate registration rejected
            assert!(proc.register_connection(&cr, &sr).is_err());
            // Enrolled verification succeeds
            assert!(proc.verify(&req).unwrap().enrolled);

            // Wrong server_identifier -> enrolled = false
            let mut bad_sid_req = req.clone();
            bad_sid_req.server_identifier = vec![0xFFu8; 16];
            assert!(!proc.verify(&bad_sid_req).unwrap().enrolled);

            // Unknown randoms -> enrolled = false
            let mut unknown_req = req.clone();
            unknown_req.carrier_tls_connection_server_random = vec![0x99u8; 32];
            assert!(!proc.verify(&unknown_req).unwrap().enrolled);
        }

        // Guard dropped -> automatically removed!
        assert_eq!(proc.active_count(), 0);
        assert!(!proc.verify(&req).unwrap().enrolled);
    }

    // --- 4. Primary h2c Confirmation Client <-> Server Loopback ---

    struct TestOutboundManager {
        handlers: Mutex<HashMap<String, Arc<dyn OutboundHandler>>>,
    }

    impl TestOutboundManager {
        fn new() -> Self {
            Self {
                handlers: Mutex::new(HashMap::new()),
            }
        }
    }

    impl Feature for TestOutboundManager {
        fn name(&self) -> &'static str {
            "test-outbound-manager"
        }
    }

    #[async_trait]
    impl OutboundManager for TestOutboundManager {
        fn get_handler(&self, tag: &str) -> Option<Arc<dyn OutboundHandler>> {
            self.handlers.lock().get(tag).cloned()
        }
        fn get_default_handler(&self) -> Option<Arc<dyn OutboundHandler>> {
            None
        }
        async fn add_handler(&self, h: Arc<dyn OutboundHandler>) -> V2Result<()> {
            self.handlers.lock().insert(h.tag().to_owned(), h);
            Ok(())
        }
        async fn remove_handler(&self, tag: &str) -> V2Result<()> {
            self.handlers.lock().remove(tag);
            Ok(())
        }
        fn select(&self, _selectors: &[String]) -> Vec<Arc<str>> {
            Vec::new()
        }
    }

    #[tokio::test]
    async fn test_primary_h2c_confirmation_client_server_loopback() {
        let mut reg = v2ray_core::ComponentRegistry::new();
        crate::register(&mut reg);
        let inst = v2ray_core::Instance::new(MasterConfig::default(), Arc::new(reg))
            .await
            .unwrap();
        let handle = inst.handle();
        let om = Arc::new(TestOutboundManager::new());
        handle
            .add_feature::<dyn OutboundManager>(Arc::clone(&om) as _, om)
            .unwrap();

        let pk = [0x33u8; 32];
        let sid = derive_enrollment_server_identifier(&pk).unwrap();
        let env = TransportEnv::standalone();
        let cancel = CancellationToken::new();

        let srv_cfg = EnrollmentConfig {
            primary_ingress_outbound: "enroll-primary-in".into(),
            ..Default::default()
        };
        let srv_rt = ServerEnrollmentRuntime::start(&pk, &srv_cfg, &env, &handle, cancel.clone())
            .await
            .unwrap();

        let cli = PrimaryHttpEnrollmentClient::new(
            sid,
            "enroll-primary-in".into(),
            env.clone(),
            handle.clone(),
        );

        let cr = [0x01u8; 32];
        let sr = [0x02u8; 32];
        let req = EnrollmentConfirmationReq {
            server_identifier: sid.to_vec(),
            carrier_tls_connection_client_random: cr.to_vec(),
            carrier_tls_connection_server_random: sr.to_vec(),
            ..Default::default()
        };

        // 1. Not enrolled yet -> Ok(enrolled: false) over h2c (tests 0-byte proto3 response!)
        let resp1 = cli.verify_connection_enrollment(&req).await.unwrap();
        assert!(!resp1.enrolled);

        // 2. Register connection -> Ok(enrolled: true) over the SAME reused h2c connection!
        let guard = srv_rt.processor().register_connection(&cr, &sr).unwrap();
        let resp2 = cli.verify_connection_enrollment(&req).await.unwrap();
        assert!(resp2.enrolled);

        // 3. Drop guard -> Ok(enrolled: false) again!
        drop(guard);
        let resp3 = cli.verify_connection_enrollment(&req).await.unwrap();
        assert!(!resp3.enrolled);

        cli.close();
        srv_rt.shutdown().await;
    }

    // --- 5. Bootstrap Forward ServerConfig <-> ClientConfig Loopback ---

    #[tokio::test]
    async fn test_bootstrap_roundtripper_forward_loopback() {
        let mut reg = v2ray_core::ComponentRegistry::new();
        crate::register(&mut reg);
        let inst = v2ray_core::Instance::new(MasterConfig::default(), Arc::new(reg))
            .await
            .unwrap();
        let handle = inst.handle();
        let env = TransportEnv::standalone();

        let pk = [0x55u8; 32];
        let sid = derive_enrollment_server_identifier(&pk).unwrap();
        let proc = Arc::new(ServerEnrollmentProcessor::new(&pk).unwrap());
        let cancel = CancellationToken::new();

        let httprt_srv = HttpRtServerConfig {
            http: Some(HttpRtHttpConfig {
                path: "/enroll".into(),
                url_prefix: String::new(),
            }),
            no_decoding_session_tag: false,
        };
        let srv_cfg = RttServerConfig {
            round_tripper_server: Some(pack_any(&httprt_srv)),
            listen: "127.0.0.1:0".into(),
        };
        let listen_addr = start_roundtripper_bootstrap_server(
            &srv_cfg,
            Arc::clone(&proc),
            cancel.clone(),
        )
        .await
        .unwrap();

        let httprt_cli = HttpRtClientConfig {
            http: Some(HttpRtHttpConfig {
                path: "/enroll".into(),
                url_prefix: format!("http://{listen_addr}"),
            }),
            allow_http: true,
            h2_pool_size: 1,
        };
        let rtt_cli_cfg = RttClientConfig {
            round_tripper_client: Some(pack_any(&httprt_cli)),
            security_config: None,
            dest: listen_addr.to_string(),
            outbound_tag: String::new(),
            server_identity: sid.to_vec(),
        };

        // Also exercise enrollment link encoding/decoding in ClientConfig!
        let link = link_from_any(&pack_any(&rtt_cli_cfg));
        let decoded_any = any_from_link(&link).unwrap();
        let decoded_cfg = unpack_any::<RttClientConfig>(&decoded_any).unwrap();

        let cli = RoundTripperEnrollmentClient::new(
            decoded_cfg,
            String::new(),
            sid,
            env,
            handle,
        )
        .unwrap();

        let cr = [0xAAu8; 32];
        let sr = [0xBBu8; 32];
        let req = EnrollmentConfirmationReq {
            server_identifier: sid.to_vec(),
            carrier_tls_connection_client_random: cr.to_vec(),
            carrier_tls_connection_server_random: sr.to_vec(),
            ..Default::default()
        };

        assert!(!cli.verify_connection_enrollment(&req).await.unwrap().enrolled);
        let guard = proc.register_connection(&cr, &sr).unwrap();
        assert!(cli.verify_connection_enrollment(&req).await.unwrap().enrolled);
        drop(guard);
        assert!(!cli.verify_connection_enrollment(&req).await.unwrap().enrolled);

        cancel.cancel();
    }

    // --- 6. Bootstrap Inverse-Role Server <-> Reverser Relay <-> ClientConfig Loopback ---

    async fn spawn_test_reverser_relay(
        server_private: [u8; 16],
        server_public: [u8; 16],
        cancel: CancellationToken,
    ) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let (srv_tx, srv_rx) = mpsc::channel::<Vec<u8>>(16);
        let srv_rx = Arc::new(tokio::sync::Mutex::new(srv_rx));
        let client_waiters: Arc<DashMap<[u8; 16], tokio::sync::oneshot::Sender<Vec<u8>>>> =
            Arc::new(DashMap::new());

        tokio::spawn(async move {
            loop {
                let accept = tokio::select! {
                    _ = cancel.cancelled() => break,
                    res = listener.accept() => res,
                };
                let Ok((tcp, _)) = accept else { continue; };
                let srv_tx_c = srv_tx.clone();
                let srv_rx_c = Arc::clone(&srv_rx);
                let waiters_c = Arc::clone(&client_waiters);
                let conn_cancel = cancel.child_token();

                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let srv_tx_r = srv_tx_c.clone();
                        let srv_rx_r = Arc::clone(&srv_rx_c);
                        let waiters_r = Arc::clone(&waiters_c);
                        async move {
                            let tag_hdr = req
                                .headers()
                                .get("X-Session-ID")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("");
                            let tag = BASE64_URL_NOPAD.decode(tag_hdr).unwrap_or_default();
                            let body = req
                                .into_body()
                                .collect()
                                .await
                                .map(|c| c.to_bytes().to_vec())
                                .unwrap_or_default();

                            // Match Go `reverserimpl.go`:
                            // 16B == server_private -> server long-poll for next client request
                            if tag.len() == 16 && tag.as_slice() == server_private {
                                let mut rx = srv_rx_r.lock().await;
                                let msg = tokio::time::timeout(
                                    Duration::from_secs(5),
                                    rx.recv(),
                                )
                                .await
                                .ok()
                                .flatten()
                                .unwrap_or_default();
                                return Ok::<_, hyper::Error>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .body(Full::new(Bytes::from(msg)))
                                        .unwrap(),
                                );
                            }

                            if tag.len() == 32 {
                                let src = &tag[0..16];
                                let dst = &tag[16..32];
                                // server_private || reply_address_tag -> deliver reply to client waiter
                                if src == server_private {
                                    let dst_arr: [u8; 16] = dst.try_into().unwrap();
                                    if let Some((_, tx)) = waiters_r.remove(&dst_arr) {
                                        let _ = tx.send(body);
                                    }
                                    return Ok(Response::builder()
                                        .status(StatusCode::OK)
                                        .body(Full::new(Bytes::new()))
                                        .unwrap());
                                }
                                // reply_address_tag || server_public -> enqueue to server & await reply
                                if dst == server_public {
                                    let src_arr: [u8; 16] = src.try_into().unwrap();
                                    let (tx, rx) = tokio::sync::oneshot::channel();
                                    waiters_r.insert(src_arr, tx);
                                    let _ = srv_tx_r.send(body).await;
                                    let reply = tokio::time::timeout(Duration::from_secs(5), rx)
                                        .await
                                        .ok()
                                        .and_then(Result::ok)
                                        .unwrap_or_default();
                                    waiters_r.remove(&src_arr);
                                    return Ok(Response::builder()
                                        .status(StatusCode::OK)
                                        .body(Full::new(Bytes::from(reply)))
                                        .unwrap());
                                }
                            }

                            Ok(Response::builder()
                                .status(StatusCode::BAD_REQUEST)
                                .body(Full::new(Bytes::from_static(b"bad routing key")))
                                .unwrap())
                        }
                    });

                    let builder = HyperAutoServerBuilder::new(TokioExecutor::new());
                    let fut = builder.serve_connection(TokioIo::new(tcp), svc);
                    tokio::pin!(fut);
                    tokio::select! {
                        _ = conn_cancel.cancelled() => { fut.as_mut().graceful_shutdown(); }
                        _ = &mut fut => {}
                    }
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn test_bootstrap_inverse_role_server_relay_client_loopback() {
        let mut reg = v2ray_core::ComponentRegistry::new();
        crate::register(&mut reg);
        let inst = v2ray_core::Instance::new(MasterConfig::default(), Arc::new(reg))
            .await
            .unwrap();
        let handle = inst.handle();
        let env = TransportEnv::standalone();
        let cancel = CancellationToken::new();

        let pk = [0x66u8; 32];
        let server_public = derive_enrollment_server_identifier(&pk).unwrap();
        let server_private = [0xD1u8; 16];
        let proc = Arc::new(ServerEnrollmentProcessor::new(&pk).unwrap());

        let relay_addr =
            spawn_test_reverser_relay(server_private, server_public, cancel.clone()).await;

        let httprt_cli = HttpRtClientConfig {
            http: Some(HttpRtHttpConfig {
                path: "/relay".into(),
                url_prefix: format!("http://{relay_addr}"),
            }),
            allow_http: true,
            h2_pool_size: 1,
        };

        let inv_cfg = RttServerInverseRoleConfig {
            round_tripper_client: Some(pack_any(&httprt_cli)),
            security_config: None,
            dest: relay_addr.to_string(),
            outbound_tag: String::new(),
            server_identity: server_private.to_vec(),
        };
        start_roundtripper_inverse_role_server(
            inv_cfg,
            Arc::clone(&proc),
            env.clone(),
            handle.clone(),
            cancel.clone(),
        )
        .unwrap();

        let cli_cfg = RttClientConfig {
            round_tripper_client: Some(pack_any(&httprt_cli)),
            security_config: None,
            dest: relay_addr.to_string(),
            outbound_tag: String::new(),
            server_identity: server_public.to_vec(),
        };
        let cli = RoundTripperEnrollmentClient::new(
            cli_cfg,
            String::new(),
            server_public,
            env,
            handle,
        )
        .unwrap();

        // Give inverse-role poller a moment to attach to relay
        tokio::time::sleep(Duration::from_millis(25)).await;

        let cr = [0x44u8; 32];
        let sr = [0x55u8; 32];
        let req = EnrollmentConfirmationReq {
            server_identifier: server_public.to_vec(),
            carrier_tls_connection_client_random: cr.to_vec(),
            carrier_tls_connection_server_random: sr.to_vec(),
            ..Default::default()
        };

        assert!(!cli.verify_connection_enrollment(&req).await.unwrap().enrolled);
        let guard = proc.register_connection(&cr, &sr).unwrap();
        assert!(cli.verify_connection_enrollment(&req).await.unwrap().enrolled);
        drop(guard);
        assert!(!cli.verify_connection_enrollment(&req).await.unwrap().enrolled);

        cancel.cancel();
    }

    // --- 7. Primary Error Fallback vs Primary Ok(false) NO-Fallback ---

    struct StubConfirmor {
        result: Mutex<Option<V2Result<bool>>>,
        calls: AtomicUsize,
    }

    impl StubConfirmor {
        fn ok(enrolled: bool) -> Arc<Self> {
            Arc::new(Self {
                result: Mutex::new(Some(Ok(enrolled))),
                calls: AtomicUsize::new(0),
            })
        }
        fn err(msg: &str) -> Arc<Self> {
            Arc::new(Self {
                result: Mutex::new(Some(Err(V2Error::protocol(msg)))),
                calls: AtomicUsize::new(0),
            })
        }
    }

    #[async_trait]
    impl EnrollmentConfirmor for StubConfirmor {
        async fn verify_connection_enrollment(
            &self,
            _req: &EnrollmentConfirmationReq,
        ) -> V2Result<EnrollmentConfirmationResp> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let guard = self.result.lock();
            match guard.as_ref().unwrap() {
                Ok(b) => Ok(EnrollmentConfirmationResp { enrolled: *b }),
                Err(e) => Err(V2Error::protocol(e.to_string())),
            }
        }
    }

    #[tokio::test]
    async fn test_primary_fallback_and_no_fallback_on_ok_false() {
        let sid = [0x77u8; 16];
        let cr = [0x11u8; 32];
        let sr = [0x22u8; 32];

        // Case 1: Primary returns transport Err -> MUST fall back to bootstrap!
        let p_err = StubConfirmor::err("primary dial failed");
        let b_ok = StubConfirmor::ok(true);
        let confirmor = ClientEnrollmentConfirmor::from_confirmors(
            sid,
            Arc::clone(&p_err) as _,
            vec![Arc::clone(&b_ok) as _],
        );
        let resp = confirmor.confirm(&cr, &sr).await.unwrap();
        assert!(resp.enrolled);
        assert_eq!(p_err.calls.load(Ordering::SeqCst), 1);
        assert_eq!(b_ok.calls.load(Ordering::SeqCst), 1);

        // Case 2: Primary returns Ok(enrolled: false) -> MUST NOT fall back to bootstrap!
        let p_false = StubConfirmor::ok(false);
        let b_true = StubConfirmor::ok(true);
        let confirmor2 = ClientEnrollmentConfirmor::from_confirmors(
            sid,
            Arc::clone(&p_false) as _,
            vec![Arc::clone(&b_true) as _],
        );
        let resp2 = confirmor2.confirm(&cr, &sr).await.unwrap();
        assert!(!resp2.enrolled);
        assert_eq!(p_false.calls.load(Ordering::SeqCst), 1);
        assert_eq!(b_true.calls.load(Ordering::SeqCst), 0);
    }

    // --- 8. Loopback Protection State Transitions ---

    #[test]
    fn test_loopback_protection_strict_and_secondary_transitions() {
        let sid_a = [0xAAu8; 16];
        let sid_b = [0xBBu8; 16];

        // Fresh context passes
        let fresh = SessionContext::new();
        assert!(!is_loopback_protection_enabled(&fresh, &sid_a));
        assert!(check_and_prepare_dial_context(&fresh, &sid_a).is_ok());

        // Strict block rejects same server ID, allows different server ID
        let mut strict = SessionContext::new();
        set_loopback_protection(&mut strict, &sid_a);
        assert!(is_loopback_protection_enabled(&strict, &sid_a));
        assert!(!is_loopback_protection_enabled(&strict, &sid_b));
        assert!(check_and_prepare_dial_context(&strict, &sid_a).is_err());
        assert!(check_and_prepare_dial_context(&strict, &sid_b).is_ok());

        // Secondary ("allow_once") permits ONE self-dial and flips child ctx to strict "block"!
        let mut secondary = SessionContext::new();
        set_secondary_loopback_protection(&mut secondary, &sid_a);
        assert!(!is_loopback_protection_enabled(&secondary, &sid_a));
        assert!(is_secondary_loopback_protection_enabled(&secondary, &sid_a));
        let child = check_and_prepare_dial_context(&secondary, &sid_a).unwrap();
        assert!(is_loopback_protection_enabled(&child, &sid_a));
        assert!(check_and_prepare_dial_context(&child, &sid_a).is_err());
    }

    // --- 9. Primary h2c Single-Flight Anti-Reentrancy & Reset on Transport Error ---

    #[tokio::test]
    async fn test_primary_single_flight_anti_reentrancy_and_reset_on_error() {
        let pk = [0x44u8; 32];
        let sid = derive_enrollment_server_identifier(&pk).unwrap();
        let proc = Arc::new(ServerEnrollmentProcessor::new(&pk).unwrap());
        let cr = [0x12u8; 32];
        let sr = [0x34u8; 32];
        let _guard = proc.register_connection(&cr, &sr).unwrap();

        let dial_entered = Arc::new(tokio::sync::Notify::new());
        let dial_release = Arc::new(tokio::sync::Notify::new());
        let dial_count = Arc::new(AtomicUsize::new(0));
        let server_cancel = Arc::new(Mutex::new(CancellationToken::new()));

        let de = Arc::clone(&dial_entered);
        let dr = Arc::clone(&dial_release);
        let dc = Arc::clone(&dial_count);
        let proc_c = Arc::clone(&proc);
        let sc = Arc::clone(&server_cancel);

        let dialer: PrimaryDialFn = Arc::new(move |dest, ctx| {
            let de = Arc::clone(&de);
            let dr = Arc::clone(&dr);
            let dc = Arc::clone(&dc);
            let proc_c = Arc::clone(&proc_c);
            let sc = Arc::clone(&sc);
            Box::pin(async move {
                assert_eq!(dest.port, ENROLLMENT_CONTROL_PORT);
                assert!(is_secondary_loopback_protection_enabled(&ctx, &sid));
                let n = dc.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    de.notify_one();
                    dr.notified().await;
                }
                let (cli_io, srv_io) = tokio::io::duplex(65536);
                let token = CancellationToken::new();
                *sc.lock() = token.clone();
                tokio::spawn(async move {
                    let _ = serve_h2c_enrollment_connection(srv_io, proc_c, token).await;
                });
                Ok(Box::new(cli_io) as BoxedTransportStream)
            })
        });

        let cli = Arc::new(PrimaryHttpEnrollmentClient::with_custom_dialer(sid, dialer));
        let req = EnrollmentConfirmationReq {
            server_identifier: sid.to_vec(),
            carrier_tls_connection_client_random: cr.to_vec(),
            carrier_tls_connection_server_random: sr.to_vec(),
            ..Default::default()
        };

        // Start first verify call (blocks inside dial_primary_stream)
        let cli1 = Arc::clone(&cli);
        let req1 = req.clone();
        let t1 = tokio::spawn(async move { cli1.verify_connection_enrollment(&req1).await });

        dial_entered.notified().await;
        assert!(cli.is_creating_secondary_new_connection());

        // Re-entrant call while first dial is in progress MUST immediately fail (anti-reentrancy!)
        let reentrant_err = cli.verify_connection_enrollment(&req).await.unwrap_err();
        assert!(reentrant_err.to_string().contains("another connection"));

        // Release first dial -> succeeds and caches h2c connection!
        dial_release.notify_one();
        assert!(t1.await.unwrap().unwrap().enrolled);
        assert!(!cli.is_creating_secondary_new_connection());
        assert_eq!(dial_count.load(Ordering::SeqCst), 1);

        // Second call reuses the SAME h2c connection without re-dialing!
        assert!(cli.verify_connection_enrollment(&req).await.unwrap().enrolled);
        assert_eq!(dial_count.load(Ordering::SeqCst), 1);

        // Drop server side -> next call sees transport error, resets cached conn, and subsequent call re-dials cleanly!
        server_cancel.lock().cancel();
        tokio::time::sleep(Duration::from_millis(30)).await;
        let _ = cli.verify_connection_enrollment(&req).await; // may error & invalidate cached conn
        // Ensure a fresh call succeeds (re-dials if invalidated, or still succeeds if race)
        let final_resp = cli.verify_connection_enrollment(&req).await.unwrap();
        assert!(final_resp.enrolled);
        cli.close();
    }
}
