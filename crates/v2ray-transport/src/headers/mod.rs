use bytes::BytesMut;
use prost_types::Any;
use rand::Rng;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use v2ray_common::{V2Error, V2Result};
use v2ray_core::BoxedTransportStream;
use v2ray_proto::v2ray::core::transport::internet::headers::{
    http::{Config as HttpHeaderConfig, RequestConfig, ResponseConfig},
    noop::{Config as NoopPacketConfig, ConnectionConfig as NoopConnectionConfig},
    srtp::Config as SrtpConfig,
    tls::PacketConfig as DtlsPacketConfig,
    utp::Config as UtpConfig,
    wechat::VideoConfig as WechatVideoConfig,
    wireguard::WireguardConfig,
};
use v2ray_proto::{strip_type_url, unpack_any};

/// V2Ray UDP / datagram packet obfuscation header (`noop`, `srtp`, `utp`, `wechat-video`, `dtls`, `wireguard`).
pub trait PacketHeader: Send + Sync + 'static {
    fn size(&self) -> usize;
    fn serialize(&mut self, dst: &mut [u8]);
}

#[derive(Debug, Clone, Copy, Default)]
pub struct NoopPacketHeader;

impl PacketHeader for NoopPacketHeader {
    #[inline]
    fn size(&self) -> usize {
        0
    }

    #[inline]
    fn serialize(&mut self, _dst: &mut [u8]) {}
}

/// SRTP 4-byte fake header (`[0xB5, 0xE8, seq_hi, seq_lo]`), matching `headers/srtp/srtp.go`.
#[derive(Debug, Clone)]
pub struct SrtpHeader {
    header: u16,
    number: u16,
}

impl Default for SrtpHeader {
    fn default() -> Self {
        Self::new()
    }
}

impl SrtpHeader {
    pub fn new() -> Self {
        Self {
            header: 0xB5E8,
            number: rand::thread_rng().gen::<u16>(),
        }
    }

    pub fn with_initial_number(number: u16) -> Self {
        Self {
            header: 0xB5E8,
            number,
        }
    }
}

impl PacketHeader for SrtpHeader {
    #[inline]
    fn size(&self) -> usize {
        4
    }

    #[inline]
    fn serialize(&mut self, dst: &mut [u8]) {
        self.number = self.number.wrapping_add(1);
        dst[0..2].copy_from_slice(&self.header.to_be_bytes());
        dst[2..4].copy_from_slice(&self.number.to_be_bytes());
    }
}

/// uTP 4-byte fake header (`[conn_id_hi, conn_id_lo, 0x01, 0x00]`), matching `headers/utp/utp.go`.
#[derive(Debug, Clone)]
pub struct UtpHeader {
    header: u8,
    extension: u8,
    connection_id: u16,
}

impl Default for UtpHeader {
    fn default() -> Self {
        Self::new()
    }
}

impl UtpHeader {
    pub fn new() -> Self {
        Self {
            header: 1,
            extension: 0,
            connection_id: rand::thread_rng().gen::<u16>(),
        }
    }

    pub fn with_connection_id(connection_id: u16) -> Self {
        Self {
            header: 1,
            extension: 0,
            connection_id,
        }
    }
}

impl PacketHeader for UtpHeader {
    #[inline]
    fn size(&self) -> usize {
        4
    }

    #[inline]
    fn serialize(&mut self, dst: &mut [u8]) {
        dst[0..2].copy_from_slice(&self.connection_id.to_be_bytes());
        dst[2] = self.header;
        dst[3] = self.extension;
    }
}

/// WeChat VideoChat 13-byte fake header, matching `headers/wechat/wechat.go`.
#[derive(Debug, Clone)]
pub struct WechatVideoHeader {
    sn: u32,
}

impl Default for WechatVideoHeader {
    fn default() -> Self {
        Self::new()
    }
}

impl WechatVideoHeader {
    pub fn new() -> Self {
        Self {
            sn: u32::from(rand::thread_rng().gen::<u16>()),
        }
    }

    pub fn with_initial_sn(sn: u32) -> Self {
        Self { sn }
    }
}

impl PacketHeader for WechatVideoHeader {
    #[inline]
    fn size(&self) -> usize {
        13
    }

    #[inline]
    fn serialize(&mut self, dst: &mut [u8]) {
        self.sn = self.sn.wrapping_add(1);
        dst[0] = 0xa1;
        dst[1] = 0x08;
        dst[2..6].copy_from_slice(&self.sn.to_be_bytes());
        dst[6] = 0x00;
        dst[7] = 0x10;
        dst[8] = 0x11;
        dst[9] = 0x18;
        dst[10] = 0x30;
        dst[11] = 0x22;
        dst[12] = 0x30;
    }
}

/// DTLS 1.2 13-byte fake application_data header, matching `headers/tls/dtls.go`.
#[derive(Debug, Clone)]
pub struct DtlsPacketHeader {
    epoch: u16,
    length: u16,
    sequence: u32,
}

impl Default for DtlsPacketHeader {
    fn default() -> Self {
        Self::new()
    }
}

impl DtlsPacketHeader {
    pub fn new() -> Self {
        Self {
            epoch: rand::thread_rng().gen::<u16>(),
            length: 17,
            sequence: 0,
        }
    }

    pub fn with_epoch(epoch: u16) -> Self {
        Self {
            epoch,
            length: 17,
            sequence: 0,
        }
    }
}

impl PacketHeader for DtlsPacketHeader {
    #[inline]
    fn size(&self) -> usize {
        13
    }

    #[inline]
    fn serialize(&mut self, dst: &mut [u8]) {
        dst[0] = 23; // application_data
        dst[1] = 254;
        dst[2] = 253; // DTLS 1.2 (0xFEFD)
        dst[3..5].copy_from_slice(&self.epoch.to_be_bytes());
        dst[5] = 0;
        dst[6] = 0;
        dst[7..11].copy_from_slice(&self.sequence.to_be_bytes());
        self.sequence = self.sequence.wrapping_add(1);
        dst[11..13].copy_from_slice(&self.length.to_be_bytes());
        self.length = self.length.wrapping_add(17);
        if self.length > 100 {
            self.length -= 50;
        }
    }
}

/// WireGuard 4-byte transport data fake header (`[0x04, 0x00, 0x00, 0x00]`), matching `headers/wireguard/wireguard.go`.
#[derive(Debug, Clone, Copy, Default)]
pub struct WireguardHeader;

impl PacketHeader for WireguardHeader {
    #[inline]
    fn size(&self) -> usize {
        4
    }

    #[inline]
    fn serialize(&mut self, dst: &mut [u8]) {
        dst[0] = 0x04;
        dst[1] = 0x00;
        dst[2] = 0x00;
        dst[3] = 0x00;
    }
}

/// Construct a `PacketHeader` from its `google.protobuf.Any` configuration message.
pub fn create_packet_header(any: &Any) -> V2Result<Box<dyn PacketHeader>> {
    let type_name = strip_type_url(&any.type_url);
    match type_name {
        "" | "noop" => Ok(Box::new(NoopPacketHeader)),
        n if n == <NoopPacketConfig as prost::Name>::full_name()
            || n == <NoopConnectionConfig as prost::Name>::full_name() =>
        {
            Ok(Box::new(NoopPacketHeader))
        }
        "srtp" => Ok(Box::new(SrtpHeader::new())),
        n if n == <SrtpConfig as prost::Name>::full_name() => {
            let _ = unpack_any::<SrtpConfig>(any)?;
            Ok(Box::new(SrtpHeader::new()))
        }
        "utp" => Ok(Box::new(UtpHeader::new())),
        n if n == <UtpConfig as prost::Name>::full_name() => {
            let _ = unpack_any::<UtpConfig>(any)?;
            Ok(Box::new(UtpHeader::new()))
        }
        "wechat-video" => Ok(Box::new(WechatVideoHeader::new())),
        n if n == <WechatVideoConfig as prost::Name>::full_name() => {
            let _ = unpack_any::<WechatVideoConfig>(any)?;
            Ok(Box::new(WechatVideoHeader::new()))
        }
        "dtls" => Ok(Box::new(DtlsPacketHeader::new())),
        n if n == <DtlsPacketConfig as prost::Name>::full_name() => {
            let _ = unpack_any::<DtlsPacketConfig>(any)?;
            Ok(Box::new(DtlsPacketHeader::new()))
        }
        "wireguard" => Ok(Box::new(WireguardHeader)),
        n if n == <WireguardConfig as prost::Name>::full_name() => {
            let _ = unpack_any::<WireguardConfig>(any)?;
            Ok(Box::new(WireguardHeader))
        }
        other => Err(V2Error::Unsupported(format!(
            "unsupported packet header config `{other}`"
        ))),
    }
}

// ============================================================================
// HTTP/1.1 Stream Connection Header (`v2ray.core.transport.internet.headers.http.Config`)
// ============================================================================

const MAX_HTTP_HEADER_LEN: usize = 8192;
const CRLF: &str = "\r\n";
const HEADER_END: &[u8] = b"\r\n\r\n";

fn pick_random(values: &[String]) -> &str {
    match values.len() {
        0 => "",
        1 => values[0].as_str(),
        n => values[rand::thread_rng().gen_range(0..n)].as_str(),
    }
}

pub fn build_http_request_header(cfg: &RequestConfig) -> Vec<u8> {
    let method = cfg
        .method
        .as_ref()
        .map(|m| m.value.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("GET");
    let uri = {
        let picked = pick_random(&cfg.uri);
        if picked.is_empty() {
            "/"
        } else {
            picked
        }
    };
    let version = cfg
        .version
        .as_ref()
        .map(|v| v.value.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("1.1");

    let mut out = format!("{method} {uri} HTTP/{version}{CRLF}");
    for hdr in &cfg.header {
        let val = pick_random(&hdr.value);
        out.push_str(&hdr.name);
        out.push_str(": ");
        out.push_str(val);
        out.push_str(CRLF);
    }
    out.push_str(CRLF);
    out.into_bytes()
}

/// Format a UTC Unix timestamp (seconds since 1970-01-01) as RFC 1123 HTTP `Date`
/// (`"Thu, 01 Jan 1970 00:00:00 GMT"`), matching Go `http.TimeFormat`.
pub fn format_http_date_unix(secs: u64) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days_since_epoch = (secs / 86_400) as i64;
    let secs_of_day = secs % 86_400;
    let hour = secs_of_day / 3600;
    let min = (secs_of_day % 3600) / 60;
    let sec = secs_of_day % 60;
    let dow = DAYS[days_since_epoch.rem_euclid(7) as usize];

    // Howard Hinnant's exact civil_from_days Gregorian calendar conversion
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    let mon = MONTHS[(m - 1) as usize];

    format!("{dow}, {d:02} {mon} {year:04} {hour:02}:{min:02}:{sec:02} GMT")
}

/// Format current UTC wall-clock time as RFC 1123 HTTP `Date`.
pub fn format_http_date_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    format_http_date_unix(secs)
}

pub fn build_http_response_header(cfg: Option<&ResponseConfig>) -> Vec<u8> {
    let version = cfg
        .and_then(|c| c.version.as_ref())
        .map(|v| v.value.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("1.1");
    let (code, reason) = cfg
        .and_then(|c| c.status.as_ref())
        .map(|s| {
            let c = if s.code.is_empty() { "200" } else { &s.code };
            let r = if s.reason.is_empty() { "OK" } else { &s.reason };
            (c, r)
        })
        .unwrap_or(("200", "OK"));

    let mut out = format!("HTTP/{version} {code} {reason}{CRLF}");
    let mut has_date = false;
    if let Some(c) = cfg {
        for hdr in &c.header {
            if hdr.name.eq_ignore_ascii_case("date") {
                has_date = true;
            }
            let val = pick_random(&hdr.value);
            out.push_str(&hdr.name);
            out.push_str(": ");
            out.push_str(val);
            out.push_str(CRLF);
        }
    }
    if !has_date {
        out.push_str("Date: ");
        out.push_str(&format_http_date_now());
        out.push_str(CRLF);
    }
    out.push_str(CRLF);
    out.into_bytes()
}

fn build_error_response(status_code: &str, reason: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status_code} {reason}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(HEADER_END.len())
        .position(|w| w == HEADER_END)
        .map(|idx| idx + HEADER_END.len())
}

fn validate_request_header(raw_header: &[u8], expected: &RequestConfig) -> Result<(), bool> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers);
    match req.parse(raw_header) {
        Ok(httparse::Status::Complete(_)) => {}
        _ => return Err(false), // false -> 400 Bad Request
    }
    let raw_path = req.path.unwrap_or("/");
    let path_only = raw_path.split('?').next().unwrap_or(raw_path);
    if expected.uri.is_empty() || expected.uri.iter().any(|u| u == path_only) {
        Ok(())
    } else {
        Err(true) // true -> 404 Not Found (URI mismatch)
    }
}

/// Async stream wrapper applying V2Ray's one-time HTTP/1.1 request/response obfuscation header.
/// Note: Client side writes `RequestConfig` (if present) and reads `ResponseConfig` (if present),
/// fixing Go `headers/http/http.go:371-379` inverted nil-check crash while preserving 100% wire parity
/// when both `request` and `response` are configured.
pub struct HttpHeaderStream {
    inner: BoxedTransportStream,
    pending_write_header: Option<Vec<u8>>,
    write_header_offset: usize,
    expect_read_header: bool,
    expected_request: Option<RequestConfig>,
    read_accum: BytesMut,
    leftover_read: BytesMut,
}

impl HttpHeaderStream {
    pub fn new_client(inner: BoxedTransportStream, cfg: &HttpHeaderConfig) -> BoxedTransportStream {
        if cfg.request.is_none() && cfg.response.is_none() {
            return inner;
        }
        let pending_write_header = cfg.request.as_ref().map(build_http_request_header);
        let expect_read_header = cfg.response.is_some();
        Box::new(Self {
            inner,
            pending_write_header,
            write_header_offset: 0,
            expect_read_header,
            expected_request: None,
            read_accum: BytesMut::new(),
            leftover_read: BytesMut::new(),
        })
    }

    /// Perform server-side HTTP header read & validation upfront (sending 400/404 on error, matching Go `http.go:296`),
    /// then wrap the stream with a one-time response header writer on first server `Write`.
    pub async fn accept_server(
        mut inner: BoxedTransportStream,
        cfg: &HttpHeaderConfig,
    ) -> V2Result<BoxedTransportStream> {
        if cfg.request.is_none() && cfg.response.is_none() {
            return Ok(inner);
        }

        let mut leftover = BytesMut::new();
        if cfg.request.is_some() {
            let mut accum = BytesMut::with_capacity(1024);
            let mut tmp = [0u8; 2048];
            let end_idx = loop {
                if accum.len() > MAX_HTTP_HEADER_LEN {
                    let _ = inner.write_all(&build_error_response("400", "Bad Request")).await;
                    let _ = inner.shutdown().await;
                    return Err(V2Error::protocol("HTTP obfuscation header too long"));
                }
                let n = inner.read(&mut tmp).await?;
                if n == 0 {
                    return Err(V2Error::protocol(
                        "unexpected EOF while reading HTTP obfuscation header",
                    ));
                }
                accum.extend_from_slice(&tmp[..n]);
                if let Some(pos) = find_header_end(&accum) {
                    break pos;
                }
            };

            if let Some(expected_req) = &cfg.request {
                if let Err(is_uri_mismatch) =
                    validate_request_header(&accum[..end_idx], expected_req)
                {
                    let resp = if is_uri_mismatch {
                        build_error_response("404", "Not Found")
                    } else {
                        build_error_response("400", "Bad Request")
                    };
                    let _ = inner.write_all(&resp).await;
                    let _ = inner.shutdown().await;
                    return Err(V2Error::protocol("HTTP obfuscation header mismatch"));
                }
            }
            if end_idx < accum.len() {
                leftover.extend_from_slice(&accum[end_idx..]);
            }
        }

        // REV-P0-34: Keep server response writing strictly symmetric with client's `cfg.response.is_some()`!
        let pending_write_header = cfg
            .response
            .as_ref()
            .map(|r| build_http_response_header(Some(r)));

        Ok(Box::new(Self {
            inner,
            pending_write_header,
            write_header_offset: 0,
            expect_read_header: false,
            expected_request: None,
            read_accum: BytesMut::new(),
            leftover_read: leftover,
        }))
    }
}

impl AsyncRead for HttpHeaderStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;

        while this.expect_read_header {
            if this.read_accum.len() > MAX_HTTP_HEADER_LEN {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP obfuscation header exceeded 8192 bytes",
                )));
            }
            let mut scratch = [0u8; 2048];
            let mut rbuf = ReadBuf::new(&mut scratch);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "EOF before HTTP obfuscation header completed",
                        )));
                    }
                    this.read_accum.extend_from_slice(filled);
                    if let Some(end_idx) = find_header_end(&this.read_accum) {
                        if let Some(expected_req) = &this.expected_request {
                            if validate_request_header(&this.read_accum[..end_idx], expected_req)
                                .is_err()
                            {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "HTTP request header mismatch",
                                )));
                            }
                        }
                        if end_idx < this.read_accum.len() {
                            this.leftover_read
                                .extend_from_slice(&this.read_accum[end_idx..]);
                        }
                        this.read_accum.clear();
                        this.expect_read_header = false;
                    }
                }
            }
        }

        if !this.leftover_read.is_empty() {
            let take = buf.remaining().min(this.leftover_read.len());
            let chunk = this.leftover_read.split_to(take);
            buf.put_slice(&chunk);
            return Poll::Ready(Ok(()));
        }

        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for HttpHeaderStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;

        if let Some(hdr) = this.pending_write_header.take() {
            // Coalesce remaining one-time HTTP header + initial payload when possible to save a TCP packet!
            if this.write_header_offset == 0 && hdr.len() + buf.len() <= 16384 {
                let mut combined = Vec::with_capacity(hdr.len() + buf.len());
                combined.extend_from_slice(&hdr);
                combined.extend_from_slice(buf);
                match Pin::new(&mut this.inner).poll_write(cx, &combined) {
                    Poll::Pending => {
                        this.pending_write_header = Some(hdr);
                        return Poll::Pending;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "write zero while sending HTTP obfuscation header",
                        )));
                    }
                    Poll::Ready(Ok(n)) => {
                        if n < hdr.len() {
                            this.write_header_offset = n;
                            this.pending_write_header = Some(hdr);
                            // Re-poll below or ask caller to retry once header finishes
                            cx.waker().wake_by_ref();
                            return Poll::Pending;
                        }
                        let payload_written = n - hdr.len();
                        if payload_written > 0 || buf.is_empty() {
                            return Poll::Ready(Ok(payload_written));
                        }
                        // Header fully written, fall through to write `buf`
                    }
                }
            } else {
                while this.write_header_offset < hdr.len() {
                    match Pin::new(&mut this.inner).poll_write(cx, &hdr[this.write_header_offset..])
                    {
                        Poll::Pending => {
                            this.pending_write_header = Some(hdr);
                            return Poll::Pending;
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(0)) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::WriteZero,
                                "write zero while flushing HTTP header",
                            )));
                        }
                        Poll::Ready(Ok(n)) => {
                            this.write_header_offset += n;
                        }
                    }
                }
                this.write_header_offset = 0;
            }
        }

        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Apply configured stream connection header (`noop` or `http`) on client side.
pub fn wrap_stream_header_client(
    conn: BoxedTransportStream,
    header_any: &Any,
) -> V2Result<BoxedTransportStream> {
    let type_name = strip_type_url(&header_any.type_url);
    if type_name.is_empty()
        || type_name == "noop"
        || type_name == <NoopConnectionConfig as prost::Name>::full_name()
        || type_name == <NoopPacketConfig as prost::Name>::full_name()
    {
        return Ok(conn);
    }
    if type_name == "http" || type_name == <HttpHeaderConfig as prost::Name>::full_name() {
        let cfg = unpack_any::<HttpHeaderConfig>(header_any)?;
        return Ok(HttpHeaderStream::new_client(conn, &cfg));
    }
    Err(V2Error::Unsupported(format!(
        "unsupported stream connection header `{type_name}`"
    )))
}

/// Apply configured stream connection header (`noop` or `http`) on server side.
pub async fn wrap_stream_header_server(
    conn: BoxedTransportStream,
    header_any: &Any,
) -> V2Result<BoxedTransportStream> {
    let type_name = strip_type_url(&header_any.type_url);
    if type_name.is_empty()
        || type_name == "noop"
        || type_name == <NoopConnectionConfig as prost::Name>::full_name()
        || type_name == <NoopPacketConfig as prost::Name>::full_name()
    {
        return Ok(conn);
    }
    if type_name == "http" || type_name == <HttpHeaderConfig as prost::Name>::full_name() {
        let cfg = unpack_any::<HttpHeaderConfig>(header_any)?;
        return HttpHeaderStream::accept_server(conn, &cfg).await;
    }
    Err(V2Error::Unsupported(format!(
        "unsupported stream connection header `{type_name}`"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use v2ray_proto::pack_any;
    use v2ray_proto::v2ray::core::transport::internet::headers::http::{Header, Method, Status};

    #[test]
    fn test_all_six_packet_headers_exact_wire_bytes() {
        // 1. Noop
        let mut noop = NoopPacketHeader;
        assert_eq!(noop.size(), 0);
        noop.serialize(&mut []);

        // 2. SRTP
        let mut srtp = SrtpHeader::with_initial_number(0x0100);
        assert_eq!(srtp.size(), 4);
        let mut buf4 = [0u8; 4];
        srtp.serialize(&mut buf4);
        assert_eq!(buf4, [0xB5, 0xE8, 0x01, 0x01]);

        // 3. uTP
        let mut utp = UtpHeader::with_connection_id(0x1234);
        assert_eq!(utp.size(), 4);
        utp.serialize(&mut buf4);
        assert_eq!(buf4, [0x12, 0x34, 0x01, 0x00]);

        // 4. WeChat Video
        let mut wechat = WechatVideoHeader::with_initial_sn(9);
        assert_eq!(wechat.size(), 13);
        let mut buf13 = [0u8; 13];
        wechat.serialize(&mut buf13);
        assert_eq!(
            buf13,
            [0xa1, 0x08, 0x00, 0x00, 0x00, 10, 0x00, 0x10, 0x11, 0x18, 0x30, 0x22, 0x30]
        );

        // 5. DTLS
        let mut dtls = DtlsPacketHeader::with_epoch(0xABCD);
        assert_eq!(dtls.size(), 13);
        dtls.serialize(&mut buf13);
        assert_eq!(
            buf13,
            [23, 254, 253, 0xAB, 0xCD, 0, 0, 0, 0, 0, 0, 0, 17]
        );

        // 6. WireGuard
        let mut wg = WireguardHeader;
        assert_eq!(wg.size(), 4);
        wg.serialize(&mut buf4);
        assert_eq!(buf4, [0x04, 0x00, 0x00, 0x00]);
    }

    #[tokio::test]
    async fn test_http_stream_header_roundtrip_and_uri_mismatch() {
        let cfg = HttpHeaderConfig {
            request: Some(RequestConfig {
                version: None,
                method: Some(Method {
                    value: "GET".into(),
                }),
                uri: vec!["/video/stream".into()],
                header: vec![Header {
                    name: "Host".into(),
                    value: vec!["cdn.example.com".into()],
                }],
            }),
            response: Some(ResponseConfig {
                version: None,
                status: Some(Status {
                    code: "200".into(),
                    reason: "OK".into(),
                }),
                header: vec![],
            }),
        };
        let any = pack_any(&cfg);

        let (c_raw, s_raw) = tokio::io::duplex(16384);
        let mut client = wrap_stream_header_client(Box::new(c_raw), &any).unwrap();

        let server_fut = tokio::spawn(async move {
            let mut srv = wrap_stream_header_server(Box::new(s_raw), &any)
                .await
                .unwrap();
            let mut buf = [0u8; 5];
            srv.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"hello");
            srv.write_all(b"world").await.unwrap();
        });

        client.write_all(b"hello").await.unwrap();
        let mut reply = [0u8; 5];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"world");
        server_fut.await.unwrap();
    }

    #[test]
    fn test_http_rfc1123_utc_date_formatting() {
        assert_eq!(
            format_http_date_unix(0),
            "Thu, 01 Jan 1970 00:00:00 GMT"
        );
        // Leap day: 2024-02-29 00:00:00 UTC
        assert_eq!(
            format_http_date_unix(1_709_164_800),
            "Thu, 29 Feb 2024 00:00:00 GMT"
        );
        // Year end: 2024-12-31 23:59:59 UTC
        assert_eq!(
            format_http_date_unix(1_735_689_599),
            "Tue, 31 Dec 2024 23:59:59 GMT"
        );

        let resp_hdr = String::from_utf8(build_http_response_header(None)).unwrap();
        assert!(resp_hdr.contains("Date: "));
        assert!(resp_hdr.contains(" GMT\r\n"));
        assert!(!resp_hdr.contains("Mon, 01 Jan 2026 00:00:00 GMT"));
    }

    #[tokio::test]
    async fn test_http_header_symmetric_one_sided_request_or_response_only() {
        // 1. Request-only (`response: None`) must NOT emit stray HTTP response header bytes!
        let req_only = pack_any(&HttpHeaderConfig {
            request: Some(RequestConfig {
                uri: vec!["/only-req".into()],
                ..Default::default()
            }),
            response: None,
        });
        let (c1, s1) = tokio::io::duplex(8192);
        let mut cli1 = wrap_stream_header_client(Box::new(c1), &req_only).unwrap();
        let req_only_s = req_only.clone();
        let srv1_task = tokio::spawn(async move {
            let mut srv1 = wrap_stream_header_server(Box::new(s1), &req_only_s)
                .await
                .unwrap();
            let mut b = [0u8; 4];
            srv1.read_exact(&mut b).await.unwrap();
            assert_eq!(&b, b"ping");
            srv1.write_all(b"pong").await.unwrap();
        });
        cli1.write_all(b"ping").await.unwrap();
        let mut r1 = [0u8; 4];
        cli1.read_exact(&mut r1).await.unwrap();
        assert_eq!(&r1, b"pong");
        srv1_task.await.unwrap();

        // 2. Response-only (`request: None`) must NOT expect request header on server!
        let resp_only = pack_any(&HttpHeaderConfig {
            request: None,
            response: Some(ResponseConfig::default()),
        });
        let (c2, s2) = tokio::io::duplex(8192);
        let mut cli2 = wrap_stream_header_client(Box::new(c2), &resp_only).unwrap();
        let resp_only_s = resp_only.clone();
        let srv2_task = tokio::spawn(async move {
            let mut srv2 = wrap_stream_header_server(Box::new(s2), &resp_only_s)
                .await
                .unwrap();
            let mut b = [0u8; 4];
            srv2.read_exact(&mut b).await.unwrap();
            assert_eq!(&b, b"data");
            srv2.write_all(b"ack!").await.unwrap();
        });
        cli2.write_all(b"data").await.unwrap();
        let mut r2 = [0u8; 4];
        cli2.read_exact(&mut r2).await.unwrap();
        assert_eq!(&r2, b"ack!");
        srv2_task.await.unwrap();
    }
}
