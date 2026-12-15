//! VMess AEAD Inbound & Outbound Proxy Protocol (`proxy/vmess/**`).

pub mod aead;
pub mod chunk;
pub mod kdf;

use self::aead::{
    new_auth_id_cipher, open_vmess_aead_header, open_vmess_aead_response_header,
    seal_vmess_aead_header, seal_vmess_aead_response_header, try_decode_auth_id, unix_now_secs,
};
use self::chunk::{
    VmessBodyCryptoParams, VmessBodyReader, VmessBodyWriter, VmessTransferType, VmessWireSecurity,
    OPT_AUTHENTICATED_LENGTH, OPT_CHUNK_MASKING, OPT_CHUNK_STREAM, OPT_GLOBAL_PADDING,
};
use self::kdf::{cmd_key_from_uuid, fnv1a_32};
use crate::common::{
    parse_port_then_address, try_read_first_payload, write_port_then_address, ReplayFilter,
    RoundRobinPicker, FIRST_PAYLOAD_TIMEOUT,
};
use crate::drainer::{
    update_vmess_server_behavior_seed, vmess_client_behavior_seed, BehaviorSeedLimitedDrainer,
};
use aes::Aes128;
use async_trait::async_trait;
use parking_lot::{Mutex, RwLock};
use prost_types::Any;
use rand::{Rng, RngCore};
use sha2::{Digest as Sha2Digest, Sha256};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use v2ray_common::mux::MUX_COOL_DOMAIN;
use v2ray_common::{
    multi_buffer_from_slice, ActivityTimer, Address, ConnectionMeta, Destination,
    InboundSessionInfo, Link, MultiBuffer, Network, SessionContext, V2Error, V2Result,
};
use v2ray_core::{
    BoxedTransportStream, ComponentRegistry, Dialer, Dispatcher, InboundProxy, InstanceHandle,
    OutboundProxy, PolicyManager, ProxyEnv, SessionPolicy, UserManager,
};
use v2ray_proto::v2ray::core::common::protocol::{
    SecurityType, ServerEndpoint, User as ProtoUser,
};
use v2ray_proto::v2ray::core::proxy::vmess::{
    inbound::{Config as InboundConfig, SimplifiedConfig as InboundSimplifiedConfig},
    outbound::{Config as OutboundConfig, SimplifiedConfig as OutboundSimplifiedConfig},
    Account as VmessProtoAccount,
};
use v2ray_proto::{pack_any, unpack_any};

pub const VMESS_VERSION: u8 = 1;
pub const CMD_TCP: u8 = 0x01;
pub const CMD_UDP: u8 = 0x02;
pub const CMD_MUX: u8 = 0x03;

const SUPPORTED_NETWORKS: &[Network] = &[Network::Tcp, Network::Unix];

#[derive(Debug, Clone)]
pub struct VmessAccount {
    pub uuid: Uuid,
    pub uuid_bytes: [u8; 16],
    pub cmd_key: [u8; 16],
    pub alter_id: u32,
    pub security: SecurityType,
    pub authenticated_length: bool,
    pub no_termination_signal: bool,
}

impl VmessAccount {
    pub fn from_proto(pb: &VmessProtoAccount) -> V2Result<Self> {
        let uuid = Uuid::parse_str(pb.id.trim())
            .map_err(|e| V2Error::config(format!("invalid VMess UUID `{}`: {e}", pb.id)))?;
        let uuid_bytes = *uuid.as_bytes();
        let cmd_key = cmd_key_from_uuid(&uuid_bytes);
        let security = pb
            .security_settings
            .as_ref()
            .and_then(|s| SecurityType::try_from(s.r#type).ok())
            .unwrap_or(SecurityType::Auto);
        let authenticated_length = pb.tests_enabled.contains("AuthenticatedLength");
        let no_termination_signal = pb.tests_enabled.contains("NoTerminationSignal");
        Ok(Self {
            uuid,
            uuid_bytes,
            cmd_key,
            alter_id: pb.alter_id,
            security,
            authenticated_length,
            no_termination_signal,
        })
    }

    pub fn resolved_wire_security(&self) -> (VmessWireSecurity, bool) {
        match self.security {
            SecurityType::Zero => (VmessWireSecurity::None, true),
            SecurityType::None => (VmessWireSecurity::None, false),
            SecurityType::Chacha20Poly1305 => (VmessWireSecurity::Chacha20Poly1305, false),
            SecurityType::Aes128Gcm | SecurityType::Auto | SecurityType::Unknown => {
                (VmessWireSecurity::Aes128Gcm, false)
            }
            SecurityType::Legacy => (VmessWireSecurity::Aes128Gcm, false),
        }
    }
}

#[derive(Clone)]
pub struct VmessUserEntry {
    pub email: String,
    pub level: u32,
    pub account: VmessAccount,
    pub auth_id_cipher: Aes128,
}

impl std::fmt::Debug for VmessUserEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VmessUserEntry")
            .field("email", &self.email)
            .field("level", &self.level)
            .field("account", &self.account)
            .finish()
    }
}

impl VmessUserEntry {
    pub fn from_proto_user(user: &ProtoUser) -> V2Result<Self> {
        let acc_any = user
            .account
            .as_ref()
            .ok_or_else(|| V2Error::config("VMess User missing account Any"))?;
        let pb_acc: VmessProtoAccount = unpack_any(acc_any)?;
        let account = VmessAccount::from_proto(&pb_acc)?;
        let auth_id_cipher = new_auth_id_cipher(&account.cmd_key);
        Ok(Self {
            email: user.email.clone(),
            level: user.level,
            account,
            auth_id_cipher,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct SessionKeyTuple {
    user_uuid: [u8; 16],
    req_key: [u8; 16],
    req_iv: [u8; 16],
}

struct SessionHistory {
    entries: Mutex<HashMap<SessionKeyTuple, Instant>>,
}

impl SessionHistory {
    fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }

    fn add_if_not_exists(&self, key: SessionKeyTuple) -> bool {
        let mut g = self.entries.lock();
        let now = Instant::now();
        if g.len() > 1024 {
            g.retain(|_, exp| *exp > now);
        }
        if let Some(&exp) = g.get(&key) {
            if exp > now {
                return false;
            }
        }
        g.insert(key, now + Duration::from_secs(180));
        true
    }
}

struct ValidatorState {
    users: Vec<Arc<VmessUserEntry>>,
    behavior_seed: u64,
    behavior_fused: bool,
}

pub struct VmessUserValidator {
    state: RwLock<ValidatorState>,
    replay_filter: ReplayFilter,
    session_history: SessionHistory,
}

impl Default for VmessUserValidator {
    fn default() -> Self {
        Self::new()
    }
}

impl VmessUserValidator {
    pub fn new() -> Self {
        Self {
            state: RwLock::new(ValidatorState {
                users: Vec::new(),
                behavior_seed: 0,
                behavior_fused: false,
            }),
            replay_filter: ReplayFilter::with_interval_secs(120),
            session_history: SessionHistory::new(),
        }
    }

    pub fn add_entry(&self, entry: VmessUserEntry) -> V2Result<()> {
        let mut g = self.state.write();
        if !entry.email.is_empty()
            && g.users
                .iter()
                .any(|u| u.email.eq_ignore_ascii_case(&entry.email))
        {
            return Err(V2Error::config(format!(
                "VMess user `{}` already exists",
                entry.email
            )));
        }
        if !g.behavior_fused {
            g.behavior_seed =
                update_vmess_server_behavior_seed(g.behavior_seed, &entry.account.uuid_bytes);
        }
        g.users.push(Arc::new(entry));
        Ok(())
    }

    pub fn remove_by_email(&self, email: &str) -> V2Result<()> {
        if email.is_empty() {
            return Err(V2Error::config("email must not be empty"));
        }
        let mut g = self.state.write();
        let before = g.users.len();
        g.users.retain(|u| !u.email.eq_ignore_ascii_case(email));
        if g.users.len() == before {
            return Err(V2Error::NotFound(format!("VMess user `{email}` not found")));
        }
        Ok(())
    }

    pub fn behavior_seed(&self) -> u64 {
        let mut g = self.state.write();
        g.behavior_fused = true;
        if g.behavior_seed == 0 {
            g.behavior_seed = rand::thread_rng().next_u64();
        }
        g.behavior_seed
    }

    pub fn match_auth_id(&self, auth_id: &[u8; 16], now_secs: i64) -> V2Result<Arc<VmessUserEntry>> {
        let g = self.state.read();
        for user in &g.users {
            if let Some(ts) = try_decode_auth_id(&user.auth_id_cipher, auth_id) {
                if ts < 0 || (ts - now_secs).abs() > 120 {
                    continue;
                }
                if !self.replay_filter.check(auth_id) {
                    return Err(V2Error::crypto("replayed VMess AuthID"));
                }
                return Ok(Arc::clone(user));
            }
        }
        Err(V2Error::crypto("VMess user AuthID not found"))
    }
}

// ============================================================================
// Request & Response Wire Headers
// ============================================================================

#[derive(Debug, Clone)]
pub struct DecodedVmessRequest {
    pub user: Arc<VmessUserEntry>,
    pub req_body_iv: [u8; 16],
    pub req_body_key: [u8; 16],
    pub resp_auth: u8,
    pub option: u8,
    pub security: VmessWireSecurity,
    pub command: u8,
    pub target: Destination,
}

pub fn derive_aead_response_key_iv(
    req_body_key: &[u8; 16],
    req_body_iv: &[u8; 16],
) -> ([u8; 16], [u8; 16]) {
    let k_full = Sha256::digest(req_body_key);
    let iv_full = Sha256::digest(req_body_iv);
    let mut rk = [0u8; 16];
    let mut riv = [0u8; 16];
    rk.copy_from_slice(&k_full[..16]);
    riv.copy_from_slice(&iv_full[..16]);
    (rk, riv)
}

pub fn encode_vmess_request_header(
    cmd_key: &[u8; 16],
    req_body_iv: &[u8; 16],
    req_body_key: &[u8; 16],
    resp_auth: u8,
    option: u8,
    security: VmessWireSecurity,
    command: u8,
    target: &Destination,
    now_secs: i64,
) -> V2Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(96);
    buf.push(VMESS_VERSION);
    buf.extend_from_slice(req_body_iv);
    buf.extend_from_slice(req_body_key);
    buf.push(resp_auth);
    buf.push(option);

    let pad_len: u8 = rand::thread_rng().gen_range(0..16);
    let p_sec = (pad_len << 4) | (security as u8);
    buf.push(p_sec);
    buf.push(0x00); // reserved
    buf.push(command);

    if command != CMD_MUX {
        write_port_then_address(&mut buf, &target.address, target.port)?;
    }

    if pad_len > 0 {
        let start = buf.len();
        buf.resize(start + pad_len as usize, 0);
        rand::thread_rng().fill_bytes(&mut buf[start..]);
    }

    let csum = fnv1a_32(&buf);
    buf.extend_from_slice(&csum.to_be_bytes());

    seal_vmess_aead_header(cmd_key, &buf, now_secs)
}

pub async fn decode_vmess_request_header<R: AsyncRead + Unpin>(
    validator: &VmessUserValidator,
    reader: &mut R,
    secure_encryption_only: bool,
) -> V2Result<DecodedVmessRequest> {
    let mut drainer = BehaviorSeedLimitedDrainer::for_vmess_server(validator.behavior_seed());
    let mut auth_id = [0u8; 16];
    let mut filled = 0;
    while filled < 16 {
        let n = reader.read(&mut auth_id[filled..]).await?;
        if n == 0 {
            return Err(V2Error::protocol("EOF reading VMess AuthID"));
        }
        filled += n;
        drainer.acknowledge_receive(n);
    }

    let user = match validator.match_auth_id(&auth_id, unix_now_secs()) {
        Ok(u) => u,
        Err(e) => return drainer.with_error(reader, e).await,
    };

    let plain =
        open_vmess_aead_header(&user.account.cmd_key, &auth_id, reader, &mut drainer).await?;

    // Minimum plaintext header: 38B fixed + (0B for Mux) + 4B FNV1a = 42B.
    if plain.len() < 42 {
        return Err(V2Error::protocol("VMess decrypted header shorter than 42B"));
    }
    if plain[0] != VMESS_VERSION {
        return Err(V2Error::protocol(format!(
            "unsupported VMess version: {}",
            plain[0]
        )));
    }

    let expected_fnv = fnv1a_32(&plain[..plain.len() - 4]);
    let actual_fnv = u32::from_be_bytes(plain[plain.len() - 4..].try_into().unwrap());
    if expected_fnv != actual_fnv {
        return Err(V2Error::crypto("VMess request header FNV-1a checksum mismatch"));
    }

    let mut req_body_iv = [0u8; 16];
    let mut req_body_key = [0u8; 16];
    req_body_iv.copy_from_slice(&plain[1..17]);
    req_body_key.copy_from_slice(&plain[17..33]);

    let sid = SessionKeyTuple {
        user_uuid: user.account.uuid_bytes,
        req_key: req_body_key,
        req_iv: req_body_iv,
    };
    if !validator.session_history.add_if_not_exists(sid) {
        return Err(V2Error::crypto(
            "duplicated VMess session key/IV (replay rejected)",
        ));
    }

    let resp_auth = plain[33];
    let option = plain[34];
    let pad_len = (plain[35] >> 4) as usize;
    let security = VmessWireSecurity::from_byte(plain[35] & 0x0F)
        .ok_or_else(|| V2Error::protocol(format!("unknown VMess security byte: {}", plain[35] & 0x0F)))?;

    if secure_encryption_only
        && matches!(security, VmessWireSecurity::None | VmessWireSecurity::Legacy)
    {
        return Err(V2Error::crypto("client is using insecure VMess encryption"));
    }

    let command = plain[37];
    let body_without_fnv = &plain[..plain.len() - 4];
    let (target, consumed_addr) = match command {
        CMD_MUX => (
            Destination::tcp(Address::Domain(MUX_COOL_DOMAIN.into()), 0),
            0usize,
        ),
        CMD_TCP | CMD_UDP => {
            if body_without_fnv.len() < 38 + pad_len {
                return Err(V2Error::protocol("truncated VMess header before address"));
            }
            let ((addr, port), used) = parse_port_then_address(&body_without_fnv[38..])?;
            let net = if command == CMD_UDP {
                Network::Udp
            } else {
                Network::Tcp
            };
            (Destination::new(net, addr, port), used)
        }
        other => {
            return Err(V2Error::protocol(format!(
                "unknown VMess command byte: 0x{other:02x}"
            )))
        }
    };

    if 38 + consumed_addr + pad_len != body_without_fnv.len() {
        return Err(V2Error::protocol(
            "VMess request header trailing length mismatch",
        ));
    }

    Ok(DecodedVmessRequest {
        user,
        req_body_iv,
        req_body_key,
        resp_auth,
        option,
        security,
        command,
        target,
    })
}

pub fn encode_vmess_response_header(
    resp_body_key: &[u8; 16],
    resp_body_iv: &[u8; 16],
    resp_auth: u8,
    resp_option: u8,
) -> V2Result<Vec<u8>> {
    let plain = [resp_auth, resp_option, 0x00, 0x00];
    seal_vmess_aead_response_header(resp_body_key, resp_body_iv, &plain)
}

pub async fn decode_vmess_response_header<R: AsyncRead + Unpin>(
    resp_body_key: &[u8; 16],
    resp_body_iv: &[u8; 16],
    expected_resp_auth: u8,
    behavior_seed: u64,
    reader: &mut R,
) -> V2Result<u8> {
    let mut drainer = BehaviorSeedLimitedDrainer::for_vmess_client(behavior_seed);
    let plain =
        open_vmess_aead_response_header(resp_body_key, resp_body_iv, reader, &mut drainer).await?;
    if plain.len() < 4 {
        return Err(V2Error::protocol("VMess response header shorter than 4B"));
    }
    if plain[0] != expected_resp_auth {
        return Err(V2Error::crypto(format!(
            "VMess response auth mismatch: expected 0x{expected_resp_auth:02x}, got 0x{:02x}",
            plain[0]
        )));
    }
    let resp_option = plain[1];
    if plain[2] != 0 {
        let cmd_len = plain[3] as usize;
        if plain.len() < 4 + cmd_len {
            return Err(V2Error::protocol("truncated VMess response command"));
        }
    }
    Ok(resp_option)
}

// ============================================================================
// Inbound & Outbound Proxy Implementations
// ============================================================================

pub struct VmessInbound {
    validator: Arc<VmessUserValidator>,
    secure_encryption_only: bool,
    instance: InstanceHandle,
}

impl VmessInbound {
    pub fn new(cfg: &InboundConfig, instance: InstanceHandle) -> V2Result<Self> {
        let validator = Arc::new(VmessUserValidator::new());
        for u in &cfg.user {
            let entry = VmessUserEntry::from_proto_user(u)?;
            validator.add_entry(entry)?;
        }
        Ok(Self {
            validator,
            secure_encryption_only: cfg.secure_encryption_only,
            instance,
        })
    }

    fn policy_for(&self, level: u32) -> SessionPolicy {
        self.instance
            .get_feature::<dyn PolicyManager>()
            .map_or_else(SessionPolicy::default, |pm| pm.for_level(level))
    }
}

impl UserManager for VmessInbound {
    fn add_user(&self, user: &ProtoUser) -> V2Result<()> {
        let entry = VmessUserEntry::from_proto_user(user)?;
        self.validator.add_entry(entry)
    }

    fn remove_user(&self, email: &str) -> V2Result<()> {
        self.validator.remove_by_email(email)
    }
}

#[async_trait]
impl InboundProxy for VmessInbound {
    fn supported_networks(&self) -> &'static [Network] {
        SUPPORTED_NETWORKS
    }

    fn user_manager(&self) -> Option<&dyn UserManager> {
        Some(self)
    }

    async fn process(
        &self,
        mut ctx: SessionContext,
        _network: Network,
        mut conn: BoxedTransportStream,
        meta: ConnectionMeta,
        dispatcher: Arc<dyn Dispatcher>,
    ) -> V2Result<()> {
        let handshake_timeout = self.policy_for(0).timeouts.handshake;
        let req = tokio::time::timeout(
            handshake_timeout,
            decode_vmess_request_header(&self.validator, &mut conn, self.secure_encryption_only),
        )
        .await
        .map_err(|_| V2Error::Timeout)??;

        let inb = ctx
            .inbound
            .get_or_insert_with(|| InboundSessionInfo::new(""));
        if inb.source.is_none() {
            inb.source = meta
                .remote_addr
                .map(|sa| Destination::from_socket_addr(Network::Tcp, sa));
        }
        inb.user_level = req.user.level;
        if !req.user.email.is_empty() {
            inb.user_email = Some(Arc::from(req.user.email.as_str()));
        }

        let policy = self.policy_for(req.user.level);
        let link = dispatcher.dispatch(ctx.clone(), req.target.clone()).await?;
        let transfer_type = if req.command == CMD_UDP {
            VmessTransferType::Packet
        } else {
            VmessTransferType::Stream
        };
        let (resp_body_key, resp_body_iv) =
            derive_aead_response_key_iv(&req.req_body_key, &req.req_body_iv);

        let c2s_params = VmessBodyCryptoParams {
            security: req.security,
            option: req.option,
            transfer_type,
            stream_body_key: req.req_body_key,
            stream_body_iv: req.req_body_iv,
            req_body_key: req.req_body_key,
            req_body_iv: req.req_body_iv,
        };
        let s2c_params = VmessBodyCryptoParams {
            security: req.security,
            option: req.option,
            transfer_type,
            stream_body_key: resp_body_key,
            stream_body_iv: resp_body_iv,
            req_body_key: req.req_body_key,
            req_body_iv: req.req_body_iv,
        };

        let mut body_reader = VmessBodyReader::new(&c2s_params)?;
        let mut body_writer = VmessBodyWriter::new(&s2c_params)?;
        let resp_hdr =
            encode_vmess_response_header(&resp_body_key, &resp_body_iv, req.resp_auth, 0)?;
        let send_eof =
            (req.option & OPT_CHUNK_STREAM) != 0 && !req.user.account.no_termination_signal;

        relay_vmess_inbound(
            &ctx,
            conn,
            link,
            &mut body_reader,
            &mut body_writer,
            resp_hdr,
            send_eof,
            policy,
        )
        .await
    }
}

#[allow(clippy::too_many_arguments)]
async fn relay_vmess_inbound<S: AsyncRead + AsyncWrite + Unpin>(
    ctx: &SessionContext,
    conn: S,
    link: Link,
    body_reader: &mut VmessBodyReader,
    body_writer: &mut VmessBodyWriter,
    resp_hdr: Vec<u8>,
    send_eof: bool,
    policy: SessionPolicy,
) -> V2Result<()> {
    let cancel = CancellationToken::new();
    let timer = ActivityTimer::spawn(policy.timeouts.connection_idle, cancel.clone());
    let half_closed = Arc::new(AtomicBool::new(false));
    let (mut c_read, mut c_write) = tokio::io::split(conn);
    let l_reader = link.reader.clone();
    let l_writer = link.writer.clone();

    let t1 = timer.clone();
    let hc1 = Arc::clone(&half_closed);
    let uplink = async {
        while let Some(chunk) = body_reader.read_chunk(&mut c_read).await? {
            t1.update();
            if !chunk.is_empty() {
                let mut mb = MultiBuffer::new();
                mb.push(chunk);
                l_writer.write_multi_buffer(mb).await?;
            }
        }
        l_writer.close();
        hc1.store(true, Ordering::Release);
        t1.set_timeout(policy.timeouts.downlink_only);
        Ok::<(), V2Error>(())
    };

    let t2 = timer.clone();
    let hc2 = Arc::clone(&half_closed);
    let downlink = async {
        let mut hdr_sent = false;
        while let Some(mb) = l_reader.read_multi_buffer().await? {
            t2.update();
            if !hdr_sent {
                tokio::io::AsyncWriteExt::write_all(&mut c_write, &resp_hdr).await?;
                hdr_sent = true;
            }
            body_writer.write_multi_buffer(&mut c_write, &mb).await?;
        }
        if !hdr_sent {
            tokio::io::AsyncWriteExt::write_all(&mut c_write, &resp_hdr).await?;
        }
        if send_eof {
            body_writer.write_eof(&mut c_write).await?;
        }
        tokio::io::AsyncWriteExt::flush(&mut c_write).await?;
        hc2.store(true, Ordering::Release);
        t2.set_timeout(policy.timeouts.uplink_only);
        Ok::<(), V2Error>(())
    };

    let outcome = tokio::select! {
        () = ctx.cancel.cancelled() => Err(V2Error::Canceled),
        () = cancel.cancelled() => {
            if half_closed.load(Ordering::Acquire) {
                Ok(())
            } else {
                Err(V2Error::Timeout)
            }
        }
        r = async { tokio::try_join!(uplink, downlink) } => r.map(|_| ()),
    };
    timer.cancel();
    if outcome.is_err() {
        link.reader.interrupt();
        link.writer.interrupt();
    } else {
        link.writer.close();
        link.reader.interrupt();
    }
    outcome
}

struct VmessServerSpec {
    dest: Destination,
    users: RoundRobinPicker<VmessUserEntry>,
}

pub struct VmessOutbound {
    servers: RoundRobinPicker<VmessServerSpec>,
    instance: InstanceHandle,
}

impl VmessOutbound {
    pub fn new(cfg: &OutboundConfig, instance: InstanceHandle) -> V2Result<Self> {
        let mut specs = Vec::with_capacity(cfg.receiver.len());
        for ep in &cfg.receiver {
            specs.push(parse_vmess_endpoint(ep)?);
        }
        Ok(Self {
            servers: RoundRobinPicker::new(specs)?,
            instance,
        })
    }

    fn policy_for(&self, level: u32) -> SessionPolicy {
        self.instance
            .get_feature::<dyn PolicyManager>()
            .map_or_else(SessionPolicy::default, |pm| pm.for_level(level))
    }
}

fn parse_vmess_endpoint(ep: &ServerEndpoint) -> V2Result<VmessServerSpec> {
    let addr = match &ep.address {
        Some(a) => Address::from_proto(a)?,
        None => return Err(V2Error::config("VMess ServerEndpoint missing address")),
    };
    let port =
        u16::try_from(ep.port).map_err(|_| V2Error::config("VMess server port out of range"))?;
    let mut users = Vec::with_capacity(ep.user.len());
    for u in &ep.user {
        users.push(VmessUserEntry::from_proto_user(u)?);
    }
    Ok(VmessServerSpec {
        dest: Destination::tcp(addr, port),
        users: RoundRobinPicker::new(users)?,
    })
}

#[async_trait]
impl OutboundProxy for VmessOutbound {
    async fn process(
        &self,
        ctx: &mut SessionContext,
        link: Link,
        dialer: &dyn Dialer,
    ) -> V2Result<()> {
        let target = ctx
            .outbound
            .as_ref()
            .map(|o| o.target.clone())
            .ok_or_else(|| V2Error::protocol("VMess outbound target not specified"))?;

        let server = self.servers.pick();
        let user = server.users.pick();
        let (conn, _meta) = dialer.dial(ctx, server.dest.clone()).await?;

        let command = if target.address.as_domain() == Some(MUX_COOL_DOMAIN) {
            CMD_MUX
        } else if target.network == Network::Udp {
            CMD_UDP
        } else {
            CMD_TCP
        };
        let transfer_type = if command == CMD_UDP {
            VmessTransferType::Packet
        } else {
            VmessTransferType::Stream
        };

        let (wire_security, is_zero) = user.account.resolved_wire_security();
        let mut option = OPT_CHUNK_STREAM;
        if !is_zero {
            option |= OPT_CHUNK_MASKING;
            if matches!(
                wire_security,
                VmessWireSecurity::Aes128Gcm | VmessWireSecurity::Chacha20Poly1305
            ) {
                option |= OPT_GLOBAL_PADDING;
            }
            if user.account.authenticated_length {
                option |= OPT_AUTHENTICATED_LENGTH;
            }
        } else {
            option = 0;
        }

        let mut random_material = [0u8; 33];
        rand::thread_rng().fill_bytes(&mut random_material);
        let mut req_body_key = [0u8; 16];
        let mut req_body_iv = [0u8; 16];
        req_body_key.copy_from_slice(&random_material[0..16]);
        req_body_iv.copy_from_slice(&random_material[16..32]);
        let resp_auth = random_material[32];

        let (resp_body_key, resp_body_iv) =
            derive_aead_response_key_iv(&req_body_key, &req_body_iv);

        let req_hdr_bytes = encode_vmess_request_header(
            &user.account.cmd_key,
            &req_body_iv,
            &req_body_key,
            resp_auth,
            option,
            wire_security,
            command,
            &target,
            unix_now_secs(),
        )?;

        let c2s_params = VmessBodyCryptoParams {
            security: wire_security,
            option,
            transfer_type,
            stream_body_key: req_body_key,
            stream_body_iv: req_body_iv,
            req_body_key,
            req_body_iv,
        };
        let s2c_params = VmessBodyCryptoParams {
            security: wire_security,
            option,
            transfer_type,
            stream_body_key: resp_body_key,
            stream_body_iv: resp_body_iv,
            req_body_key,
            req_body_iv,
        };

        let mut body_writer = VmessBodyWriter::new(&c2s_params)?;
        let mut body_reader = VmessBodyReader::new(&s2c_params)?;
        let behavior_seed = vmess_client_behavior_seed(&user.account.uuid_bytes);
        let send_eof = (option & OPT_CHUNK_STREAM) != 0 && !user.account.no_termination_signal;
        let policy = self.policy_for(user.level);

        let cancel = CancellationToken::new();
        let timer = ActivityTimer::spawn(policy.timeouts.connection_idle, cancel.clone());
        let half_closed = Arc::new(AtomicBool::new(false));
        let (mut c_read, mut c_write) = tokio::io::split(conn);
        let l_reader = link.reader.clone();
        let l_writer = link.writer.clone();

        let t1 = timer.clone();
        let hc1 = Arc::clone(&half_closed);
        let is_packet = transfer_type == VmessTransferType::Packet;
        let uplink = async {
            // Coalesce 0-RTT initial payload with the AEAD request header in a single flush.
            // For UDP (`VmessTransferType::Packet`), preserve individual datagram boundaries inside `MultiBuffer`!
            if is_packet {
                let first_mb = match tokio::time::timeout(
                    FIRST_PAYLOAD_TIMEOUT,
                    l_reader.read_multi_buffer(),
                )
                .await
                {
                    Ok(Ok(mb_opt)) => mb_opt,
                    Ok(Err(e)) => return Err(e),
                    Err(_) => None,
                };
                tokio::io::AsyncWriteExt::write_all(&mut c_write, &req_hdr_bytes).await?;
                if let Some(mb) = first_mb {
                    if !mb.is_empty() {
                        body_writer.write_multi_buffer(&mut c_write, &mb).await?;
                    }
                }
            } else {
                let first = try_read_first_payload(&l_reader, FIRST_PAYLOAD_TIMEOUT).await?;
                tokio::io::AsyncWriteExt::write_all(&mut c_write, &req_hdr_bytes).await?;
                if let Some(first_bytes) = first {
                    if !first_bytes.is_empty() {
                        let mb = multi_buffer_from_slice(&first_bytes);
                        body_writer.write_multi_buffer(&mut c_write, &mb).await?;
                    }
                }
            }
            tokio::io::AsyncWriteExt::flush(&mut c_write).await?;

            while let Some(mb) = l_reader.read_multi_buffer().await? {
                t1.update();
                body_writer.write_multi_buffer(&mut c_write, &mb).await?;
            }
            if send_eof {
                body_writer.write_eof(&mut c_write).await?;
            }
            tokio::io::AsyncWriteExt::flush(&mut c_write).await?;
            hc1.store(true, Ordering::Release);
            t1.set_timeout(policy.timeouts.downlink_only);
            Ok::<(), V2Error>(())
        };

        let t2 = timer.clone();
        let hc2 = Arc::clone(&half_closed);
        let downlink = async {
            decode_vmess_response_header(
                &resp_body_key,
                &resp_body_iv,
                resp_auth,
                behavior_seed,
                &mut c_read,
            )
            .await?;
            while let Some(chunk) = body_reader.read_chunk(&mut c_read).await? {
                t2.update();
                if !chunk.is_empty() {
                    let mut mb = MultiBuffer::new();
                    mb.push(chunk);
                    l_writer.write_multi_buffer(mb).await?;
                }
            }
            l_writer.close();
            hc2.store(true, Ordering::Release);
            t2.set_timeout(policy.timeouts.uplink_only);
            Ok::<(), V2Error>(())
        };

        let outcome = tokio::select! {
            () = ctx.cancel.cancelled() => Err(V2Error::Canceled),
            () = cancel.cancelled() => {
                if half_closed.load(Ordering::Acquire) {
                    Ok(())
                } else {
                    Err(V2Error::Timeout)
                }
            }
            r = async { tokio::try_join!(uplink, downlink) } => r.map(|_| ()),
        };
        timer.cancel();
        if outcome.is_err() {
            link.reader.interrupt();
            link.writer.interrupt();
        } else {
            link.writer.close();
            link.reader.interrupt();
        }
        outcome
    }
}

// ============================================================================
// Registration & V5 Simplified Config Converters
// ============================================================================

pub fn register(reg: &mut ComponentRegistry) {
    reg.register_inbound_proxy(
        <InboundConfig as prost::Name>::full_name(),
        |any: &Any, _env: ProxyEnv, handle: InstanceHandle| {
            let cfg: InboundConfig = unpack_any(any)?;
            Ok(Arc::new(VmessInbound::new(&cfg, handle)?))
        },
    );

    reg.register_outbound_proxy(
        <OutboundConfig as prost::Name>::full_name(),
        |any: &Any, _env: ProxyEnv, handle: InstanceHandle| {
            let cfg: OutboundConfig = unpack_any(any)?;
            Ok(Arc::new(VmessOutbound::new(&cfg, handle)?))
        },
    );

    reg.register_simplified_converter(
        <InboundSimplifiedConfig as prost::Name>::full_name(),
        |any: &Any| {
            let sim: InboundSimplifiedConfig = unpack_any(any)?;
            let user = sim
                .users
                .into_iter()
                .map(|id| ProtoUser {
                    level: 0,
                    email: String::new(),
                    account: Some(pack_any(&VmessProtoAccount {
                        id,
                        alter_id: 0,
                        security_settings: None,
                        tests_enabled: String::new(),
                    })),
                })
                .collect();
            Ok(pack_any(&InboundConfig {
                user,
                default: None,
                detour: None,
                secure_encryption_only: false,
            }))
        },
    );

    reg.register_simplified_converter(
        <OutboundSimplifiedConfig as prost::Name>::full_name(),
        |any: &Any| {
            let sim: OutboundSimplifiedConfig = unpack_any(any)?;
            let full = OutboundConfig {
                receiver: vec![ServerEndpoint {
                    address: sim.address,
                    port: sim.port,
                    user: vec![ProtoUser {
                        level: 0,
                        email: String::new(),
                        account: Some(pack_any(&VmessProtoAccount {
                            id: sim.uuid,
                            alter_id: 0,
                            security_settings: None,
                            tests_enabled: String::new(),
                        })),
                    }],
                }],
            };
            Ok(pack_any(&full))
        },
    );
}

#[cfg(test)]
mod tests {
    use super::kdf::vmess_kdf;
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use v2ray_common::{link_pair, LinkAsyncStream, OutboundSessionInfo, PipeOptions};
    use v2ray_core::Feature;
    use v2ray_proto::v2ray::core::common::net::{ip_or_domain, IpOrDomain};
    use v2ray_proto::v2ray::core::common::protocol::SecurityConfig;

    #[test]
    fn official_go_kdf_test_vector_matches_bit_for_bit() {
        // Exact official Go vector from `proxy/vmess/aead/kdf_test.go:12-14`!
        let derived = vmess_kdf(
            b"Demo Key for KDF Value Test",
            &[
                b"Demo Path for KDF Value Test",
                b"Demo Path for KDF Value Test2",
                b"Demo Path for KDF Value Test3",
            ],
        );
        assert_eq!(
            hex::encode(derived),
            "53e9d7e1bd7bd25022b71ead07d8a596efc8a845c7888652fd684b4903dc8892"
        );
    }

    #[test]
    fn nested_kdf_handles_over_64_byte_path_tag_via_parent_hmac() {
        let long_path = [b'X'; 100];
        let k1 = vmess_kdf(b"test-key", &[b"layer1", &long_path]);
        let k2 = vmess_kdf(b"test-key", &[b"layer1", &long_path]);
        assert_eq!(k1, k2);
        assert_ne!(k1, [0u8; 32]);
    }

    struct EchoDispatcher;
    impl Feature for EchoDispatcher {
        fn name(&self) -> &'static str {
            "echo-dispatcher"
        }
    }
    #[async_trait]
    impl Dispatcher for EchoDispatcher {
        async fn dispatch(&self, _ctx: SessionContext, dest: Destination) -> V2Result<Link> {
            let (client_link, server_link) = link_pair(PipeOptions::default());
            tokio::spawn(async move {
                let mut stream = LinkAsyncStream::new(server_link);
                let prefix = format!("[{}]", dest.host_port_string());
                let mut buf = vec![0u8; 4096];
                let mut first = true;
                loop {
                    let Ok(n) = stream.read(&mut buf).await else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    if first {
                        first = false;
                        let _ = stream.write_all(prefix.as_bytes()).await;
                    }
                    if stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                let _ = stream.shutdown().await;
            });
            Ok(client_link)
        }
    }

    struct InMemoryDialer {
        inbound: Arc<VmessInbound>,
        dispatcher: Arc<dyn Dispatcher>,
    }

    #[async_trait]
    impl Dialer for InMemoryDialer {
        async fn dial(
            &self,
            _ctx: &SessionContext,
            _dest: Destination,
        ) -> V2Result<(BoxedTransportStream, ConnectionMeta)> {
            let (c, s) = tokio::io::duplex(65536);
            let inbound = Arc::clone(&self.inbound);
            let disp = Arc::clone(&self.dispatcher);
            tokio::spawn(async move {
                let _ = inbound
                    .process(
                        SessionContext::with_inbound_tag("vmess-in"),
                        Network::Tcp,
                        Box::new(s),
                        ConnectionMeta::default(),
                        disp,
                    )
                    .await;
            });
            Ok((Box::new(c), ConnectionMeta::default()))
        }
    }

    async fn run_vmess_roundtrip(sec: SecurityType, tests_enabled: &str) {
        let uuid_str = "66ad4540-b58c-4ad2-9926-ea63445a9b57";
        let proto_user = ProtoUser {
            level: 0,
            email: "alice@v2fly.org".into(),
            account: Some(pack_any(&VmessProtoAccount {
                id: uuid_str.into(),
                alter_id: 0,
                security_settings: Some(SecurityConfig { r#type: sec as i32 }),
                tests_enabled: tests_enabled.into(),
            })),
        };

        let handle = v2ray_core::InstanceKernel::new_empty_for_test_or_weak();
        let inbound = Arc::new(
            VmessInbound::new(
                &InboundConfig {
                    user: vec![proto_user.clone()],
                    default: None,
                    detour: None,
                    secure_encryption_only: false,
                },
                handle.clone(),
            )
            .unwrap(),
        );
        let outbound = VmessOutbound::new(
            &OutboundConfig {
                receiver: vec![ServerEndpoint {
                    address: Some(IpOrDomain {
                        address: Some(ip_or_domain::Address::Ip(vec![127, 0, 0, 1])),
                    }),
                    port: 10086,
                    user: vec![proto_user],
                }],
            },
            handle,
        )
        .unwrap();

        let dialer = InMemoryDialer {
            inbound,
            dispatcher: Arc::new(EchoDispatcher),
        };

        let (app_link, proxy_link) = link_pair(PipeOptions::default());
        let mut ctx = SessionContext::new();
        ctx.outbound = Some(OutboundSessionInfo::new(Destination::tcp(
            Address::parse("example.com"),
            443,
        )));

        let out_fut = tokio::spawn(async move { outbound.process(&mut ctx, proxy_link, &dialer).await });

        let mut app_stream = LinkAsyncStream::new(app_link);
        let payload = b"hello pure-rust vmess aead chunk stream!";
        app_stream.write_all(payload).await.unwrap();
        app_stream.shutdown().await.unwrap();

        let mut received = Vec::new();
        app_stream.read_to_end(&mut received).await.unwrap();
        out_fut.await.unwrap().unwrap();

        assert_eq!(
            received,
            b"[example.com:443]hello pure-rust vmess aead chunk stream!"
        );
    }

    trait EmptyHandleExt {
        fn new_empty_for_test_or_weak() -> InstanceHandle;
    }
    impl EmptyHandleExt for v2ray_core::InstanceKernel {
        fn new_empty_for_test_or_weak() -> InstanceHandle {
            // Weak<InstanceKernel> without upgrade falls back cleanly to SessionPolicy::default().
            let weak: std::sync::Weak<v2ray_core::InstanceKernel> = std::sync::Weak::new();
            // Create via Arc::new_cyclic? Wait: InstanceKernel fields are private; check Instance::new!
            let _ = weak;
            unreachable!()
        }
    }

    #[tokio::test]
    async fn vmess_aead_roundtrip_aes_gcm_chacha20_global_padding_and_auth_len() {
        let inst = v2ray_core::Instance::new(
            v2ray_proto::v2ray::core::Config::default(),
            Arc::new(ComponentRegistry::new()),
        )
        .await
        .unwrap();
        let handle = inst.handle();

        for (sec, exp) in [
            (SecurityType::Aes128Gcm, ""),
            (SecurityType::Chacha20Poly1305, ""),
            (SecurityType::Aes128Gcm, "AuthenticatedLength"),
            (SecurityType::Chacha20Poly1305, "AuthenticatedLength"),
            (SecurityType::None, ""),
            (SecurityType::Zero, ""),
        ] {
            let uuid_str = "66ad4540-b58c-4ad2-9926-ea63445a9b57";
            let proto_user = ProtoUser {
                level: 0,
                email: "alice@v2fly.org".into(),
                account: Some(pack_any(&VmessProtoAccount {
                    id: uuid_str.into(),
                    alter_id: 0,
                    security_settings: Some(SecurityConfig { r#type: sec as i32 }),
                    tests_enabled: exp.into(),
                })),
            };
            let inbound = Arc::new(
                VmessInbound::new(
                    &InboundConfig {
                        user: vec![proto_user.clone()],
                        default: None,
                        detour: None,
                        secure_encryption_only: false,
                    },
                    handle.clone(),
                )
                .unwrap(),
            );
            let outbound = VmessOutbound::new(
                &OutboundConfig {
                    receiver: vec![ServerEndpoint {
                        address: Some(IpOrDomain {
                            address: Some(ip_or_domain::Address::Ip(vec![127, 0, 0, 1])),
                        }),
                        port: 10086,
                        user: vec![proto_user],
                    }],
                },
                handle.clone(),
            )
            .unwrap();

            let dialer = InMemoryDialer {
                inbound,
                dispatcher: Arc::new(EchoDispatcher),
            };

            let (app_link, proxy_link) = link_pair(PipeOptions::default());
            let mut ctx = SessionContext::new();
            ctx.outbound = Some(OutboundSessionInfo::new(Destination::tcp(
                Address::parse("example.com"),
                443,
            )));
            let out_fut =
                tokio::spawn(async move { outbound.process(&mut ctx, proxy_link, &dialer).await });

            let mut app_stream = LinkAsyncStream::new(app_link);
            let payload = b"hello pure-rust vmess aead chunk stream!";
            app_stream.write_all(payload).await.unwrap();
            app_stream.shutdown().await.unwrap();

            let mut received = Vec::new();
            app_stream.read_to_end(&mut received).await.unwrap();
            out_fut.await.unwrap().unwrap();
            assert_eq!(
                received,
                b"[example.com:443]hello pure-rust vmess aead chunk stream!"
            );
        }
        let _ = run_vmess_roundtrip;
    }

    #[tokio::test]
    async fn vmess_udp_preserves_datagram_boundaries_and_rejects_oversized_packet() {
        let params = VmessBodyCryptoParams {
            security: VmessWireSecurity::Aes128Gcm,
            option: OPT_CHUNK_STREAM | OPT_CHUNK_MASKING | OPT_GLOBAL_PADDING,
            transfer_type: VmessTransferType::Packet,
            stream_body_key: [0x11u8; 16],
            stream_body_iv: [0x22u8; 16],
            req_body_key: [0x11u8; 16],
            req_body_iv: [0x22u8; 16],
        };
        let mut writer = VmessBodyWriter::new(&params).unwrap();
        let mut reader = VmessBodyReader::new(&params).unwrap();

        // Two distinct UDP datagrams inside one MultiBuffer must arrive as two distinct chunks!
        let mut wire = Vec::new();
        let mut mb = MultiBuffer::new();
        mb.push(v2ray_common::IoBuffer::from_slice(b"dgram-alpha"));
        mb.push(v2ray_common::IoBuffer::from_slice(b"dgram-beta"));
        writer.write_multi_buffer(&mut wire, &mb).await.unwrap();
        writer.write_eof(&mut wire).await.unwrap();

        let mut cursor = std::io::Cursor::new(wire);
        let c1 = reader.read_chunk(&mut cursor).await.unwrap().unwrap();
        let c2 = reader.read_chunk(&mut cursor).await.unwrap().unwrap();
        assert_eq!(c1.as_slice(), b"dgram-alpha");
        assert_eq!(c2.as_slice(), b"dgram-beta");
        assert!(reader.read_chunk(&mut cursor).await.unwrap().is_none());

        // Oversized UDP datagram (> BUF_SIZE - overhead) must return Err instead of silent truncation!
        let mut oversized_mb = MultiBuffer::new();
        oversized_mb.push(v2ray_common::IoBuffer::from_slice(&vec![0xAAu8; 10_000]));
        let mut sink = Vec::new();
        assert!(writer.write_multi_buffer(&mut sink, &oversized_mb).await.is_err());
    }
}
