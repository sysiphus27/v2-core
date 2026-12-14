use thiserror::Error;

pub type V2Result<T> = Result<T, V2Error>;

#[derive(Debug, Error)]
pub enum V2Error {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("protocol error: {0}")]
    Protocol(String),

    #[error("crypto/authentication error: {0}")]
    Crypto(String),

    #[error("pipe closed")]
    PipeClosed,

    #[error("operation timed out")]
    Timeout,

    #[error("operation canceled")]
    Canceled,

    #[error("not found: {0}")]
    NotFound(String),

    #[error("missing required feature: {0}")]
    MissingFeature(String),

    #[error("persistent storage not configured")]
    StorageNotConfigured,

    #[error("restricted mode violation: {0}")]
    RestrictedMode(String),

    #[error("no route matched")]
    NoRoute,

    #[error("unsupported: {0}")]
    Unsupported(String),

    #[error("protobuf decode error: {0}")]
    ProtoDecode(#[from] prost::DecodeError),

    #[error("protobuf any error: {0}")]
    ProtoAny(#[from] v2ray_proto::ProtoAnyError),

    #[error("{0}")]
    Other(String),
}

impl V2Error {
    #[inline]
    pub fn config(msg: impl Into<String>) -> Self {
        Self::Config(msg.into())
    }

    #[inline]
    pub fn protocol(msg: impl Into<String>) -> Self {
        Self::Protocol(msg.into())
    }

    #[inline]
    pub fn crypto(msg: impl Into<String>) -> Self {
        Self::Crypto(msg.into())
    }

    #[inline]
    pub fn other(msg: impl Into<String>) -> Self {
        Self::Other(msg.into())
    }
}
