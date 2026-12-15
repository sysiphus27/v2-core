#![forbid(unsafe_code)]
#![allow(
    clippy::all,
    deprecated,
    non_camel_case_types,
    irrefutable_let_patterns,
    unused_qualifications
)]

use prost::Message;
use prost_reflect::DescriptorPool;
use prost_types::Any;
use std::sync::OnceLock;
use thiserror::Error;

include!(concat!(env!("OUT_DIR"), "/_includes.rs"));

/// Raw encoded `google.protobuf.FileDescriptorSet` covering all V2Ray v5 `.proto` files,
/// including `50000` custom options (`v2ray.core.common.protoext.message_opt` / `field_opt`).
pub const FILE_DESCRIPTOR_SET: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/v2ray_descriptor_set.bin"));

/// Official V2Ray `google.protobuf.Any` type URL prefix (`types.v2fly.org/`).
pub const V2RAY_TYPE_URL_PREFIX: &str = "types.v2fly.org/";

/// Process-wide singleton `prost_reflect::DescriptorPool` for V5 reflection & custom extensions.
pub fn global_descriptor_pool() -> &'static DescriptorPool {
    static POOL: OnceLock<DescriptorPool> = OnceLock::new();
    POOL.get_or_init(|| {
        DescriptorPool::decode(FILE_DESCRIPTOR_SET)
            .expect("embedded V2Ray FILE_DESCRIPTOR_SET must decode cleanly")
    })
}

#[derive(Debug, Error)]
pub enum ProtoAnyError {
    #[error("type_url mismatch: expected `{expected}`, got `{actual}`")]
    TypeMismatch { expected: String, actual: String },
    #[error("protobuf decode error for `{type_name}`: {source}")]
    Decode {
        type_name: String,
        #[source]
        source: prost::DecodeError,
    },
}

/// Normalize a `google.protobuf.Any` `type_url` into its bare Protobuf full message name
/// (e.g. `"types.v2fly.org/v2ray.core.app.dispatcher.Config"` -> `"v2ray.core.app.dispatcher.Config"`).
#[inline]
pub fn strip_type_url(type_url: &str) -> &str {
    if let Some((_, rest)) = type_url.rsplit_once('/') {
        rest
    } else {
        type_url
    }
}

/// Format an official V2Ray `types.v2fly.org/<full_name>` type URL for a generated message type.
#[inline]
pub fn type_url_for<M: prost::Name>() -> String {
    format!("{}{}", V2RAY_TYPE_URL_PREFIX, M::full_name())
}

/// Pack any generated V2Ray Protobuf message into `prost_types::Any` using `types.v2fly.org/`.
#[inline]
pub fn pack_any<M: Message + prost::Name>(msg: &M) -> Any {
    Any {
        type_url: type_url_for::<M>(),
        value: msg.encode_to_vec(),
    }
}

/// Unpack a generated V2Ray Protobuf message from `prost_types::Any`, validating its full message name.
pub fn unpack_any<M: Message + prost::Name + Default>(any: &Any) -> Result<M, ProtoAnyError> {
    let expected = M::full_name();
    let actual = strip_type_url(&any.type_url);
    if actual.is_empty() {
        if !any.value.is_empty() {
            return Err(ProtoAnyError::TypeMismatch {
                expected,
                actual: String::new(),
            });
        }
    } else if actual != expected {
        return Err(ProtoAnyError::TypeMismatch {
            expected: expected.clone(),
            actual: actual.to_owned(),
        });
    }
    M::decode(any.value.as_slice()).map_err(|source| ProtoAnyError::Decode {
        type_name: expected,
        source,
    })
}

/// Pack raw encoded bytes and a bare full message name into `prost_types::Any` using `types.v2fly.org/`.
#[inline]
pub fn pack_raw_any(full_name: &str, value: Vec<u8>) -> Any {
    let bare = strip_type_url(full_name);
    Any {
        type_url: format!("{}{}", V2RAY_TYPE_URL_PREFIX, bare),
        value,
    }
}
