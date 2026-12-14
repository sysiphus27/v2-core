//! VMess AEAD request & response header encryption/decryption (`proxy/vmess/aead/{authid,encrypt,consts}.go`).

use super::kdf::{vmess_kdf, vmess_kdf16};
use crate::drainer::BehaviorSeedLimitedDrainer;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::Aes128;
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes128Gcm, Nonce};
use rand::RngCore;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt};
use v2ray_common::{V2Error, V2Result};

pub const KDF_SALT_AUTH_ID_ENCRYPTION_KEY: &[u8] = b"AES Auth ID Encryption";
pub const KDF_SALT_AEAD_RESP_HEADER_LEN_KEY: &[u8] = b"AEAD Resp Header Len Key";
pub const KDF_SALT_AEAD_RESP_HEADER_LEN_IV: &[u8] = b"AEAD Resp Header Len IV";
pub const KDF_SALT_AEAD_RESP_HEADER_PAYLOAD_KEY: &[u8] = b"AEAD Resp Header Key";
pub const KDF_SALT_AEAD_RESP_HEADER_PAYLOAD_IV: &[u8] = b"AEAD Resp Header IV";
pub const KDF_SALT_VMESS_HEADER_PAYLOAD_AEAD_KEY: &[u8] = b"VMess Header AEAD Key";
pub const KDF_SALT_VMESS_HEADER_PAYLOAD_AEAD_IV: &[u8] = b"VMess Header AEAD Nonce";
pub const KDF_SALT_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_KEY: &[u8] = b"VMess Header AEAD Key_Length";
pub const KDF_SALT_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_IV: &[u8] = b"VMess Header AEAD Nonce_Length";

#[inline]
pub fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn new_auth_id_cipher(cmd_key: &[u8; 16]) -> Aes128 {
    let key = vmess_kdf16(cmd_key, &[KDF_SALT_AUTH_ID_ENCRYPTION_KEY]);
    Aes128::new_from_slice(&key).expect("16-byte AES-128 key")
}

/// Generate 16-byte AES-128-ECB `AuthID` (`[timestamp: 8B BE][rand: 4B][crc32_ieee: 4B BE]`, `authid.go:24-38`).
pub fn create_auth_id(cmd_key: &[u8; 16], timestamp: i64) -> [u8; 16] {
    let mut rand_bytes = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut rand_bytes);
    create_auth_id_deterministic(cmd_key, timestamp, rand_bytes)
}

pub fn create_auth_id_deterministic(
    cmd_key: &[u8; 16],
    timestamp: i64,
    rand_4b: [u8; 4],
) -> [u8; 16] {
    let mut plain = [0u8; 16];
    plain[0..8].copy_from_slice(&timestamp.to_be_bytes());
    plain[8..12].copy_from_slice(&rand_4b);
    let crc = crc32fast::hash(&plain[0..12]);
    plain[12..16].copy_from_slice(&crc.to_be_bytes());

    let cipher = new_auth_id_cipher(cmd_key);
    let mut block = aes::Block::from(plain);
    cipher.encrypt_block(&mut block);
    block.into()
}

/// Decrypt an `AuthID` block and check its internal IEEE CRC32 over the first 12 bytes.
/// Returns `Some(timestamp)` when the CRC32 matches.
pub fn try_decode_auth_id(cipher: &Aes128, auth_id: &[u8; 16]) -> Option<i64> {
    let mut block = aes::Block::from(*auth_id);
    cipher.decrypt_block(&mut block);
    let plain: [u8; 16] = block.into();
    let expected_crc = crc32fast::hash(&plain[0..12]);
    let actual_crc = u32::from_be_bytes([plain[12], plain[13], plain[14], plain[15]]);
    if expected_crc != actual_crc {
        return None;
    }
    let ts = i64::from_be_bytes(plain[0..8].try_into().unwrap());
    Some(ts)
}

/// Seal VMess AEAD Request Header (`proxy/vmess/aead/encrypt.go:15-78`).
///
/// Exact wire layout:
/// `[16B AuthID][18B EncryptedHeaderLength][8B ConnectionNonce][EncryptedHeaderPayload (N + 16B)]`
/// Notice `EncryptedHeaderLength` is placed **BEFORE** `ConnectionNonce`!
pub fn seal_vmess_aead_header(cmd_key: &[u8; 16], data: &[u8], now_secs: i64) -> V2Result<Vec<u8>> {
    if data.len() > u16::MAX as usize {
        return Err(V2Error::protocol("VMess header payload exceeds 65535 bytes"));
    }
    let auth_id = create_auth_id(cmd_key, now_secs);
    let mut connection_nonce = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut connection_nonce);

    let len_plain = (data.len() as u16).to_be_bytes();
    let enc_len = {
        let len_key = vmess_kdf16(
            cmd_key,
            &[
                KDF_SALT_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_KEY,
                &auth_id,
                &connection_nonce,
            ],
        );
        let len_iv_full = vmess_kdf(
            cmd_key,
            &[
                KDF_SALT_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_IV,
                &auth_id,
                &connection_nonce,
            ],
        );
        let aead = Aes128Gcm::new_from_slice(&len_key).expect("16-byte key");
        aead.encrypt(
            Nonce::from_slice(&len_iv_full[..12]),
            Payload {
                msg: &len_plain,
                aad: &auth_id,
            },
        )
        .map_err(|_| V2Error::crypto("VMess header length AEAD seal failed"))?
    };
    debug_assert_eq!(enc_len.len(), 18);

    let enc_payload = {
        let pay_key = vmess_kdf16(
            cmd_key,
            &[
                KDF_SALT_VMESS_HEADER_PAYLOAD_AEAD_KEY,
                &auth_id,
                &connection_nonce,
            ],
        );
        let pay_iv_full = vmess_kdf(
            cmd_key,
            &[
                KDF_SALT_VMESS_HEADER_PAYLOAD_AEAD_IV,
                &auth_id,
                &connection_nonce,
            ],
        );
        let aead = Aes128Gcm::new_from_slice(&pay_key).expect("16-byte key");
        aead.encrypt(
            Nonce::from_slice(&pay_iv_full[..12]),
            Payload {
                msg: data,
                aad: &auth_id,
            },
        )
        .map_err(|_| V2Error::crypto("VMess header payload AEAD seal failed"))?
    };

    let mut out = Vec::with_capacity(16 + 18 + 8 + enc_payload.len());
    out.extend_from_slice(&auth_id);
    out.extend_from_slice(&enc_len);
    out.extend_from_slice(&connection_nonce);
    out.extend_from_slice(&enc_payload);
    Ok(out)
}

/// Open VMess AEAD Request Header after the initial 16B `auth_id` has been read and matched (`encrypt.go:80-168`).
///
/// On failure, acknowledges all bytes read so far on `drainer` before draining and returning the error.
pub async fn open_vmess_aead_header<R: AsyncRead + Unpin>(
    cmd_key: &[u8; 16],
    auth_id: &[u8; 16],
    reader: &mut R,
    drainer: &mut BehaviorSeedLimitedDrainer,
) -> V2Result<Vec<u8>> {
    // Read 18B `EncryptedHeaderLength` followed by 8B `ConnectionNonce` (26B total).
    let mut len_and_nonce = [0u8; 18 + 8];
    if let Err(e) = read_exact_counting(reader, &mut len_and_nonce, drainer).await {
        return drainer
            .with_error(
                reader,
                V2Error::protocol(format!("VMess AEAD length/nonce read failed: {e}")),
            )
            .await;
    }
    let enc_len = &len_and_nonce[0..18];
    let nonce_8b = &len_and_nonce[18..26];

    let payload_len = {
        let len_key = vmess_kdf16(
            cmd_key,
            &[
                KDF_SALT_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_KEY,
                auth_id,
                nonce_8b,
            ],
        );
        let len_iv_full = vmess_kdf(
            cmd_key,
            &[
                KDF_SALT_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_IV,
                auth_id,
                nonce_8b,
            ],
        );
        let aead = Aes128Gcm::new_from_slice(&len_key).expect("16-byte key");
        let dec = match aead.decrypt(
            Nonce::from_slice(&len_iv_full[..12]),
            Payload {
                msg: enc_len,
                aad: auth_id,
            },
        ) {
            Ok(v) => v,
            Err(_) => {
                return drainer
                    .with_error(
                        reader,
                        V2Error::crypto("VMess AEAD header length tag mismatch"),
                    )
                    .await;
            }
        };
        u16::from_be_bytes([dec[0], dec[1]]) as usize
    };

    let mut enc_payload = vec![0u8; payload_len + 16];
    if let Err(e) = read_exact_counting(reader, &mut enc_payload, drainer).await {
        return drainer
            .with_error(
                reader,
                V2Error::protocol(format!("VMess AEAD header payload read failed: {e}")),
            )
            .await;
    }

    let pay_key = vmess_kdf16(
        cmd_key,
        &[KDF_SALT_VMESS_HEADER_PAYLOAD_AEAD_KEY, auth_id, nonce_8b],
    );
    let pay_iv_full = vmess_kdf(
        cmd_key,
        &[KDF_SALT_VMESS_HEADER_PAYLOAD_AEAD_IV, auth_id, nonce_8b],
    );
    let aead = Aes128Gcm::new_from_slice(&pay_key).expect("16-byte key");
    match aead.decrypt(
        Nonce::from_slice(&pay_iv_full[..12]),
        Payload {
            msg: &enc_payload,
            aad: auth_id,
        },
    ) {
        Ok(plain) => Ok(plain),
        Err(_) => {
            drainer
                .with_error(
                    reader,
                    V2Error::crypto("VMess AEAD header payload tag mismatch"),
                )
                .await
        }
    }
}

/// Seal VMess AEAD Response Header (`encoding/server.go:427-451`).
/// Note: Response header AEAD uses empty AAD (`&[]`), key derived from `resp_body_key`, IV from `resp_body_iv`.
pub fn seal_vmess_aead_response_header(
    resp_body_key: &[u8; 16],
    resp_body_iv: &[u8; 16],
    plain_resp_header: &[u8],
) -> V2Result<Vec<u8>> {
    if plain_resp_header.len() > u16::MAX as usize {
        return Err(V2Error::protocol("VMess response header too large"));
    }
    let len_bytes = (plain_resp_header.len() as u16).to_be_bytes();
    let enc_len = {
        let k = vmess_kdf16(resp_body_key, &[KDF_SALT_AEAD_RESP_HEADER_LEN_KEY]);
        let iv = vmess_kdf(resp_body_iv, &[KDF_SALT_AEAD_RESP_HEADER_LEN_IV]);
        let aead = Aes128Gcm::new_from_slice(&k).expect("16-byte key");
        aead.encrypt(Nonce::from_slice(&iv[..12]), len_bytes.as_slice())
            .map_err(|_| V2Error::crypto("VMess response header length seal failed"))?
    };
    let enc_payload = {
        let k = vmess_kdf16(resp_body_key, &[KDF_SALT_AEAD_RESP_HEADER_PAYLOAD_KEY]);
        let iv = vmess_kdf(resp_body_iv, &[KDF_SALT_AEAD_RESP_HEADER_PAYLOAD_IV]);
        let aead = Aes128Gcm::new_from_slice(&k).expect("16-byte key");
        aead.encrypt(Nonce::from_slice(&iv[..12]), plain_resp_header)
            .map_err(|_| V2Error::crypto("VMess response header payload seal failed"))?
    };
    let mut out = Vec::with_capacity(18 + enc_payload.len());
    out.extend_from_slice(&enc_len);
    out.extend_from_slice(&enc_payload);
    Ok(out)
}

/// Open VMess AEAD Response Header (`encoding/client.go:233-275`).
pub async fn open_vmess_aead_response_header<R: AsyncRead + Unpin>(
    resp_body_key: &[u8; 16],
    resp_body_iv: &[u8; 16],
    reader: &mut R,
    drainer: &mut BehaviorSeedLimitedDrainer,
) -> V2Result<Vec<u8>> {
    let mut enc_len = [0u8; 18];
    if let Err(e) = read_exact_counting(reader, &mut enc_len, drainer).await {
        return drainer
            .with_error(
                reader,
                V2Error::protocol(format!("VMess response header length read failed: {e}")),
            )
            .await;
    }

    let resp_len = {
        let k = vmess_kdf16(resp_body_key, &[KDF_SALT_AEAD_RESP_HEADER_LEN_KEY]);
        let iv = vmess_kdf(resp_body_iv, &[KDF_SALT_AEAD_RESP_HEADER_LEN_IV]);
        let aead = Aes128Gcm::new_from_slice(&k).expect("16-byte key");
        let dec = match aead.decrypt(Nonce::from_slice(&iv[..12]), enc_len.as_slice()) {
            Ok(v) => v,
            Err(_) => {
                return drainer
                    .with_error(
                        reader,
                        V2Error::crypto("VMess response header length decrypt failed"),
                    )
                    .await;
            }
        };
        u16::from_be_bytes([dec[0], dec[1]]) as usize
    };

    let mut enc_payload = vec![0u8; resp_len + 16];
    if let Err(e) = read_exact_counting(reader, &mut enc_payload, drainer).await {
        return drainer
            .with_error(
                reader,
                V2Error::protocol(format!("VMess response header payload read failed: {e}")),
            )
            .await;
    }

    let k = vmess_kdf16(resp_body_key, &[KDF_SALT_AEAD_RESP_HEADER_PAYLOAD_KEY]);
    let iv = vmess_kdf(resp_body_iv, &[KDF_SALT_AEAD_RESP_HEADER_PAYLOAD_IV]);
    let aead = Aes128Gcm::new_from_slice(&k).expect("16-byte key");
    match aead.decrypt(Nonce::from_slice(&iv[..12]), enc_payload.as_slice()) {
        Ok(plain) => Ok(plain),
        Err(_) => {
            drainer
                .with_error(
                    reader,
                    V2Error::crypto("VMess response header payload decrypt failed"),
                )
                .await
        }
    }
}

async fn read_exact_counting<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
    drainer: &mut BehaviorSeedLimitedDrainer,
) -> std::io::Result<()> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = reader.read(&mut buf[filled..]).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "early EOF during VMess AEAD header read",
            ));
        }
        filled += n;
        drainer.acknowledge_receive(n);
    }
    Ok(())
}
