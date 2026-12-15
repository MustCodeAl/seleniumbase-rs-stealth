//! Reads the first flight of a QUIC client without the client's keys.
//!
//! An Initial packet is protected with keys derived from its own Destination Connection ID
//! (RFC 9001 section 5.2), so anyone who sees the datagram can decrypt it. This module does
//! that, reassembles the CRYPTO frames and parses the TLS `ClientHello` inside, including the
//! `quic_transport_parameters` extension in wire order.
//!
//! Versions: QUIC v1 (RFC 9001) and v2 (RFC 9369). The salts and labels are from those RFCs;
//! the unit tests decrypt the RFC 9001 appendix A.2 packet and compare the derived keys with
//! appendix A.1.

use std::collections::BTreeMap;

use ring::{aead, hkdf};
use serde_json::{Value, json};

use super::h3wire::{hex, read_varint};

const QUIC_RFC9000_VERSION: u32 = 0x0000_0001;

/// Wire identifier for RFC 9000 QUIC v1 long headers.
pub const VERSION_1: u32 = QUIC_RFC9000_VERSION;
/// QUIC version 2 (RFC 9369).
pub const VERSION_2: u32 = 0x6b33_43cf;

const SALT_V1: &str = "38762cf7f55934b34d179ae6a4c80cadccbb7f0a";
const SALT_V2: &str = "0dede3def700a6db819381be6e269dcbf9bd2ed9";

use crate::network::capture::record::HEX_RADIX;
use crate::network::spec::ids::BITS_PER_BYTE;

const INITIAL_SECRET_LEN: usize = 32;
const QUIC_INITIAL_KEY_LEN: usize = 16;
const QUIC_INITIAL_IV_LEN: usize = 12;
const QUIC_INITIAL_HP_KEY_LEN: usize = 16;

const QUIC_LONG_HEADER_FORM_BIT: u8 = 0x80;
const QUIC_LONG_HEADER_VERSION_END: usize = 5;
const QUIC_LONG_HEADER_TYPE_SHIFT: u8 = 4;
const QUIC_LONG_HEADER_TYPE_MASK: u8 = 0x03;

const QUIC_MAX_PACKET_NUMBER_LEN: usize = 4;
const QUIC_HP_SAMPLE_LEN: usize = 16;
const QUIC_LONG_HEADER_HP_MASK: u8 = 0x0f;
const QUIC_PN_LEN_MASK: u8 = 0x03;
const QUIC_NONCE_PN_OFFSET: usize = 4;

const QUIC_FRAME_PADDING: u64 = 0x00;
const QUIC_FRAME_PING: u64 = 0x01;
const QUIC_FRAME_ACK: u64 = 0x02;
const QUIC_FRAME_ACK_ECN: u64 = 0x03;
const QUIC_FRAME_CRYPTO: u64 = 0x06;
const QUIC_ACK_HEADER_VARINTS: usize = 3;
const QUIC_ACK_ECN_COUNTERS: usize = 3;

const TLS_HANDSHAKE_HEADER_LEN: usize = 4;
const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 1;
const TLS_LENGTH_HIGH_SHIFT: u8 = 16;
const TLS_CLIENT_HELLO_RANDOM_LEN: usize = 32;

const LOW_BYTE_MASK: u16 = 0x00ff;
const LOW_NIBBLE_MASK: u16 = 0x000f;
const TLS_GREASE_LOW_NIBBLE: u16 = 0x000a;
const TP_GREASE_OFFSET: u64 = 27;
const TP_GREASE_STRIDE: u64 = 31;

const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_STATUS_REQUEST: u16 = 0x0005;
const EXT_SUPPORTED_GROUPS: u16 = 0x000a;
const EXT_EC_POINT_FORMATS: u16 = 0x000b;
const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000d;
const EXT_ALPN: u16 = 0x0010;
const EXT_SIGNED_CERTIFICATE_TIMESTAMP: u16 = 0x0012;
const EXT_PADDING: u16 = 0x0015;
const EXT_EXTENDED_MASTER_SECRET: u16 = 0x0017;
const EXT_COMPRESS_CERTIFICATE: u16 = 0x001b;
const EXT_SESSION_TICKET: u16 = 0x0023;
const EXT_PRE_SHARED_KEY: u16 = 0x0029;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
const EXT_PSK_KEY_EXCHANGE_MODES: u16 = 0x002d;
const EXT_KEY_SHARE: u16 = 0x0033;
const EXT_QUIC_TRANSPORT_PARAMETERS: u16 = 0x0039;
const EXT_ALPS_PRE_RFC: u16 = 0x4469;
const EXT_APPLICATION_SETTINGS: u16 = 0x44cd;
const EXT_ENCRYPTED_CLIENT_HELLO: u16 = 0xfe0d;
const EXT_RENEGOTIATION_INFO: u16 = 0xff01;
const EXT_QUIC_TRANSPORT_PARAMETERS_DRAFT: u16 = 0xffa5;
const EXTENSION_PREVIEW_BYTES: usize = 32;

const TP_ORIGINAL_DESTINATION_CONNECTION_ID: u64 = 0x00;
const TP_MAX_IDLE_TIMEOUT: u64 = 0x01;
const TP_STATELESS_RESET_TOKEN: u64 = 0x02;
const TP_MAX_UDP_PAYLOAD_SIZE: u64 = 0x03;
const TP_INITIAL_MAX_DATA: u64 = 0x04;
const TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL: u64 = 0x05;
const TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE: u64 = 0x06;
const TP_INITIAL_MAX_STREAM_DATA_UNI: u64 = 0x07;
const TP_INITIAL_MAX_STREAMS_BIDI: u64 = 0x08;
const TP_INITIAL_MAX_STREAMS_UNI: u64 = 0x09;
const TP_ACK_DELAY_EXPONENT: u64 = 0x0a;
const TP_MAX_ACK_DELAY: u64 = 0x0b;
const TP_DISABLE_ACTIVE_MIGRATION: u64 = 0x0c;
const TP_PREFERRED_ADDRESS: u64 = 0x0d;
const TP_ACTIVE_CONNECTION_ID_LIMIT: u64 = 0x0e;
const TP_INITIAL_SOURCE_CONNECTION_ID: u64 = 0x0f;
const TP_RETRY_SOURCE_CONNECTION_ID: u64 = 0x10;
const TP_VERSION_INFORMATION: u64 = 0x11;
const TP_MAX_DATAGRAM_FRAME_SIZE: u64 = 0x20;
const TP_GREASE_QUIC_BIT: u64 = 0x2ab2;

/// Parses hex text, ignoring anything that is not a hex digit.
pub fn unhex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.bytes().filter(u8::is_ascii_hexdigit).collect();
    digits
        .chunks(2)
        .filter_map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, HEX_RADIX).ok())
        .collect()
}

struct Len(usize);

impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

/// Errors returned while parsing or decrypting a QUIC Initial packet and its transport parameters.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum InitialPacketError {
    /// The QUIC version is neither RFC 9000 v1 nor RFC 9369 v2.
    #[error("QUIC version {version:#x} is not decoded")]
    UnsupportedVersion {
        /// The unsupported wire version number.
        version: u32,
    },
    /// The datagram is empty or ended before a required header, sample, or parameter field.
    #[error("truncated QUIC {field}")]
    Truncated {
        /// Which field ended early.
        field: &'static str,
    },
    /// A packet does not carry a long header or is not an Initial packet for its version.
    #[error("not a QUIC Initial packet: {reason}")]
    NotInitial {
        /// Why the header did not match an Initial packet.
        reason: String,
    },
    /// A varint length field did not fit in `usize` or exceeded the datagram bounds.
    #[error("invalid QUIC length for {field}")]
    InvalidLength {
        /// Which length field was invalid.
        field: &'static str,
    },
    /// Key derivation, header protection removal, or AEAD decryption failed.
    #[error("QUIC initial crypto failed: {stage}")]
    Crypto {
        /// Which cryptographic operation failed.
        stage: &'static str,
    },
}

/// TLS 1.3 `HKDF-Expand-Label` with an empty context (RFC 8446 section 7.1).
fn expand_label(prk: &hkdf::Prk, label: &str, len: usize) -> Result<Vec<u8>, InitialPacketError> {
    let full = format!("tls13 {label}");
    let mut info = Vec::new();
    let len_u16 = u16::try_from(len).map_err(|_err| InitialPacketError::InvalidLength {
        field: "hkdf output length",
    })?;
    let full_len = u8::try_from(full.len()).map_err(|_err| InitialPacketError::InvalidLength {
        field: "hkdf label length",
    })?;
    info.extend_from_slice(&len_u16.to_be_bytes());
    info.push(full_len);
    info.extend_from_slice(full.as_bytes());
    info.push(0);
    let info = [info.as_slice()];
    let okm = prk
        .expand(&info, Len(len))
        .map_err(|_unspecified| InitialPacketError::Crypto {
            stage: "hkdf expand",
        })?;
    let mut out = vec![0_u8; len];
    okm.fill(&mut out)
        .map_err(|_unspecified| InitialPacketError::Crypto { stage: "hkdf fill" })?;
    Ok(out)
}

/// The client's Initial packet protection keys.
#[derive(Debug, PartialEq, Eq)]
pub struct InitialKeys {
    /// AEAD key (AES-128-GCM).
    pub key: Vec<u8>,
    /// AEAD IV.
    pub iv: Vec<u8>,
    /// Header protection key (AES-128).
    pub hp: Vec<u8>,
}

/// Derives the client Initial keys for a Destination Connection ID.
///
/// # Errors
///
/// Returns [`InitialPacketError`] when `version` is unsupported or HKDF key derivation fails.
pub fn client_initial_keys(version: u32, dcid: &[u8]) -> Result<InitialKeys, InitialPacketError> {
    let (salt, key_label, iv_label, hp_label) = match version {
        VERSION_1 => (SALT_V1, "quic key", "quic iv", "quic hp"),
        VERSION_2 => (SALT_V2, "quicv2 key", "quicv2 iv", "quicv2 hp"),
        other => {
            return Err(InitialPacketError::UnsupportedVersion { version: other });
        }
    };
    let initial_secret = hkdf::Salt::new(hkdf::HKDF_SHA256, &unhex(salt)).extract(dcid);
    let client_secret = expand_label(&initial_secret, "client in", INITIAL_SECRET_LEN)?;
    let prk = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, &client_secret);
    Ok(InitialKeys {
        key: expand_label(&prk, key_label, QUIC_INITIAL_KEY_LEN)?,
        iv: expand_label(&prk, iv_label, QUIC_INITIAL_IV_LEN)?,
        hp: expand_label(&prk, hp_label, QUIC_INITIAL_HP_KEY_LEN)?,
    })
}

/// The unprotected fields of a long header that opens an Initial packet.
#[derive(Clone)]
pub struct LongHeader {
    /// QUIC version.
    pub version: u32,
    /// Destination Connection ID.
    pub dcid: Vec<u8>,
    /// Source Connection ID.
    pub scid: Vec<u8>,
    /// Packet type bits as written for this version (v1: 0 Initial; v2: 1 Initial).
    pub packet_type: u8,
    /// Retry/address-validation token.
    pub token: Vec<u8>,
    /// The Length field: packet number plus payload plus tag.
    pub length: usize,
    /// Offset of the (protected) packet number.
    pub pn_offset: usize,
}

impl std::fmt::Debug for LongHeader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LongHeader")
            .field("version", &self.version)
            .field("dcid", &self.dcid)
            .field("scid", &self.scid)
            .field("packet_type", &self.packet_type)
            .field("token_len", &self.token.len())
            .field("length", &self.length)
            .field("pn_offset", &self.pn_offset)
            .finish()
    }
}

/// Reads the long header of the packet at the start of `dgram`.
///
/// # Errors
///
/// Returns [`InitialPacketError`] when `dgram` is truncated, not a long header, or not an Initial packet.
pub fn parse_long_header(dgram: &[u8]) -> Result<LongHeader, InitialPacketError> {
    let first = *dgram.first().ok_or(InitialPacketError::Truncated {
        field: "empty datagram",
    })?;
    if first & QUIC_LONG_HEADER_FORM_BIT == 0 {
        return Err(InitialPacketError::NotInitial {
            reason: "short header".to_owned(),
        });
    }
    let version = u32::from_be_bytes(
        dgram
            .get(1..QUIC_LONG_HEADER_VERSION_END)
            .ok_or(InitialPacketError::Truncated {
                field: "version bytes",
            })?
            .try_into()
            .map_err(|_err| InitialPacketError::Truncated {
                field: "version bytes",
            })?,
    );
    let mut pos = QUIC_LONG_HEADER_VERSION_END;
    let dcid_len = usize::from(*dgram.get(pos).ok_or(InitialPacketError::Truncated {
        field: "dcid length",
    })?);
    pos += 1;
    let dcid = dgram
        .get(pos..pos + dcid_len)
        .ok_or(InitialPacketError::Truncated { field: "dcid" })?
        .to_vec();
    pos += dcid_len;
    let scid_len = usize::from(*dgram.get(pos).ok_or(InitialPacketError::Truncated {
        field: "scid length",
    })?);
    pos += 1;
    let scid = dgram
        .get(pos..pos + scid_len)
        .ok_or(InitialPacketError::Truncated { field: "scid" })?
        .to_vec();
    pos += scid_len;
    let packet_type = (first >> QUIC_LONG_HEADER_TYPE_SHIFT) & QUIC_LONG_HEADER_TYPE_MASK;
    let initial_type = u8::from(version == VERSION_2);
    if packet_type != initial_type {
        return Err(InitialPacketError::NotInitial {
            reason: format!("packet type bits {packet_type}"),
        });
    }
    let token_len = read_varint(dgram, &mut pos).ok_or(InitialPacketError::Truncated {
        field: "token length",
    })?;
    let token_len =
        usize::try_from(token_len).map_err(|_err| InitialPacketError::InvalidLength {
            field: "token length",
        })?;
    let token = dgram
        .get(pos..pos + token_len)
        .ok_or(InitialPacketError::Truncated { field: "token" })?
        .to_vec();
    pos += token_len;
    let length = read_varint(dgram, &mut pos).ok_or(InitialPacketError::Truncated {
        field: "packet length",
    })?;
    let length = usize::try_from(length).map_err(|_err| InitialPacketError::InvalidLength {
        field: "packet length",
    })?;
    if pos + length > dgram.len() {
        return Err(InitialPacketError::InvalidLength {
            field: "packet longer than datagram",
        });
    }
    Ok(LongHeader {
        version,
        dcid,
        scid,
        packet_type,
        token,
        length,
        pn_offset: pos,
    })
}

/// A decrypted Initial packet.
#[derive(Clone, Debug)]
pub struct Initial {
    /// The unprotected header fields.
    pub header: LongHeader,
    pub packet_number: u64,
    /// Packet number length in bytes.
    pub pn_len: usize,
    /// The decrypted frames.
    pub frames: Vec<u8>,
    /// Bytes of the datagram this packet used.
    pub packet_len: usize,
}

/// Removes header protection and decrypts the Initial packet at the start of `dgram`.
///
/// # Errors
///
/// Returns [`InitialPacketError`] when the header is invalid or header-protection / AEAD decryption fails.
pub fn decrypt_initial(dgram: &[u8]) -> Result<Initial, InitialPacketError> {
    let header = parse_long_header(dgram)?;
    let keys = client_initial_keys(header.version, &header.dcid)?;
    let packet_len = header.pn_offset + header.length;
    let mut packet = dgram[..packet_len].to_vec();

    let sample_start = header.pn_offset + QUIC_MAX_PACKET_NUMBER_LEN;
    let sample = packet
        .get(sample_start..sample_start + QUIC_HP_SAMPLE_LEN)
        .ok_or(InitialPacketError::Truncated {
            field: "header protection sample",
        })?;
    let hp = aead::quic::HeaderProtectionKey::new(&aead::quic::AES_128, &keys.hp)
        .map_err(|_unspecified| InitialPacketError::Crypto { stage: "hp key" })?;
    let mask = hp
        .new_mask(sample)
        .map_err(|_unspecified| InitialPacketError::Crypto { stage: "hp mask" })?;

    packet[0] ^= mask[0] & QUIC_LONG_HEADER_HP_MASK;
    let pn_len = usize::from(packet[0] & QUIC_PN_LEN_MASK) + 1;
    let mut packet_number = 0_u64;
    for i in 0..pn_len {
        packet[header.pn_offset + i] ^= mask[1 + i];
        packet_number = (packet_number << BITS_PER_BYTE) | u64::from(packet[header.pn_offset + i]);
    }

    let mut nonce = [0_u8; QUIC_INITIAL_IV_LEN];
    nonce.copy_from_slice(&keys.iv);
    for (slot, byte) in nonce[QUIC_NONCE_PN_OFFSET..]
        .iter_mut()
        .zip(packet_number.to_be_bytes())
    {
        *slot ^= byte;
    }
    let payload_start = header.pn_offset + pn_len;
    let aad = packet[..payload_start].to_vec();
    let mut body = packet[payload_start..].to_vec();
    let key = aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::AES_128_GCM, &keys.key)
            .map_err(|_unspecified| InitialPacketError::Crypto { stage: "aead key" })?,
    );
    let plain = key
        .open_in_place(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(aad),
            &mut body,
        )
        .map_err(|_unspecified| InitialPacketError::Crypto {
            stage: "AEAD open failed (wrong keys or not an Initial of this connection)",
        })?;
    Ok(Initial {
        header,
        packet_number,
        pn_len,
        frames: plain.to_vec(),
        packet_len,
    })
}

/// Reassembled payload slice carried by a QUIC `CRYPTO` frame (RFC 9000 Section 19.6).
#[derive(Clone, Debug)]
pub struct CryptoFrame {
    /// Offset in the crypto stream.
    pub offset: u64,
    pub data: Vec<u8>,
}

/// Frames of an Initial payload in wire order: a description for each, and the CRYPTO data.
pub fn read_frames(plain: &[u8]) -> (Vec<String>, Vec<CryptoFrame>) {
    let mut names = Vec::new();
    let mut crypto = Vec::new();
    let mut pos = 0;
    while pos < plain.len() {
        let Some(ty) = read_varint(plain, &mut pos) else {
            break;
        };
        match ty {
            QUIC_FRAME_PADDING => {
                let mut run = 1;
                while plain.get(pos) == Some(&0) {
                    pos += 1;
                    run += 1;
                }
                names.push(format!("PADDING x{run}"));
            }
            QUIC_FRAME_PING => names.push("PING".into()),
            QUIC_FRAME_ACK | QUIC_FRAME_ACK_ECN => {
                let mut fields = Vec::new();
                for _ in 0..QUIC_ACK_HEADER_VARINTS {
                    fields.push(read_varint(plain, &mut pos));
                }
                let first_range = read_varint(plain, &mut pos);
                let ranges = fields[2].unwrap_or(0);
                for _ in 0..ranges {
                    let _ = read_varint(plain, &mut pos);
                    let _ = read_varint(plain, &mut pos);
                }
                if ty == QUIC_FRAME_ACK_ECN {
                    for _ in 0..QUIC_ACK_ECN_COUNTERS {
                        let _ = read_varint(plain, &mut pos);
                    }
                }
                names.push(format!(
                    "ACK largest={:?} first_range={first_range:?}",
                    fields[0]
                ));
            }
            QUIC_FRAME_CRYPTO => {
                let (Some(offset), Some(len)) =
                    (read_varint(plain, &mut pos), read_varint(plain, &mut pos))
                else {
                    break;
                };
                let len = match usize::try_from(len) {
                    Ok(len) => len,
                    Err(error) => {
                        tracing::debug!(len, %error, "QUIC CRYPTO length exceeds usize");
                        break;
                    }
                };
                let Some(data) = plain.get(pos..pos + len) else {
                    names.push("CRYPTO (truncated)".into());
                    break;
                };
                pos += len;
                names.push(format!("CRYPTO off={offset} len={len}"));
                crypto.push(CryptoFrame {
                    offset,
                    data: data.to_vec(),
                });
            }
            other => {
                names.push(format!("frame type {other:#x} (stop)"));
                break;
            }
        }
    }
    (names, crypto)
}

/// CRYPTO data from several packets, joined into the contiguous prefix of the stream.
#[derive(Default, Debug)]
pub struct CryptoStream {
    chunks: BTreeMap<u64, Vec<u8>>,
}

impl CryptoStream {
    /// Records a frame slice at its byte offset, keeping the longer payload if offsets overlap.
    pub fn add(&mut self, frame: &CryptoFrame) {
        let slot = self.chunks.entry(frame.offset).or_default();
        if slot.len() < frame.data.len() {
            slot.clone_from(&frame.data);
        }
    }

    /// The bytes from offset 0 up to the first gap.
    #[must_use]
    pub fn contiguous(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (offset, data) in &self.chunks {
            let have = out.len() as u64;
            if *offset > have {
                break;
            }
            let skip = usize::try_from(have - offset).unwrap_or(usize::MAX);
            if skip < data.len() {
                out.extend_from_slice(&data[skip..]);
            }
        }
        out
    }
}

/// A parsed TLS `ClientHello`.
#[derive(Clone, Debug)]
pub struct ClientHello {
    pub legacy_version: u16,
    /// Length of the legacy session id.
    pub session_id_len: usize,
    /// Cipher suites in wire order.
    pub cipher_suites: Vec<u16>,
    /// Compression methods.
    pub compression: Vec<u8>,
    /// Extensions in wire order: `(type, data)`.
    pub extensions: Vec<(u16, Vec<u8>)>,
    /// Bytes the whole handshake message used (header included).
    pub message_len: usize,
}

/// Parse state of a `ClientHello` that may be split over several packets.
#[derive(Debug)]
pub enum HelloState {
    /// More CRYPTO data is needed.
    Incomplete,
    /// The data is not a `ClientHello`.
    Malformed(String),
}

fn be16(buf: &[u8], pos: &mut usize) -> Option<u16> {
    let value = u16::from_be_bytes(buf.get(*pos..*pos + 2)?.try_into().ok()?);
    *pos += 2;
    Some(value)
}

/// Parses the `ClientHello` at the start of the crypto stream.
///
/// # Errors
///
/// Returns [`HelloState::Incomplete`] if more bytes are needed or [`HelloState::Malformed`] if invalid.
pub fn parse_client_hello(stream: &[u8]) -> Result<ClientHello, HelloState> {
    let [handshake_type, len_high, len_mid, len_low, ..] = *stream else {
        return Err(HelloState::Incomplete);
    };
    if handshake_type != TLS_HANDSHAKE_CLIENT_HELLO {
        return Err(HelloState::Malformed(format!(
            "handshake type {handshake_type} is not ClientHello"
        )));
    }
    let len = (usize::from(len_high) << TLS_LENGTH_HIGH_SHIFT)
        | (usize::from(len_mid) << BITS_PER_BYTE)
        | usize::from(len_low);
    if stream.len() < TLS_HANDSHAKE_HEADER_LEN + len {
        return Err(HelloState::Incomplete);
    }
    let body = &stream[TLS_HANDSHAKE_HEADER_LEN..TLS_HANDSHAKE_HEADER_LEN + len];
    let bad = |what: &str| HelloState::Malformed(what.to_owned());
    let mut pos = 0;
    let legacy_version = be16(body, &mut pos).ok_or_else(|| bad("version"))?;
    pos += TLS_CLIENT_HELLO_RANDOM_LEN;
    let sid_len = usize::from(*body.get(pos).ok_or_else(|| bad("session id"))?);
    pos += 1 + sid_len;
    let suites_len = usize::from(be16(body, &mut pos).ok_or_else(|| bad("suites"))?);
    let suite_bytes = body
        .get(pos..pos + suites_len)
        .ok_or_else(|| bad("suites"))?;
    let cipher_suites = suite_bytes
        .chunks(2)
        .filter(|c| c.len() == 2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect();
    pos += suites_len;
    let comp_len = usize::from(*body.get(pos).ok_or_else(|| bad("compression"))?);
    pos += 1;
    let compression = body
        .get(pos..pos + comp_len)
        .ok_or_else(|| bad("compression"))?
        .to_vec();
    pos += comp_len;
    let ext_total = usize::from(be16(body, &mut pos).ok_or_else(|| bad("extensions"))?);
    let ext_end = pos + ext_total;
    if ext_end > body.len() {
        return Err(bad("extensions overrun"));
    }
    let mut extensions = Vec::new();
    while pos < ext_end {
        let ty = be16(body, &mut pos).ok_or_else(|| bad("extension type"))?;
        let elen = usize::from(be16(body, &mut pos).ok_or_else(|| bad("extension length"))?);
        let data = body
            .get(pos..pos + elen)
            .ok_or_else(|| bad("extension data"))?;
        pos += elen;
        extensions.push((ty, data.to_vec()));
    }
    Ok(ClientHello {
        legacy_version,
        session_id_len: sid_len,
        cipher_suites,
        compression,
        extensions,
        message_len: TLS_HANDSHAKE_HEADER_LEN + len,
    })
}

/// GREASE values of TLS (RFC 8701): both bytes equal, low nibble 0xa.
#[must_use]
pub fn is_tls_grease(value: u16) -> bool {
    value >> BITS_PER_BYTE == value & LOW_BYTE_MASK
        && value & LOW_NIBBLE_MASK == TLS_GREASE_LOW_NIBBLE
}

/// GREASE transport parameter ids: `31 * N + 27` (RFC 9000 section 18.1).
#[must_use]
pub fn is_tp_grease(id: u64) -> bool {
    id >= TP_GREASE_OFFSET && (id - TP_GREASE_OFFSET).is_multiple_of(TP_GREASE_STRIDE)
}

/// Names of the TLS extensions that matter for a QUIC client.
#[must_use]
pub fn extension_name(id: u16) -> &'static str {
    match id {
        EXT_SERVER_NAME => "server_name",
        EXT_STATUS_REQUEST => "status_request",
        EXT_SUPPORTED_GROUPS => "supported_groups",
        EXT_EC_POINT_FORMATS => "ec_point_formats",
        EXT_SIGNATURE_ALGORITHMS => "signature_algorithms",
        EXT_ALPN => "application_layer_protocol_negotiation",
        EXT_SIGNED_CERTIFICATE_TIMESTAMP => "signed_certificate_timestamp",
        EXT_PADDING => "padding",
        EXT_EXTENDED_MASTER_SECRET => "extended_master_secret",
        EXT_COMPRESS_CERTIFICATE => "compress_certificate",
        EXT_SESSION_TICKET => "session_ticket",
        EXT_PRE_SHARED_KEY => "pre_shared_key",
        EXT_SUPPORTED_VERSIONS => "supported_versions",
        EXT_PSK_KEY_EXCHANGE_MODES => "psk_key_exchange_modes",
        EXT_KEY_SHARE => "key_share",
        EXT_QUIC_TRANSPORT_PARAMETERS => "quic_transport_parameters",
        EXT_ALPS_PRE_RFC => "application_settings (old codepoint)",
        EXT_APPLICATION_SETTINGS => "application_settings",
        EXT_ENCRYPTED_CLIENT_HELLO => "encrypted_client_hello",
        EXT_RENEGOTIATION_INFO => "renegotiation_info",
        EXT_QUIC_TRANSPORT_PARAMETERS_DRAFT => "quic_transport_parameters (draft codepoint)",
        ext_id if is_tls_grease(ext_id) => "GREASE",
        _ => "unlabelled",
    }
}

/// The RFC-defined transport parameter names; anything else is left unlabelled on purpose.
#[must_use]
pub fn tp_name(id: u64) -> &'static str {
    match id {
        TP_ORIGINAL_DESTINATION_CONNECTION_ID => "original_destination_connection_id",
        TP_MAX_IDLE_TIMEOUT => "max_idle_timeout",
        TP_STATELESS_RESET_TOKEN => "stateless_reset_token",
        TP_MAX_UDP_PAYLOAD_SIZE => "max_udp_payload_size",
        TP_INITIAL_MAX_DATA => "initial_max_data",
        TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL => "initial_max_stream_data_bidi_local",
        TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE => "initial_max_stream_data_bidi_remote",
        TP_INITIAL_MAX_STREAM_DATA_UNI => "initial_max_stream_data_uni",
        TP_INITIAL_MAX_STREAMS_BIDI => "initial_max_streams_bidi",
        TP_INITIAL_MAX_STREAMS_UNI => "initial_max_streams_uni",
        TP_ACK_DELAY_EXPONENT => "ack_delay_exponent",
        TP_MAX_ACK_DELAY => "max_ack_delay",
        TP_DISABLE_ACTIVE_MIGRATION => "disable_active_migration",
        TP_PREFERRED_ADDRESS => "preferred_address",
        TP_ACTIVE_CONNECTION_ID_LIMIT => "active_connection_id_limit",
        TP_INITIAL_SOURCE_CONNECTION_ID => "initial_source_connection_id",
        TP_RETRY_SOURCE_CONNECTION_ID => "retry_source_connection_id",
        TP_VERSION_INFORMATION => "version_information",
        TP_MAX_DATAGRAM_FRAME_SIZE => "max_datagram_frame_size",
        TP_GREASE_QUIC_BIT => "grease_quic_bit",
        param_id if is_tp_grease(param_id) => "GREASE",
        _ => "unlabelled",
    }
}

/// One transport parameter as written.
#[derive(Clone, Debug)]
pub struct TransportParam {
    /// The parameter id.
    pub id: u64,
    /// The raw value.
    pub value: Vec<u8>,
}

/// Parses a `quic_transport_parameters` extension body into wire order.
///
/// # Errors
///
/// Returns [`InitialPacketError`] when a parameter header or value is truncated.
pub fn parse_transport_params(data: &[u8]) -> Result<Vec<TransportParam>, InitialPacketError> {
    let mut pos = 0;
    let mut out = Vec::new();
    while pos < data.len() {
        let id = read_varint(data, &mut pos).ok_or(InitialPacketError::Truncated {
            field: "transport parameter id",
        })?;
        let len = read_varint(data, &mut pos).ok_or(InitialPacketError::Truncated {
            field: "transport parameter length",
        })?;
        let len = usize::try_from(len).map_err(|_err| InitialPacketError::InvalidLength {
            field: "transport parameter length",
        })?;
        let value = data
            .get(pos..pos + len)
            .ok_or(InitialPacketError::Truncated {
                field: "transport parameter value",
            })?
            .to_vec();
        pos += len;
        out.push(TransportParam { id, value });
    }
    Ok(out)
}

/// The parameter ids whose value is one variable-length integer.
fn tp_is_integer(id: u64) -> bool {
    matches!(
        id,
        TP_MAX_IDLE_TIMEOUT | TP_MAX_UDP_PAYLOAD_SIZE
            ..=TP_MAX_ACK_DELAY | TP_ACTIVE_CONNECTION_ID_LIMIT | TP_MAX_DATAGRAM_FRAME_SIZE
    )
}

/// A transport parameter as JSON: raw id and hex always, a decimal when the value is one varint.
#[must_use]
pub fn tp_json(param: &TransportParam) -> Value {
    let mut decimal = Value::Null;
    if tp_is_integer(param.id) {
        let mut pos = 0;
        if let Some(value) = read_varint(&param.value, &mut pos)
            && pos == param.value.len()
        {
            decimal = json!(value);
        }
    }
    json!({
        "id": format!("{:#x}", param.id),
        "name": tp_name(param.id),
        "grease": is_tp_grease(param.id),
        "len": param.value.len(),
        "value_hex": hex(&param.value),
        "value_int": decimal,
    })
}

fn u16_list(data: &[u8]) -> Vec<String> {
    data.chunks(2)
        .filter(|pair| pair.len() == 2)
        .map(|pair| {
            let code = u16::from_be_bytes([pair[0], pair[1]]);
            if is_tls_grease(code) {
                format!("{code:#06x}(GREASE)")
            } else {
                format!("{code:#06x}")
            }
        })
        .collect()
}

fn length_prefixed_strings(data: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut pos = 0;
    while let Some(len) = data.get(pos) {
        let len = usize::from(*len);
        pos += 1;
        let Some(item) = data.get(pos..pos + len) else {
            break;
        };
        out.push(String::from_utf8_lossy(item).into_owned());
        pos += len;
    }
    out
}

/// A readable form of one extension's body.
pub fn describe_extension(id: u16, data: &[u8]) -> Value {
    let decoded = match id {
        EXT_SERVER_NAME => {
            let mut pos = 2;
            let host = match data.get(pos) {
                Some(0) => {
                    pos += 1;
                    let len = be16(data, &mut pos).map_or(0, usize::from);
                    data.get(pos..pos + len)
                        .map(|b| String::from_utf8_lossy(b).into_owned())
                }
                _ => None,
            };
            json!({ "host_name": host })
        }
        EXT_SUPPORTED_GROUPS | EXT_SIGNATURE_ALGORITHMS => {
            json!(u16_list(data.get(2..).unwrap_or_default()))
        }
        EXT_EC_POINT_FORMATS | EXT_PSK_KEY_EXCHANGE_MODES => {
            json!(hex(data.get(1..).unwrap_or_default()))
        }
        EXT_ALPN | EXT_ALPS_PRE_RFC | EXT_APPLICATION_SETTINGS => {
            json!(length_prefixed_strings(data.get(2..).unwrap_or_default()))
        }
        EXT_COMPRESS_CERTIFICATE | EXT_SUPPORTED_VERSIONS => {
            json!(u16_list(data.get(1..).unwrap_or_default()))
        }
        EXT_KEY_SHARE => {
            let mut shares = Vec::new();
            let mut pos = 2;
            while let Some(group) = be16(data, &mut pos) {
                let Some(len) = be16(data, &mut pos).map(usize::from) else {
                    break;
                };
                pos += len;
                let group_text = if is_tls_grease(group) {
                    format!("{group:#06x}(GREASE)")
                } else {
                    format!("{group:#06x}")
                };
                shares.push(format!("{group_text} keylen={len}"));
            }
            json!(shares)
        }
        EXT_ENCRYPTED_CLIENT_HELLO => {
            let mut pos = 0;
            let ty = data.first().copied();
            pos += 1;
            let kdf = be16(data, &mut pos);
            let aead = be16(data, &mut pos);
            let config_id = data.get(pos).copied();
            pos += 1;
            let enc_len = be16(data, &mut pos).map_or(0, usize::from);
            pos += enc_len;
            let payload_len = be16(data, &mut pos);
            json!({ "type": ty, "kdf": kdf, "aead": aead, "config_id": config_id,
                    "enc_len": enc_len, "payload_len": payload_len })
        }
        EXT_PADDING => json!({ "padding_len": data.len() }),
        _ => json!(hex(&data[..data.len().min(EXTENSION_PREVIEW_BYTES)])),
    };
    json!({
        "id": format!("{id:#06x}"),
        "name": extension_name(id),
        "grease": is_tls_grease(id),
        "len": data.len(),
        "decoded": decoded,
    })
}

/// Everything the spike reports about a `ClientHello`, as JSON.
#[must_use]
pub fn client_hello_json(hello: &ClientHello) -> Value {
    let suites: Vec<String> = hello
        .cipher_suites
        .iter()
        .map(|s| {
            if is_tls_grease(*s) {
                format!("{s:#06x}(GREASE)")
            } else {
                format!("{s:#06x}")
            }
        })
        .collect();
    let transport = hello
        .extensions
        .iter()
        .find(|(id, _)| {
            *id == EXT_QUIC_TRANSPORT_PARAMETERS || *id == EXT_QUIC_TRANSPORT_PARAMETERS_DRAFT
        })
        .map(|(id, data)| {
            let params = parse_transport_params(data);
            json!({
                "extension": format!("{id:#06x}"),
                "params": params.as_ref().map_or_default(|p| p.iter().map(tp_json).collect::<Vec<_>>()),
                "error": params.err().map(|error| error.to_string()),
                "raw_hex": hex(data),
            })
        });
    json!({
        "legacy_version": format!("{:#06x}", hello.legacy_version),
        "session_id_len": hello.session_id_len,
        "cipher_suites": suites,
        "compression": hex(&hello.compression),
        "extension_order": hello.extensions.iter().map(|(id, _)| format!("{id:#06x}")).collect::<Vec<_>>(),
        "extensions": hello.extensions.iter().map(|(id, data)| describe_extension(*id, data)).collect::<Vec<_>>(),
        "transport_parameters": transport,
        "message_len": hello.message_len,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const A2_PACKET: &str =
        include_str!("../../../../tests/fixtures/rfc9001_a2_client_initial.hex");

    #[test]
    fn keys_match_rfc_9001_appendix_a1() {
        let keys = client_initial_keys(VERSION_1, &unhex("8394c8f03e515708")).unwrap();
        assert_eq!(hex(&keys.key), "1f369613dd76d5467730efcbe3b1a22d");
        assert_eq!(hex(&keys.iv), "fa044b2f42a3fd3b46fb255c");
        assert_eq!(hex(&keys.hp), "9f50449e04a0e810283a1e9933adedd2");
    }

    #[test]
    fn the_rfc_9001_a2_client_initial_decrypts() {
        let wire = unhex(A2_PACKET);
        assert_eq!(wire.len(), 1200);
        let initial = decrypt_initial(&wire).unwrap();
        assert_eq!(initial.packet_number, 2);
        assert_eq!(initial.pn_len, 4);
        assert_eq!(initial.packet_len, wire.len());
        assert_eq!(hex(&initial.header.dcid), "8394c8f03e515708");
        assert_eq!(initial.frames.len(), 1162);
        assert_eq!(&initial.frames[..4], &unhex("060040f1")[..]);

        let (names, crypto) = read_frames(&initial.frames);
        assert_eq!(names[0], "CRYPTO off=0 len=241");
        let mut stream = CryptoStream::default();
        for frame in &crypto {
            stream.add(frame);
        }
        let hello = parse_client_hello(&stream.contiguous()).unwrap();
        let ids: Vec<u16> = hello.extensions.iter().map(|(id, _)| *id).collect();
        assert_eq!(ids.first(), Some(&0x0000));
        assert_eq!(ids.last(), Some(&0x0039));

        let (_, data) = hello
            .extensions
            .iter()
            .find(|(id, _)| *id == 0x0039)
            .unwrap();
        let params = parse_transport_params(data).unwrap();
        let order: Vec<u64> = params.iter().map(|p| p.id).collect();
        assert_eq!(order, [0x04, 0x05, 0x07, 0x08, 0x01, 0x09, 0x0f, 0x06]);
        assert_eq!(hex(&params[6].value), "8394c8f03e515708");
    }

    #[test]
    fn a_flipped_byte_fails_authentication() {
        let mut wire = unhex(A2_PACKET);
        wire[700] ^= 1;
        assert!(decrypt_initial(&wire).is_err());
    }

    #[test]
    fn a_short_header_is_not_an_initial() {
        assert!(decrypt_initial(&[0x40, 1, 2, 3]).is_err());
    }

    #[test]
    fn grease_values() {
        assert!(is_tls_grease(0x0a0a));
        assert!(is_tls_grease(0xfafa));
        assert!(!is_tls_grease(0x1301));
        assert!(is_tp_grease(27));
        assert!(is_tp_grease(27 + 31 * 1000));
        assert!(!is_tp_grease(0x04));
    }

    #[test]
    fn crypto_frames_reassemble_out_of_order_and_overlapping() {
        let mut stream = CryptoStream::default();
        stream.add(&CryptoFrame {
            offset: 3,
            data: b"def".to_vec(),
        });
        assert_eq!(stream.contiguous(), b"");
        stream.add(&CryptoFrame {
            offset: 0,
            data: b"abcd".to_vec(),
        });
        assert_eq!(stream.contiguous(), b"abcdef");
    }
}
