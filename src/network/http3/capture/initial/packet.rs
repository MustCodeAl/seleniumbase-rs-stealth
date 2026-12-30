//! QUIC Initial packet header parsing, RFC 9001/9369 key derivation, decryption, and CRYPTO stream reassembly.

use std::collections::BTreeMap;

use ring::{aead, hkdf};

use super::super::h3wire::read_varint;
use crate::network::capture::record::HEX_RADIX;
use crate::network::spec::ids::BITS_PER_BYTE;

const QUIC_RFC9000_VERSION: u32 = 0x0000_0001;

/// Wire identifier for RFC 9000 QUIC v1 long headers.
pub const VERSION_1: u32 = QUIC_RFC9000_VERSION;
/// QUIC version 2 (RFC 9369).
pub const VERSION_2: u32 = 0x6b33_43cf;

const SALT_V1: &str = "38762cf7f55934b34d179ae6a4c80cadccbb7f0a";
const SALT_V2: &str = "0dede3def700a6db819381be6e269dcbf9bd2ed9";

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
            let have = u64::try_from(out.len()).unwrap_or(u64::MAX);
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
