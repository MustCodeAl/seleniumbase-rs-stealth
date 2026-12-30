//! TLS `ClientHello` and QUIC transport parameter decoding and JSON formatting.

use serde_json::{Value, json};

use super::super::h3wire::{hex, read_varint};
use super::packet::InitialPacketError;
use crate::network::spec::ids::BITS_PER_BYTE;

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
