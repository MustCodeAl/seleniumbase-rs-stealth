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

mod hello;
mod packet;
#[cfg(test)]
mod tests;

pub use hello::{
    ClientHello, HelloState, TransportParam, client_hello_json, describe_extension, extension_name,
    is_tls_grease, is_tp_grease, parse_client_hello, parse_transport_params, tp_json, tp_name,
};
pub use packet::{
    CryptoFrame, CryptoStream, Initial, InitialKeys, InitialPacketError, LongHeader, VERSION_1,
    VERSION_2, client_initial_keys, decrypt_initial, parse_long_header, read_frames, unhex,
};
