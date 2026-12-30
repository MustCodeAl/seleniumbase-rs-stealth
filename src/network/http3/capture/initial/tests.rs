use super::super::h3wire::hex;
use super::*;

const A2_PACKET: &str = include_str!("../../../../../tests/fixtures/rfc9001_a2_client_initial.hex");

#[test]
fn keys_match_rfc_9001_appendix_a1() {
    let keys = client_initial_keys(VERSION_1, &unhex("8394c8f03e515708"))
        .expect("RFC 9001 A.1 keys derive");
    assert_eq!(hex(&keys.key), "1f369613dd76d5467730efcbe3b1a22d");
    assert_eq!(hex(&keys.iv), "fa044b2f42a3fd3b46fb255c");
    assert_eq!(hex(&keys.hp), "9f50449e04a0e810283a1e9933adedd2");
}

#[test]
fn the_rfc_9001_a2_client_initial_decrypts() {
    let wire = unhex(A2_PACKET);
    assert_eq!(wire.len(), 1200);
    let initial = decrypt_initial(&wire).expect("RFC 9001 A.2 packet decrypts");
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
    let hello =
        parse_client_hello(&stream.contiguous()).expect("reassembled CRYPTO parses as ClientHello");
    let ids: Vec<u16> = hello.extensions.iter().map(|(id, _)| *id).collect();
    assert_eq!(ids.first(), Some(&0x0000));
    assert_eq!(ids.last(), Some(&0x0039));

    let (_, data) = hello
        .extensions
        .iter()
        .find(|(id, _)| *id == 0x0039)
        .expect("QUIC transport parameters extension present");
    let params = parse_transport_params(data).expect("transport parameters parse");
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
