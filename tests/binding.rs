use openflowers::{EmptyTranscript, HandshakeInputs, bind_sha256};

const X25519: [u8; 32] = [0x11; 32];
const ML_KEM_768: [u8; 32] = [0x22; 32];

#[test]
fn matches_the_sample_calculation() {
    let secret = bind_sha256(HandshakeInputs {
        x25519: &X25519,
        ml_kem_768: &ML_KEM_768,
        transcript: b"demo handshake",
    })
    .unwrap();

    assert_eq!(
        secret.as_bytes(),
        &[
            0x0b, 0x40, 0xa2, 0x3d, 0x0f, 0xae, 0x51, 0xa9, 0xb4, 0xc4, 0x0e, 0xc9, 0x83, 0x0e,
            0x8e, 0xbc, 0x57, 0x96, 0x47, 0x30, 0x22, 0xf7, 0x15, 0x28, 0xf3, 0xe6, 0x0d, 0x01,
            0xac, 0x79, 0xb8, 0x10,
        ],
    );
}

#[test]
fn matches_the_binary_input_vector() {
    let x25519 = core::array::from_fn(|i| i as u8);
    let ml_kem_768 = core::array::from_fn(|i| i as u8 + 32);
    let bound = bind_sha256(HandshakeInputs {
        x25519: &x25519,
        ml_kem_768: &ml_kem_768,
        transcript: &[0x00, 0x01, 0x80, 0xff],
    })
    .unwrap();

    // Reference output from Python hashlib on the concatenated bytes.
    assert_eq!(
        bound.as_bytes(),
        &[
            0xa3, 0x8e, 0x06, 0x8e, 0xdb, 0x14, 0x14, 0xa5, 0x8b, 0xac, 0xf7, 0x15, 0x09, 0x5c,
            0xe8, 0x2f, 0xf0, 0xe8, 0xf6, 0xf7, 0x93, 0x75, 0xf3, 0x9e, 0xbd, 0x72, 0x1e, 0x8e,
            0x76, 0xbc, 0xab, 0x0a,
        ],
    );
}

#[test]
fn rejects_an_empty_transcript() {
    let result = bind_sha256(HandshakeInputs {
        x25519: &X25519,
        ml_kem_768: &ML_KEM_768,
        transcript: b"",
    });

    assert_eq!(result.err(), Some(EmptyTranscript));
}
