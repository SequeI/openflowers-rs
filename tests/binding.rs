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
fn rejects_an_empty_transcript() {
    let result = bind_sha256(HandshakeInputs {
        x25519: &X25519,
        ml_kem_768: &ML_KEM_768,
        transcript: b"",
    });

    assert_eq!(result.err(), Some(EmptyTranscript));
}
