use openflowers::{HandshakeInputs, bind_sha256};

fn main() -> Result<(), openflowers::EmptyTranscript> {
    let x25519 = [0x11; 32];
    let ml_kem_768 = [0x22; 32];

    for transcript in [b"demo handshake", b"demo handshakE"] {
        let bound = bind_sha256(HandshakeInputs {
            x25519: &x25519,
            ml_kem_768: &ml_kem_768,
            transcript,
        })?;

        for byte in bound.as_bytes() {
            print!("{byte:02x}");
        }
        println!();
    }

    Ok(())
}
