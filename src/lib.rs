#![forbid(unsafe_code)]

//! An experimental SHA-256 implementation of the OpenFlowers binding.

use core::fmt;
use sha2::block_api::Sha256VarCore;
use sha2::digest::block_api::{Buffer, UpdateCore, VariableOutputCore};
use zeroize::{ZeroizeOnDrop, Zeroizing};

const DOMAIN_LABEL: &[u8; 16] = b"OpenFlowersv0.5r";

/// Inputs from one completed hybrid TLS 1.3 handshake.
pub struct HandshakeInputs<'a> {
    /// The 32-byte X25519 shared secret.
    pub x25519: &'a [u8; 32],
    /// The 32-byte ML-KEM-768 shared secret.
    pub ml_kem_768: &'a [u8; 32],
    /// TLS transcript bytes through the client's `Finished` message.
    ///
    /// Include handshake headers and use the synthetic `message_hash` for
    /// the first `ClientHello` after a retry, as in [RFC 9846, section 4.1].
    ///
    /// [RFC 9846, section 4.1]: https://www.rfc-editor.org/rfc/rfc9846.html#section-4.1
    pub transcript: &'a [u8],
}

/// The 32-byte result of the binding calculation. Its buffer is cleared on drop.
pub struct BoundSecret(Box<Zeroizing<[u8; 32]>>);

impl ZeroizeOnDrop for BoundSecret {}

impl BoundSecret {
    /// Borrows the result as bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// The caller supplied an empty handshake transcript.
#[derive(Debug, PartialEq, Eq)]
pub struct EmptyTranscript;

impl fmt::Display for EmptyTranscript {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the handshake transcript is empty")
    }
}

impl core::error::Error for EmptyTranscript {}

/// Computes the experimental SHA-256 binding from the borrowed inputs.
///
/// The caller supplies the two secrets from the same key exchange and the
/// transcript bytes after the handshake completes. This function checks only
/// that the transcript is nonempty. The hash state and its block buffer are
/// cleared on drop. The caller owns cleanup of the inputs and any output copies.
///
/// # Example
///
/// ```
/// use openflowers::{HandshakeInputs, bind_sha256};
///
/// let bound = bind_sha256(HandshakeInputs {
///     x25519: &[0x11; 32],
///     ml_kem_768: &[0x22; 32],
///     transcript: b"demo handshake",
/// })?;
/// let bytes = bound.as_bytes();
/// # assert_eq!(bytes[..4], [0x0b, 0x40, 0xa2, 0x3d]);
/// # Ok::<(), openflowers::EmptyTranscript>(())
/// ```
pub fn bind_sha256(inputs: HandshakeInputs<'_>) -> Result<BoundSecret, EmptyTranscript> {
    if inputs.transcript.is_empty() {
        return Err(EmptyTranscript);
    }

    let mut bound = BoundSecret(Box::new(Zeroizing::new([0; 32])));
    let mut hash = Sha256VarCore::new(bound.0.len()).expect("SHA-256 has a 32-byte output");
    let mut buffer = Buffer::<Sha256VarCore>::default();

    for input in [
        DOMAIN_LABEL.as_slice(),
        inputs.x25519,
        inputs.ml_kem_768,
        inputs.transcript,
    ] {
        buffer.digest_blocks(input, |blocks| hash.update_blocks(blocks));
    }

    // Finalize into stable storage so returning the result only moves its pointer.
    hash.finalize_variable_core(&mut buffer, (&mut **bound.0).into());
    Ok(bound)
}
