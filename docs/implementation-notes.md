# Implementation notes

This crate follows the [OpenFlowers v0.5rc1 whitepaper](https://github.com/Voxiferi/OpenFlowers/blob/5a48db4f83bfc50e777504e0dda66a82c1c3cb17/OpenFlowers%20-%20Release.pdf) and the [reference C source](https://github.com/Voxiferi/OpenFlowers/tree/5a48db4f83bfc50e777504e0dda66a82c1c3cb17/src). Upstream provides the exact 16-byte label `OpenFlowersv0.5r`, the input order, and 32-byte sizes for each shared secret and the bound result.

## Choices in this crate

- **Binding hash.** The paper calls the hash `H` without naming an algorithm. This crate uses SHA-256 for the outer binding on every connection, including when TLS negotiates SHA-384.
- **Transcript boundary.** The paper calls for the completed canonical transcript. We include the encoded handshake messages through the client’s `Finished`, with message headers and without record headers or post-handshake messages. [RFC 9846 §4.1](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.1)
- **Handshake retries.** We follow TLS transcript handling. On a `HelloRetryRequest`, the synthetic `message_hash` replaces the first `ClientHello`. Its body is computed with the negotiated TLS hash. The outer binding still uses SHA-256. [RFC 9846 §4.1](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.1)
- **Input validation.** The Rust API accepts the X25519 and ML-KEM-768 pair and rejects an empty transcript. The caller supplies both shared secrets and the canonical transcript from the same completed connection.

## Compatibility

The upstream C function returns zeros as a placeholder, and the [upstream test vectors](https://github.com/Voxiferi/OpenFlowers/tree/5a48db4f83bfc50e777504e0dda66a82c1c3cb17/test-vectors) contain no expected outputs. Our [binding tests](../tests/binding.rs) check independently computed results for the SHA-256 profile described here. The [loopback tests](../tests/tls_loopback.rs) cover both transcript paths. Upstream compatibility depends on a specified hash and official vectors.
