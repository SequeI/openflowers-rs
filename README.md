# openflowers-rs

A small Rust library for experimenting with the [OpenFlowers](https://github.com/Voxiferi/OpenFlowers) proposal. It hashes the OpenFlowers label, an X25519 shared secret, an ML-KEM-768 shared secret, and the TLS handshake transcript, in that order. This experiment uses SHA-256. The upstream release leaves the calculation unfinished.

For research only. Do not use it to protect real traffic.

## Run the example

Requires Rust 1.100.1 or later.

```sh
cargo run --example sample
```

The example prints two results from synthetic inputs. The second calculation changes the last byte of the transcript.

## Where it fits in TLS

An experimental TLS adapter would supply both component secrets from the same `X25519MLKEM768` handshake and the complete transcript bytes through the client's `Finished` message. Call the binding once the handshake completes.

```rust
use openflowers::{HandshakeInputs, bind_sha256};

let bound = bind_sha256(HandshakeInputs {
    x25519: &x25519_secret,
    ml_kem_768: &ml_kem_768_secret,
    transcript: &handshake_transcript,
})?;
```

The TLS stack owns the handshake and traffic keys. The crate borrows its inputs and returns a separate value for the experiment. A TLS exporter returns derived material. This calculation needs the individual secrets and transcript bytes, so it would need an adapter inside the TLS stack.

### Input format

SHA-256 reads the 16 ASCII bytes `OpenFlowersv0.5r`, the 32-byte X25519 secret, the 32-byte ML-KEM-768 secret, then the TLS transcript. These inputs are concatenated without separators or a trailing NUL on the label.

Pass the encoded handshake messages, including each message's type and three-byte length. Omit TLS record headers and application data. After a `HelloRetryRequest`, use the TLS stack's synthetic `message_hash` message in place of the first `ClientHello`, followed by the retry and the remaining handshake messages. The body of `message_hash` uses the negotiated TLS hash. This crate still uses SHA-256 for the outer binding. See [RFC 9846, section 4.1](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.1).

The repository's test vectors check this experimental format. OpenFlowers v0.5rc1 ships a placeholder for its official vectors.

## CI and the TLS test

Lint, Crate Tests, TLS Integration, and Docs run as separate workflows on pushes to `main` and pull requests targeting `main`.

Run the integration test locally with `cargo test --locked --test tls_loopback`.
It runs a rustls client and server over loopback TCP, with and without a `HelloRetryRequest`. Both cases verify a test certificate and require TLS 1.3 with `X25519MLKEM768`. A test-only adapter captures the component secrets and transcript on each side. The tests check that the transcript runs through the client's `Finished`, both sides derive the same binding, and encrypted application data travels in both directions. The normal TLS traffic keys protect that data.

## License

[MIT](LICENSE), matching the upstream OpenFlowers license.
