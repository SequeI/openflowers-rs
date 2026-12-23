# openflowers-rs

A small Rust library for experimenting with the [OpenFlowers](https://github.com/Voxiferi/OpenFlowers) proposal. It hashes the OpenFlowers label, an X25519 shared secret, an ML-KEM-768 shared secret, and the TLS handshake transcript, in that order. This experiment uses SHA-256. The upstream release leaves the calculation unfinished.

For research only. Do not use it to protect real traffic.

## Run the example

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
