<h1 align="center">openflowers-rs</h1>

<p align="center">
  <a href="Cargo.toml"><img alt="Rust 1.100.1 or later" src="https://img.shields.io/badge/Rust-1.100.1%2B-orange"></a>
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/License-MIT-blue"></a>
  <a href="https://github.com/SequeI/openflowers-rs/actions/workflows/tls.yml"><img alt="TLS integration status" src="https://github.com/SequeI/openflowers-rs/actions/workflows/tls.yml/badge.svg?branch=main"></a>
</p>

An independent Rust implementation of the binding proposed in [OpenFlowers v0.5rc1](https://github.com/Voxiferi/OpenFlowers). It computes a 32-byte value from a hybrid TLS 1.3 key exchange and its handshake transcript.

**Research only.** This implementation uses SHA-256 for the experiment. Upstream leaves the hash implementation and official test vectors unfinished. Do not use this crate to protect real traffic.

## Try it

```sh
cargo run --locked --example sample
```

The [example](examples/sample.rs) prints two values from the same synthetic secrets, with one byte changed in the transcript. Run `cargo doc --locked --no-deps --open` for the API docs and a worked example.

## Binding format

```text
SHA-256("OpenFlowersv0.5r" || X25519 secret || ML-KEM-768 secret || transcript)
```

`||` joins the bytes end to end. The label is 16 ASCII bytes with no terminating NUL. Each shared secret is 32 bytes.

The transcript contains the encoded handshake messages through the client’s `Finished`, including each message’s type and three-byte length. After a `HelloRetryRequest`, it starts with the synthetic `message_hash` for the first `ClientHello`, computed using the negotiated TLS hash. See [RFC 9846 §4.1](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.1).

See the [implementation notes](docs/implementation-notes.md) for choices the upstream draft leaves open.

## Where it fits in TLS

An adapter inside the TLS stack calls [`openflowers::bind_sha256`](src/lib.rs) after a successful `X25519MLKEM768` handshake. It passes both component secrets and the transcript bytes from that connection. The library checks for a nonempty transcript. The TLS stack supplies the verified inputs and uses its regular traffic keys for application data.

## Verification

```sh
cargo test --locked
```

- [Binding tests](tests/binding.rs) check independently calculated sample vectors.
- [TLS loopback tests](tests/tls_loopback.rs) run two rustls endpoints over TCP. They cover a direct handshake and retries with SHA-256 and SHA-384 TLS cipher suites. Each test checks that both endpoints derive the same SHA-256 binding and can still exchange encrypted application data.
- [GitHub Actions](https://github.com/SequeI/openflowers-rs/actions) runs lint, crate tests, TLS integration, and docs on pushes and pull requests targeting `main`.

## Publishing

See the [changelog](CHANGELOG.md) for what changed in each version.

The [publish workflow](.github/workflows/release.yml) runs on tag pushes. It checks that the tag matches `Cargo.toml`, runs the tests, and publishes to crates.io using a short-lived token.

In the [crate settings](https://crates.io/crates/openflowers-rs/settings), register `SequeI/openflowers-rs` as a GitHub [trusted publisher](https://crates.io/docs/trusted-publishing/) with workflow filename `release.yml`. Leave the environment field blank.

## License

[MIT](LICENSE), matching the upstream OpenFlowers license.
