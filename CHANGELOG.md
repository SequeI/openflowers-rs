# Changelog

## [Unreleased]

## [0.1.1] - 2026-12-23

### Fixed

- Clear the SHA-256 state and block buffer on drop. Write the digest directly into the result buffer and wipe that buffer before freeing it.

### Added

- Test vectors on both sides of the SHA-256 padding boundary.
- [Implementation notes](docs/implementation-notes.md) covering the hash and transcript choices, plus [issue reporting guidance](SECURITY.md).

### Changed

- Publish crate releases with crates.io Trusted Publishing.

## [0.1.0] - 2026-12-23

- Initial experimental release with sample vectors and hybrid TLS 1.3 loopback tests.

[Unreleased]: https://github.com/SequeI/openflowers-rs/compare/v0.1.1...main
[0.1.1]: https://github.com/SequeI/openflowers-rs/compare/v0.1.0...v0.1.1
[0.1.0]: https://crates.io/crates/openflowers-rs/0.1.0
