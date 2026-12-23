use std::fmt;
use std::sync::{Arc, Mutex, OnceLock};

use openflowers::{BoundSecret, HandshakeInputs, bind_sha256};
use rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768;
use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup, hash,
};
use rustls::{
    CipherSuite, CipherSuiteCommon, Error, NamedGroup, SupportedCipherSuite, Tls13CipherSuite,
};

pub struct Capture {
    base_suite: &'static Tls13CipherSuite,
    observed_suite: OnceLock<Tls13CipherSuite>,
    observed: Arc<Observations>,
}

#[derive(Default)]
struct Observations {
    shared_secret: Mutex<Option<SharedSecret>>,
    transcript: Mutex<Vec<u8>>,
}

impl Capture {
    pub fn new(suite: SupportedCipherSuite) -> Self {
        Self {
            base_suite: suite.tls13().expect("test requires a TLS 1.3 cipher suite"),
            observed_suite: OnceLock::new(),
            observed: Arc::default(),
        }
    }

    pub fn suite(&self) -> CipherSuite {
        self.base_suite.common.suite
    }

    pub fn provider(&'static self) -> CryptoProvider {
        let suite = self.base_suite;
        let observed_suite = self.observed_suite.get_or_init(|| Tls13CipherSuite {
            common: CipherSuiteCommon {
                suite: suite.common.suite,
                hash_provider: self,
                confidentiality_limit: suite.common.confidentiality_limit,
            },
            hkdf_provider: suite.hkdf_provider,
            aead_alg: suite.aead_alg,
            quic: suite.quic,
        });

        CryptoProvider {
            cipher_suites: vec![SupportedCipherSuite::Tls13(observed_suite)],
            kx_groups: vec![self],
            ..rustls::crypto::aws_lc_rs::default_provider()
        }
    }

    pub fn bind(&self, retried: bool) -> BoundSecret {
        let secret = self
            .observed
            .shared_secret
            .lock()
            .unwrap()
            .take()
            .expect("missing hybrid secret");
        let (ml_kem_768, x25519) = secret.secret_bytes().split_at(32);
        let transcript = self.observed.transcript.lock().unwrap();
        assert_full_handshake(&transcript, retried, hash::Hash::output_len(self));

        bind_sha256(HandshakeInputs {
            x25519: x25519.try_into().unwrap(),
            ml_kem_768: ml_kem_768.try_into().unwrap(),
            transcript: &transcript,
        })
        .unwrap()
    }
}

impl Observations {
    fn record_secret(&self, secret: &SharedSecret) {
        let previous = self
            .shared_secret
            .lock()
            .unwrap()
            .replace(SharedSecret::from(secret.secret_bytes()));
        assert!(previous.is_none(), "expected one key exchange");
    }
}

impl fmt::Debug for Capture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("X25519MLKEM768 test capture")
    }
}

impl SupportedKxGroup for Capture {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        Ok(Box::new(ObservedExchange {
            inner: X25519MLKEM768.start()?,
            observed: Arc::clone(&self.observed),
        }))
    }

    fn start_and_complete(&self, peer_key: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let exchange = X25519MLKEM768.start_and_complete(peer_key)?;
        self.observed.record_secret(&exchange.secret);
        Ok(exchange)
    }

    fn name(&self) -> NamedGroup {
        X25519MLKEM768.name()
    }
}

struct ObservedExchange {
    inner: Box<dyn ActiveKeyExchange>,
    observed: Arc<Observations>,
}

impl ActiveKeyExchange for ObservedExchange {
    fn complete(self: Box<Self>, peer_key: &[u8]) -> Result<SharedSecret, Error> {
        let secret = self.inner.complete(peer_key)?;
        self.observed.record_secret(&secret);
        Ok(secret)
    }

    fn pub_key(&self) -> &[u8] {
        self.inner.pub_key()
    }

    fn group(&self) -> NamedGroup {
        self.inner.group()
    }
}

impl hash::Hash for Capture {
    fn start(&self) -> Box<dyn hash::Context> {
        Box::new(ObservedTranscript {
            inner: self.base_suite.common.hash_provider.start(),
            observed: Arc::clone(&self.observed),
            bytes: Vec::new(),
        })
    }

    fn hash(&self, data: &[u8]) -> hash::Output {
        self.base_suite.common.hash_provider.hash(data)
    }

    fn output_len(&self) -> usize {
        self.base_suite.common.hash_provider.output_len()
    }

    fn algorithm(&self) -> hash::HashAlgorithm {
        self.base_suite.common.hash_provider.algorithm()
    }
}

struct ObservedTranscript {
    inner: Box<dyn hash::Context>,
    observed: Arc<Observations>,
    bytes: Vec<u8>,
}

impl hash::Context for ObservedTranscript {
    fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
        self.bytes.extend_from_slice(data);

        let mut transcript = self.observed.transcript.lock().unwrap();
        if matches!(self.bytes.first(), Some(1 | 254)) && self.bytes.len() > transcript.len() {
            transcript.clone_from(&self.bytes);
        }
    }

    fn fork(&self) -> Box<dyn hash::Context> {
        self.inner.fork()
    }

    fn fork_finish(&self) -> hash::Output {
        self.inner.fork_finish()
    }

    fn finish(self: Box<Self>) -> hash::Output {
        self.inner.finish()
    }
}

fn assert_full_handshake(mut transcript: &[u8], retried: bool, tls_hash_len: usize) {
    let retry_prefix = if retried { &[254, 2][..] } else { &[] };
    for kind in retry_prefix
        .iter()
        .copied()
        .chain([1, 2, 8, 11, 15, 20, 20])
    {
        let [actual, high, mid, low] = *transcript
            .first_chunk::<4>()
            .expect("missing handshake message");
        assert_eq!(actual, kind);
        let len = u32::from_be_bytes([0, high, mid, low]) as usize;
        if kind == 254 {
            assert_eq!(len, tls_hash_len, "retry message_hash length");
        }
        transcript = &transcript[4 + len..];
    }
    assert!(
        transcript.is_empty(),
        "unexpected trailing handshake messages"
    );
}
