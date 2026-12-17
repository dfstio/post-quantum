//! Shared test material (feature `testkit`), used by this crate's tests and by `pqse`'s tests,
//! which add Apple CryptoKit and the Secure Enclave to the same runs.
//!
//! - [`wycheproof`]: the pinned Wycheproof vectors (ML-DSA-87, ECDSA P-384) and their runners;
//! - [`accumulated`]: the C2SP/CCTV accumulated key generation and signing test;
//! - [`matrix`]: key and signature agreement between implementations, and the
//!   every-signer-against-every-verifier matrix;
//! - [`mutate`]: mutations of a valid signature that every verifier must reject;
//! - [`composite`]: the same for composite keys, with RFC 10073's own vector.
//!
//! Sizes come from environment variables, with defaults that keep a debug run short:
//! `PQ_SIGS` (cases per signer mode), `PQ_ACCUMULATED` (iterations), `PQ_SEED` (RNG seed).

pub mod accumulated;
pub mod composite;
pub mod matrix;
pub mod mutate;
pub mod wycheproof;

use rand::{RngExt, SeedableRng};
pub use rand_chacha::ChaCha20Rng;

use crate::mldsa87::{SeedSigner, Verifier};

/// `$var` if set, else `debug` in debug builds and `release` in release builds.
pub fn count(var: &str, debug: usize, release: usize) -> usize {
    match std::env::var(var) {
        Ok(v) => v.trim().replace('_', "").parse().unwrap_or_else(|_| panic!("{var}={v:?} is not a number")),
        Err(_) if cfg!(debug_assertions) => debug,
        Err(_) => release,
    }
}

/// A reproducible RNG. The seed is `PQ_SEED` if set, else `default`; it is printed so that a
/// failure can be replayed.
pub fn rng(label: &str, default: u64) -> ChaCha20Rng {
    let seed = std::env::var("PQ_SEED").ok().and_then(|v| v.trim().parse().ok()).unwrap_or(default);
    eprintln!("[{label}] RNG seed {seed} (replay with PQ_SEED={seed})");
    ChaCha20Rng::seed_from_u64(seed)
}

pub fn random_bytes(rng: &mut ChaCha20Rng, len: usize) -> Vec<u8> {
    let mut v = vec![0u8; len];
    rng.fill(&mut v[..]);
    v
}

pub fn random_array<const N: usize>(rng: &mut ChaCha20Rng) -> [u8; N] {
    let mut a = [0u8; N];
    rng.fill(&mut a[..]);
    a
}

/// Message lengths skewed toward small ones, up to `max`.
pub fn random_len(rng: &mut ChaCha20Rng, max: usize) -> usize {
    let bucket: u32 = rng.random_range(0..10);
    let cap = match bucket {
        0..=4 => 64,
        5..=7 => 4096,
        _ => max,
    }
    .min(max);
    rng.random_range(0..=cap)
}

/// The contexts a test should cycle through: absent, empty, 1..=254 random bytes, exactly 255.
pub fn context_for(case: usize, rng: &mut ChaCha20Rng) -> Option<Vec<u8>> {
    match case % 4 {
        0 => None,
        1 => Some(Vec::new()),
        2 => {
            let n = rng.random_range(1..=254);
            Some(random_bytes(rng, n))
        }
        _ => Some(random_bytes(rng, crate::CTX_MAX)),
    }
}

/// Borrowed views of boxed implementations, the form the runners take.
pub fn refs<T: ?Sized>(items: &[Box<T>]) -> Vec<&T> {
    items.iter().map(|b| b.as_ref()).collect()
}

/// Ids of verifiers, for messages.
pub fn verifier_ids(vs: &[&dyn Verifier]) -> String {
    vs.iter().map(|v| v.info().id).collect::<Vec<_>>().join(", ")
}

/// Ids of signers, for messages.
pub fn signer_ids(ss: &[&dyn SeedSigner]) -> String {
    ss.iter().map(|s| s.info().id).collect::<Vec<_>>().join(", ")
}

/// Collected failures of a run. Tests print them all, then fail once.
#[derive(Debug, Default)]
pub struct Failures(pub Vec<String>);

impl Failures {
    pub fn push(&mut self, msg: impl Into<String>) {
        self.0.push(msg.into());
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Panics with every failure listed (the first 50, then a count).
    pub fn assert_none(&self, what: &str) {
        if self.0.is_empty() {
            return;
        }
        let mut msg = format!("{what}: {} failure(s)\n", self.0.len());
        for f in self.0.iter().take(50) {
            msg.push_str("  - ");
            msg.push_str(f);
            msg.push('\n');
        }
        if self.0.len() > 50 {
            msg.push_str(&format!("  ... and {} more\n", self.0.len() - 50));
        }
        panic!("{msg}");
    }
}

pub(crate) fn short_hex(bytes: &[u8]) -> String {
    if bytes.len() <= 8 { hex::encode(bytes) } else { format!("{}…({} B)", hex::encode(&bytes[..8]), bytes.len()) }
}
