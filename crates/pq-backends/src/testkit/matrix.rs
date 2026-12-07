//! Agreement between implementations, and the every-signer-against-every-verifier matrix.

use std::collections::BTreeMap;

use super::{ChaCha20Rng, Failures, context_for, random_array, random_bytes, random_len, short_hex};
use crate::mldsa87::{Rnd, SeedSigner, Verdict, Verifier, public_key_caught, sign_caught, verify_caught};

/// Same seed ξ → same public key, in every implementation. Returns the number of keys compared.
pub fn keygen_agreement(signers: &[&dyn SeedSigner], seeds: usize, rng: &mut ChaCha20Rng, f: &mut Failures) -> usize {
    let mut compared = 0;
    for i in 0..seeds {
        let seed: [u8; 32] = random_array(rng);
        let mut reference: Option<(&str, Vec<u8>)> = None;
        for s in signers {
            let id = s.info().id;
            match public_key_caught(*s, &seed) {
                Ok(pk) => {
                    compared += 1;
                    match &reference {
                        None => reference = Some((id, pk.to_vec())),
                        Some((ref_id, ref_pk)) if ref_pk.as_slice() != pk.as_slice() => f.push(format!(
                            "seed #{i} {}: {id} public key {} != {ref_id} {}",
                            hex::encode(seed),
                            short_hex(pk.as_slice()),
                            short_hex(ref_pk)
                        )),
                        Some(_) => {}
                    }
                }
                Err(e) => f.push(format!("seed #{i} {}: {id} keygen failed: {e}", hex::encode(seed))),
            }
        }
    }
    compared
}

/// Deterministic signatures, and signatures with the same explicit rnd, must be identical byte
/// for byte across implementations (FIPS 204 fixes the output given key, M, ctx and rnd).
/// Returns the number of signatures compared.
pub fn signature_agreement(
    signers: &[&dyn SeedSigner],
    cases: usize,
    rng: &mut ChaCha20Rng,
    f: &mut Failures,
) -> usize {
    let mut compared = 0;
    for i in 0..cases {
        let seed: [u8; 32] = random_array(rng);
        let len = random_len(rng, 2048);
        let msg = random_bytes(rng, len);
        let ctx = context_for(i, rng);
        let explicit: [u8; 32] = random_array(rng);
        for rnd in [Rnd::Deterministic, Rnd::Explicit(explicit)] {
            let mut reference: Option<(&str, Box<[u8; crate::SIG_LEN]>)> = None;
            for s in signers {
                let caps = s.caps();
                if !caps.supports(rnd) || !caps.ctx.allows(ctx.as_deref()) {
                    continue;
                }
                let id = s.info().id;
                match sign_caught(*s, &seed, &msg, ctx.as_deref(), rnd) {
                    Ok(sig) => {
                        compared += 1;
                        match &reference {
                            None => reference = Some((id, sig)),
                            Some((ref_id, ref_sig)) if ref_sig != &sig => f.push(format!(
                                "case #{i} {rnd:?}: {id} signature {} != {ref_id} {} (seed {}, msg {} B, ctx {:?})",
                                short_hex(sig.as_slice()),
                                short_hex(ref_sig.as_slice()),
                                hex::encode(seed),
                                msg.len(),
                                ctx.as_ref().map(Vec::len)
                            )),
                            Some(_) => {}
                        }
                    }
                    Err(e) => f.push(format!("case #{i} {rnd:?}: {id} signing failed: {e}")),
                }
            }
        }
    }
    compared
}

/// Counts of one matrix run.
#[derive(Debug, Default)]
pub struct MatrixReport {
    pub cases: usize,
    pub signatures: usize,
    pub verifications: usize,
    /// (signer or verifier, what) → count of combinations the API cannot express.
    pub skipped: BTreeMap<String, usize>,
    pub failures: Failures,
}

impl MatrixReport {
    pub fn summary(&self) -> String {
        let mut s = format!(
            "matrix: {} cases, {} signatures, {} verifications, all accepted unless listed below\n",
            self.cases, self.signatures, self.verifications
        );
        for (what, n) in &self.skipped {
            s.push_str(&format!("  skipped {n}: {what}\n"));
        }
        s
    }
}

/// Every signer, in every randomness mode it supports, signs; every verifier checks every
/// signature. Messages: empty, then random lengths up to `max_len` (skewed small), plus one
/// 1 MiB message when `huge` is set. Contexts cycle through absent, empty, 1..=254 and 255
/// bytes.
pub fn cross_verify(
    signers: &[&dyn SeedSigner],
    verifiers: &[&dyn Verifier],
    cases: usize,
    max_len: usize,
    huge: bool,
    rng: &mut ChaCha20Rng,
) -> MatrixReport {
    let mut r = MatrixReport { cases, ..Default::default() };
    for i in 0..cases {
        let seed: [u8; 32] = random_array(rng);
        let len = match i {
            0 => 0,
            1 if huge => 1 << 20,
            _ => random_len(rng, max_len),
        };
        let msg = random_bytes(rng, len);
        let ctx = context_for(i, rng);
        let explicit: [u8; 32] = random_array(rng);
        let mut pk: Option<Box<[u8; crate::PK_LEN]>> = None;
        for s in signers {
            let sid = s.info().id;
            let caps = s.caps();
            if !caps.ctx.allows(ctx.as_deref()) {
                *r.skipped.entry(format!("{sid}: cannot sign with a non-empty context")).or_default() += 1;
                continue;
            }
            let this_pk = match public_key_caught(*s, &seed) {
                Ok(p) => p,
                Err(e) => {
                    r.failures.push(format!("case #{i} {sid}: keygen failed: {e}"));
                    continue;
                }
            };
            match &pk {
                None => pk = Some(this_pk.clone()),
                Some(p) if p != &this_pk => {
                    r.failures.push(format!("case #{i} {sid}: public key differs from the other signers'"));
                }
                Some(_) => {}
            }
            for rnd in [Rnd::Deterministic, Rnd::Explicit(explicit), Rnd::Hedged] {
                if !caps.supports(rnd) {
                    continue;
                }
                let sig = match sign_caught(*s, &seed, &msg, ctx.as_deref(), rnd) {
                    Ok(sig) => sig,
                    Err(e) => {
                        r.failures.push(format!("case #{i} {sid} {rnd:?}: signing failed: {e}"));
                        continue;
                    }
                };
                r.signatures += 1;
                for v in verifiers {
                    let vid = v.info().id;
                    let verdict = verify_caught(*v, this_pk.as_slice(), &msg, ctx.as_deref(), sig.as_slice());
                    match verdict {
                        Verdict::Accept => r.verifications += 1,
                        Verdict::Unsupported(_) if !v.ctx_support().allows(ctx.as_deref()) => {
                            *r.skipped.entry(format!("{vid}: cannot verify with a non-empty context")).or_default() +=
                                1;
                        }
                        other => r.failures.push(format!(
                            "case #{i} signer {sid} {rnd:?} → verifier {vid}: {} {} (msg {} B, ctx {:?}, seed {})",
                            other.label(),
                            other.reason(),
                            msg.len(),
                            ctx.as_ref().map(Vec::len),
                            hex::encode(seed)
                        )),
                    }
                }
            }
        }
    }
    r
}
