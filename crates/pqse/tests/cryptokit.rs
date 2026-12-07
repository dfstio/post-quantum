//! Apple CryptoKit's ML-DSA-87 (software, no Secure Enclave) against the Rust implementations:
//! same public key from the same seed, every signature verified by everyone, the Wycheproof
//! vectors, both API overloads, and contexts longer than FIPS 204 allows.
//!
//! `PQ_SIGS` sets the matrix size (default 50 debug / 300 release), `PQ_SEED` replays a run.

#![cfg(target_os = "macos")]

use pq_backends::mldsa87::{SeedSigner, Verifier, seed_signers, verifiers};
use pq_backends::testkit::{self, Failures, matrix, refs, wycheproof};
use pq_backends::{PK_LEN, SIG_LEN};
use pqse::adapters::CryptoKit;
use pqse::apple::{ErrorKind, cryptokit};

/// (verifier, tcId) pairs allowed to reject a valid vector, with the reason (none needed so far).
const ALLOW: &[wycheproof::Allow] = &[];

fn signers() -> Vec<Box<dyn SeedSigner>> {
    let mut v: Vec<Box<dyn SeedSigner>> = vec![Box::new(CryptoKit)];
    v.extend(seed_signers());
    v
}

fn all_verifiers() -> Vec<Box<dyn Verifier>> {
    let mut v: Vec<Box<dyn Verifier>> = vec![Box::new(CryptoKit)];
    v.extend(verifiers());
    v
}

#[test]
fn same_seed_same_public_key_as_the_rust_implementations() {
    let signers = signers();
    let mut rng = testkit::rng("cryptokit_keygen", 11);
    let mut f = Failures::default();
    let n = testkit::count("PQ_KEYGEN", 64, 256);
    let compared = matrix::keygen_agreement(&refs(&signers), n, &mut rng, &mut f);
    eprintln!("{n} seeds, {compared} public keys compared across {}", testkit::signer_ids(&refs(&signers)));
    f.assert_none("keygen agreement with CryptoKit");
}

#[test]
fn cryptokit_in_the_cross_verification_matrix() {
    let signers = signers();
    let vs = all_verifiers();
    let mut rng = testkit::rng("cryptokit_matrix", 12);
    let n = testkit::count("PQ_SIGS", 50, 300);
    let r = matrix::cross_verify(&refs(&signers), &refs(&vs), n, 64 * 1024, true, &mut rng);
    eprint!("{}", r.summary());
    r.failures.assert_none("cross verification with CryptoKit");
}

#[test]
fn wycheproof_verify_vectors_with_cryptokit() {
    let vs = all_verifiers();
    let report = wycheproof::run_verify(&refs(&vs), ALLOW);
    eprint!("{}", report.summary());
    report.failures.assert_none("Wycheproof verify with CryptoKit");
    let ck = &report.per_verifier["cryptokit"];
    assert_eq!(ck.unsupported, 0, "CryptoKit takes every context");
}

#[test]
fn wycheproof_sign_seed_vectors_with_cryptokit() {
    // CryptoKit signs hedged only, so it takes part in the key generation answers and in
    // verifying the expected signatures, not in the deterministic signing answers.
    let signers = signers();
    let vs = all_verifiers();
    let report = wycheproof::run_sign_seed(&refs(&signers), &refs(&vs));
    eprint!("{}", report.summary());
    report.failures.assert_none("Wycheproof sign_seed with CryptoKit");
}

#[test]
fn both_api_overloads_agree() {
    // isValidSignature(_:for:) and isValidSignature(_:for:context:) with an empty context are
    // the same FIPS 204 input; CryptoKit must agree with itself on every vector.
    let mut compared = 0;
    for case in wycheproof::verify_cases() {
        if case.ctx.as_ref().is_some_and(|c| !c.is_empty()) || case.pk.len() != PK_LEN || case.sig.len() != SIG_LEN {
            continue;
        }
        let without = cryptokit::verify(&case.pk, &case.msg, None, &case.sig).map_err(|e| e.kind);
        let with_empty = cryptokit::verify(&case.pk, &case.msg, Some(&[][..]), &case.sig).map_err(|e| e.kind);
        assert_eq!(without, with_empty, "tc {} ({})", case.tc_id, case.comment);
        assert_eq!(without.unwrap_or(false), case.valid, "tc {} ({})", case.tc_id, case.comment);
        compared += 1;
    }
    eprintln!("{compared} vectors: both overloads gave the same verdict");
    assert!(compared > 100);
}

#[test]
fn context_longer_than_255_bytes() {
    // FIPS 204 caps the context at 255 bytes. With a longer context, CryptoKit's signing throws
    // (a corecrypto error) and its verifying says "invalid".
    let seed = [7u8; 32];
    let pk = cryptokit::public_key_from_seed(&seed).expect("public key");
    let msg = b"context length limit";
    let sig = cryptokit::sign(&seed, msg, Some(&[0x5a; 255][..])).expect("255-byte context is allowed");
    assert_eq!(cryptokit::verify(pk.as_slice(), msg, Some(&[0x5a; 255][..]), sig.as_slice()).ok(), Some(true));
    for len in [256, 1000, 70_000] {
        let ctx = vec![0x5a; len];
        let e = cryptokit::sign(&seed, msg, Some(&ctx)).expect_err("signed with a context over 255 bytes");
        eprintln!("sign with a {len}-byte context: {e}");
        assert_eq!(e.kind, ErrorKind::Crypto, "{e}");
        // The 255-byte prefix of this context signed above must not verify under the longer one,
        // and CryptoKit says so as "invalid", not with an error.
        match cryptokit::verify(pk.as_slice(), msg, Some(&ctx), sig.as_slice()) {
            Ok(false) => {}
            Err(e) => panic!("verify with a {len}-byte context: an error instead of \"invalid\": {e}"),
            Ok(true) => panic!("accepted with a {len}-byte context"),
        }
    }
}
