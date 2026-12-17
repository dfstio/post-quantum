//! Apple CryptoKit's ML-DSA-87 (software, no Secure Enclave) against the Rust implementations:
//! same public key from the same seed, every signature verified by everyone, the Wycheproof
//! vectors, both API overloads, and contexts longer than FIPS 204 allows.
//!
//! Its P-384, with which it checks the second half of composite keys, gets the Wycheproof vectors
//! too, together with the OpenSSL command line. tests/composite.rs has the rest for P-384.
//!
//! `PQ_SIGS` sets the matrix size (default 50 debug / 300 release), `PQ_SEED` replays a run.

#![cfg(target_os = "macos")]

use pq_backends::mldsa87::{SeedSigner, Verdict, Verifier, seed_signers, verifiers};
use pq_backends::testkit::{self, Failures, matrix, refs, wycheproof};
use pq_backends::{PK_LEN, SIG_LEN, p384};
use pqse::adapters::{CryptoKit, all_p384_verifiers};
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

/// 504 vectors, one process each for OpenSSL.
#[test]
fn wycheproof_p384_vectors_with_cryptokit_and_openssl() {
    let vs = all_p384_verifiers(true);
    if vs.len() < 4 {
        eprintln!("SKIPPED the OpenSSL part: no OpenSSL 3.5 or later (brew install openssl@3, or set PQSE_OPENSSL)");
    }
    let report = wycheproof::run_verify_p384(&refs(&vs), &[]);
    eprint!("{}", report.summary());
    report.failures.assert_none("Wycheproof ECDSA P-384 with CryptoKit and OpenSSL");
    for (id, t) in &report.per_verifier {
        assert_eq!((t.accepted_valid, t.rejected_invalid), (194, 310), "{id}");
    }
}

/// 0 and everything from the group order up is no P-384 private key.
#[test]
fn cryptokit_refuses_p384_private_keys_out_of_range() {
    for sk in [[0; p384::SK_LEN], [0xff; p384::SK_LEN]] {
        assert!(p384::Signer::sign(&CryptoKit, &sk, b"message").is_err());
        assert!(p384::Signer::public_key(&CryptoKit, &sk).is_err());
    }
}

/// `pqse verify` shows the reason of a rejection: CryptoKit's says what is wrong with the input.
#[test]
fn cryptokit_says_why_it_rejects_a_p384_input() {
    let sk = [0x42; p384::SK_LEN];
    let pk = p384::Signer::public_key(&CryptoKit, &sk).expect("public key");
    let sig = p384::Signer::sign(&CryptoKit, &sk, b"message").expect("sign");
    let mut off_the_curve = pk;
    off_the_curve[96] ^= 1;
    for (pk, msg, sig, why) in [
        (&pk, &b"message"[..], &sig[..sig.len() - 1], "signature is not DER of two 48-byte integers"),
        (&pk, b"message", &[], "signature is not DER of two 48-byte integers"),
        (&off_the_curve, b"message", &sig, "P-384 public key is not a point on the curve"),
        (&pk, b"another message", &sig, "signature does not verify"),
    ] {
        assert_eq!(p384::Verifier::verify(&CryptoKit, pk, msg, sig), Verdict::Reject(why.to_owned()));
    }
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
