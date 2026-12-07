//! Wycheproof ML-DSA-87 vectors through every Rust implementation.

use pq_backends::mldsa87::{seed_signers, verifiers};
use pq_backends::testkit::{refs, wycheproof};

/// (verifier, tcId) pairs allowed to reject a *valid* vector, with the reason. Only valid
/// vectors can be listed (see `wycheproof::run_verify`), and unused entries fail the test.
pub const ALLOW: &[wycheproof::Allow] = &[];

#[test]
fn vendored_vectors_are_intact() {
    eprintln!("{}", wycheproof::inventory());
}

#[test]
fn spki_encoding_matches_wycheproof() {
    let mut checked = 0;
    for case in wycheproof::verify_cases() {
        let (Some(der), Ok(pk)) = (&case.pk_der, <&[u8; pq_backends::PK_LEN]>::try_from(case.pk.as_slice())) else {
            continue;
        };
        assert_eq!(&pq_backends::spki_der(pk), der, "tc {}", case.tc_id);
        checked += 1;
    }
    assert!(checked > 0, "no publicKeyDer in the vectors");
}

#[test]
fn verify_vectors() {
    let vs = verifiers();
    let report = wycheproof::run_verify(&refs(&vs), ALLOW);
    eprint!("{}", report.summary());
    report.failures.assert_none("Wycheproof verify");
    // aws-lc-rs cannot express the 7 cases with a non-empty context; nothing else skips.
    let unsupported: usize = report.per_verifier.values().map(|t| t.unsupported).sum();
    assert!(unsupported <= 7, "{unsupported} unsupported verdicts");
}

#[test]
fn sign_seed_vectors() {
    let signers = seed_signers();
    let vs = verifiers();
    let report = wycheproof::run_sign_seed(&refs(&signers), &refs(&vs));
    eprint!("{}", report.summary());
    report.failures.assert_none("Wycheproof sign_seed");
    assert!(report.keygen_checked > 0 && report.deterministic_checked > 0 && report.explicit_checked > 0);
}
