//! The five Rust implementations agree: same key from the same seed, byte-identical
//! deterministic and explicit-rnd signatures, and every signature verified by every verifier.
//!
//! `PQ_SIGS` sets the number of matrix cases (each case signs once per signer and randomness
//! mode); defaults 100 (debug) / 1000 (release). `PQ_SEED` replays a run.

use pq_backends::mldsa87::{seed_signers, verifiers};
use pq_backends::p384;
use pq_backends::testkit::{self, Failures, matrix, refs};

#[test]
fn same_seed_same_public_key() {
    let signers = seed_signers();
    let mut rng = testkit::rng("keygen_agreement", 1);
    let mut f = Failures::default();
    let n = testkit::count("PQ_KEYGEN", 256, 256);
    let compared = matrix::keygen_agreement(&refs(&signers), n, &mut rng, &mut f);
    eprintln!("{n} seeds, {compared} public keys compared across {}", testkit::signer_ids(&refs(&signers)));
    f.assert_none("keygen agreement");
}

#[test]
fn deterministic_and_explicit_rnd_signatures_are_identical() {
    let signers = seed_signers();
    let mut rng = testkit::rng("signature_agreement", 2);
    let mut f = Failures::default();
    let n = testkit::count("PQ_AGREE", 200, 500);
    let compared = matrix::signature_agreement(&refs(&signers), n, &mut rng, &mut f);
    eprintln!("{n} cases, {compared} signatures compared byte for byte");
    f.assert_none("signature agreement");
}

#[test]
fn every_signature_verifies_everywhere() {
    let signers = seed_signers();
    let vs = verifiers();
    let mut rng = testkit::rng("cross_verify", 3);
    let n = testkit::count("PQ_SIGS", 100, 1000);
    let r = matrix::cross_verify(&refs(&signers), &refs(&vs), n, 64 * 1024, true, &mut rng);
    eprint!("{}", r.summary());
    r.failures.assert_none("cross verification");
    assert!(r.signatures >= n * 4, "too few signatures: {}", r.signatures);
}

/// The versions shown to users (Info::version) are the ones actually built.
#[test]
fn reported_versions_match_cargo_lock() {
    let lock = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock"))
        .expect("Cargo.lock at the workspace root");
    let mut locked = std::collections::BTreeMap::new();
    let mut name = None;
    for line in lock.lines() {
        if let Some(n) = line.strip_prefix("name = ") {
            name = Some(n.trim_matches('"').to_owned());
        } else if let (Some(v), Some(n)) = (line.strip_prefix("version = "), name.take()) {
            locked.entry(n).or_insert_with(Vec::new).push(v.trim_matches('"').to_owned());
        }
    }
    let infos = verifiers().into_iter().map(|v| v.info()).chain(p384::verifiers().into_iter().map(|v| v.info()));
    for info in infos {
        let (krate, version) = info.version.split_once(' ').expect("\"crate version\"");
        let found = locked.get(krate).cloned().unwrap_or_default();
        assert!(found.iter().any(|f| f == version), "{}: reports {krate} {version}, Cargo.lock has {found:?}", info.id);
    }
}
