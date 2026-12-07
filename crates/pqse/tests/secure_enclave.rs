//! The Secure Enclave as a signer: its signatures verify everywhere and are randomized, a key
//! survives a reload of its blob, mutated signatures are rejected, and fresh key blobs have the
//! layout pqse's check expects.
//!
//! Signing keys use policy `none` (no dialog) and protection `after-first-unlock` (a screen lock
//! during the run does not matter). `fresh_blobs_have_the_observed_layout` also makes keys of the
//! other policies and of `when-unlocked`, but never signs with them; making a key shows no dialog.
//! Skipped when this process cannot use the Secure Enclave (see tests/common).
//! `PQSE_SE_SIGNATURES` sets the signature count (default 200 debug / 1000 release; the Secure
//! Enclave takes about 15-25 ms per signature).

#![cfg(target_os = "macos")]

mod common;

use std::time::{Duration, Instant};

use pq_backends::mldsa87::{Verdict, verify_caught};
use pq_backends::testkit::{self, Failures, context_for, mutate, random_bytes, random_len, refs};
use pqse::adapters::all_verifiers;
use pqse::apple::{AccessPolicy, AuthContext, Protection, SeError, SeMlDsa87Key, blob, cryptokit};

const SILENT: Option<Duration> = Some(Duration::from_secs(15));

fn none_key() -> SeMlDsa87Key {
    SeMlDsa87Key::generate(AccessPolicy::None, Protection::AfterFirstUnlock).expect("generate a key")
}

fn sign(key: &SeMlDsa87Key, msg: &[u8], ctx: Option<&[u8]>) -> Result<Box<[u8; pq_backends::SIG_LEN]>, SeError> {
    key.sign(msg, ctx, &AuthContext::non_interactive(), SILENT)
}

#[test]
fn signatures_verify_everywhere() {
    if !common::se_ready("signatures_verify_everywhere") {
        return;
    }
    let key = none_key();
    let vs = all_verifiers(false);
    let auth = AuthContext::non_interactive();
    let mut rng = testkit::rng("se_signatures", 21);
    let n = testkit::count("PQSE_SE_SIGNATURES", 200, 1000);
    let mut f = Failures::default();
    let mut times = Vec::with_capacity(n);
    let mut unsupported = 0;
    for i in 0..n {
        let ctx = context_for(i, &mut rng);
        let len = random_len(&mut rng, 16 * 1024);
        let msg = random_bytes(&mut rng, len);
        let start = Instant::now();
        let sig = key.sign(&msg, ctx.as_deref(), &auth, SILENT).unwrap_or_else(|e| panic!("signature {i}: {e}"));
        times.push(start.elapsed());
        for v in &vs {
            match verify_caught(v.as_ref(), key.public_key(), &msg, ctx.as_deref(), sig.as_slice()) {
                Verdict::Accept => {}
                Verdict::Unsupported(_) if !v.ctx_support().allows(ctx.as_deref()) => unsupported += 1,
                other => f.push(format!(
                    "signature {i} ({len}-byte message, context {:?} bytes): {} {} {}",
                    ctx.as_ref().map(Vec::len),
                    v.info().id,
                    other.label(),
                    other.reason()
                )),
            }
        }
    }
    times.sort();
    eprintln!(
        "{n} Secure Enclave signatures, each checked by {} verifiers ({unsupported} unsupported: context); \
         signing p50 {:?}, p95 {:?}, max {:?}",
        vs.len(),
        times[n / 2],
        times[n * 95 / 100],
        times[n - 1]
    );
    f.assert_none("Secure Enclave signatures");
}

#[test]
fn one_mebibyte_message() {
    if !common::se_ready("one_mebibyte_message") {
        return;
    }
    let key = none_key();
    let msg = vec![0xa5; 1 << 20];
    let sig = sign(&key, &msg, Some(b"large")).expect("sign 1 MiB");
    for v in all_verifiers(false) {
        let verdict = verify_caught(v.as_ref(), key.public_key(), &msg, Some(b"large"), sig.as_slice());
        assert!(verdict.is_accept() || !v.ctx_support().allows(Some(b"large")), "{}: {verdict:?}", v.info().id);
    }
}

#[test]
fn signing_is_randomized() {
    if !common::se_ready("signing_is_randomized") {
        return;
    }
    let key = none_key();
    for ctx in [None, Some(&b""[..]), Some(&b"context"[..])] {
        let a = sign(&key, b"same message", ctx).expect("sign");
        let b = sign(&key, b"same message", ctx).expect("sign");
        assert_ne!(a, b, "two signatures of the same message are identical (context {ctx:?})");
        for s in [&a, &b] {
            assert_eq!(cryptokit::verify(key.public_key(), b"same message", ctx, s.as_slice()).ok(), Some(true));
        }
    }
}

#[test]
fn key_survives_a_reload_of_its_blob() {
    if !common::se_ready("key_survives_a_reload_of_its_blob") {
        return;
    }
    let key = none_key();
    let again = SeMlDsa87Key::load(key.blob().to_vec()).expect("reload");
    assert_eq!(again.public_key(), key.public_key());
    let sig = sign(&again, b"after reload", None).expect("sign after reload");
    assert_eq!(cryptokit::verify(key.public_key(), b"after reload", None, sig.as_slice()).ok(), Some(true));
}

#[test]
fn mutated_signatures_are_rejected_everywhere() {
    if !common::se_ready("mutated_signatures_are_rejected_everywhere") {
        return;
    }
    let key = none_key();
    let other = none_key();
    let vs = all_verifiers(false);
    let mut rng = testkit::rng("se_negative", 22);
    let mut report = mutate::NegativeReport::default();
    let mut f = Failures::default();
    for i in 0..testkit::count("PQSE_SE_NEGATIVE", 8, 32) {
        let ctx = context_for(i, &mut rng);
        let len = random_len(&mut rng, 4096);
        let msg = random_bytes(&mut rng, len);
        let sig = sign(&key, &msg, ctx.as_deref()).expect("sign");
        mutate::check_absent_equals_empty(&refs(&vs), key.public_key(), &msg, ctx.as_deref(), sig.as_slice(), &mut f);
        let muts =
            mutate::mutations(key.public_key(), &msg, ctx.as_deref(), sig.as_slice(), other.public_key(), 8, &mut rng);
        mutate::check_rejected(&refs(&vs), &muts, &mut report);
    }
    eprint!("{}", report.summary());
    f.assert_none("absent vs empty context");
    report.failures.assert_none("mutated Secure Enclave signatures");
}

/// Fresh keys of every policy and protection class have the layout `blob::check` expects: once
/// their key-specific bytes are zeroed, they equal the observed blobs in testdata/blobs. Makes
/// keys (no dialog).
#[test]
fn fresh_blobs_have_the_observed_layout() {
    if !common::se_ready("fresh_blobs_have_the_observed_layout") {
        return;
    }
    let biometry = common::biometry_ready("fresh_blobs_have_the_observed_layout");
    let observed: [(AccessPolicy, Protection, &[u8]); 8] = [
        (AccessPolicy::None, Protection::WhenUnlocked, include_bytes!("../testdata/blobs/none.when-unlocked.der")),
        (
            AccessPolicy::None,
            Protection::AfterFirstUnlock,
            include_bytes!("../testdata/blobs/none.after-first-unlock.der"),
        ),
        (
            AccessPolicy::TouchId,
            Protection::WhenUnlocked,
            include_bytes!("../testdata/blobs/touch-id.when-unlocked.der"),
        ),
        (
            AccessPolicy::TouchId,
            Protection::AfterFirstUnlock,
            include_bytes!("../testdata/blobs/touch-id.after-first-unlock.der"),
        ),
        (
            AccessPolicy::TouchIdAny,
            Protection::WhenUnlocked,
            include_bytes!("../testdata/blobs/touch-id-any.when-unlocked.der"),
        ),
        (
            AccessPolicy::TouchIdAny,
            Protection::AfterFirstUnlock,
            include_bytes!("../testdata/blobs/touch-id-any.after-first-unlock.der"),
        ),
        (
            AccessPolicy::UserPresence,
            Protection::WhenUnlocked,
            include_bytes!("../testdata/blobs/user-presence.when-unlocked.der"),
        ),
        (
            AccessPolicy::UserPresence,
            Protection::AfterFirstUnlock,
            include_bytes!("../testdata/blobs/user-presence.after-first-unlock.der"),
        ),
    ];
    for (policy, protection, expected) in observed {
        if policy.needs_biometry() && !biometry {
            continue;
        }
        let key = SeMlDsa87Key::generate(policy, protection)
            .unwrap_or_else(|e| panic!("{policy} {protection}: no key (a layout pqse does not know?): {e}"));
        let layout = key.layout().unwrap_or_else(|e| panic!("{policy} {protection}: {e}"));
        assert_eq!((layout.sign.policy(), layout.protection), (policy, protection));
        assert_eq!(
            &layout.public_key[..],
            &key.public_key()[..],
            "{policy} {protection}: the blob holds the public key"
        );
        assert!(blob::skeleton(key.blob()).unwrap() == expected, "{policy} {protection}: not the observed layout");
    }
}
