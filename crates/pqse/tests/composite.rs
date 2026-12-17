//! Composite keys (RFC 10073) with Apple's implementations: CryptoKit signs and verifies both
//! halves in software, and the Secure Enclave holds both halves of a key. Every library checks the
//! half it can, and the OpenSSL command line checks samples. The same runs without Apple are in
//! `pq-backends/tests/composite.rs`.
//!
//! Secure Enclave keys that sign here use policy `none` (no dialog) and protection
//! `after-first-unlock`, as in secure_enclave.rs; `fresh_blobs_have_the_observed_layout` only makes
//! keys of the other kinds. Those tests are skipped when this process cannot use the Secure Enclave
//! (see tests/common). Sizes: `PQ_SIGS` (software keys), `PQSE_SE_SIGNATURES` (default 100 debug /
//! 500 release; two Secure Enclave signatures each).

#![cfg(target_os = "macos")]

mod common;

use std::time::{Duration, Instant};

use pq_backends::composite::{Half, SecretKey};
use pq_backends::mldsa87::{self, SeedSigner};
use pq_backends::testkit::composite::{self as kit, Case, Key, Report};
use pq_backends::testkit::{self, Failures, context_for, random_bytes, random_len, refs};
use pq_backends::{PK_LEN, p384};
use pqse::adapters::{CryptoKit, OpenSslCli, Verifiers};
use pqse::apple::{AccessPolicy, AuthContext, ErrorKind, Protection};
use pqse::key::{Blobs, KeyType, SeKey};

/// The form the test kit takes.
fn kit(v: &Verifiers) -> kit::Verifiers<'_> {
    kit::Verifiers { mldsa: refs(&v.mldsa), p384: refs(&v.p384) }
}

/// Every verifier of each half, OpenSSL included if there is one.
fn with_openssl() -> Verifiers {
    if OpenSslCli::find().is_none() {
        eprintln!("SKIPPED the OpenSSL part: no OpenSSL 3.5 or later (brew install openssl@3, or set PQSE_OPENSSL)");
    }
    Verifiers::all(true)
}

fn mldsa_signers() -> Vec<Box<dyn SeedSigner>> {
    let mut v: Vec<Box<dyn SeedSigner>> = vec![Box::new(CryptoKit)];
    v.extend(mldsa87::seed_signers());
    v
}

fn p384_signers() -> Vec<Box<dyn p384::Signer>> {
    let mut v: Vec<Box<dyn p384::Signer>> = vec![Box::new(CryptoKit)];
    v.extend(p384::signers());
    v
}

#[test]
fn software_signatures_verify_everywhere() {
    let (mldsa, p384, verifiers) = (mldsa_signers(), p384_signers(), Verifiers::all(false));
    let mut rng = testkit::rng("composite_cryptokit", 51);
    let n = testkit::count("PQ_SIGS", 40, 300);
    let r = kit::cross_verify(&refs(&mldsa), &refs(&p384), &kit(&verifiers), n, 64 * 1024, &mut rng);
    eprint!("{}", r.summary());
    r.failures.assert_none("composite cross verification with CryptoKit");
    // aws-lc-rs cannot sign the ML-DSA-87 half: it takes no context string.
    assert_eq!(r.signatures, n * 15, "5 ML-DSA-87 signers × 3 P-384 signers");
}

/// The RFC's own signatures, and new ones with its private key, through every implementation.
#[test]
fn rfc_vector() {
    let verifiers = with_openssl();
    let v = kit::rfc_vector();
    let ctx = Some(&v.ctx[..]);
    let mut r = Report::default();
    r.check(&kit(&verifiers), &Case::valid("without context", &v.pk, &v.msg, None, &v.sig));
    r.check(&kit(&verifiers), &Case::valid("with context", &v.pk, &v.msg, ctx, &v.sig_with_ctx));
    let (tbs, _, sig) = kit::split_certificate(&v.certificate);
    r.check(&kit(&verifiers), &Case::valid("the certificate, signed by itself", &v.pk, tbs, None, sig));
    let sk = SecretKey::from_bytes(&v.sk).expect("private key");
    assert!(sk.public_key(&CryptoKit, &CryptoKit).expect("public key")[..] == v.pk[..], "CryptoKit's public key");
    let sig = sk.sign(&CryptoKit, &CryptoKit, &v.msg, ctx).expect("sign");
    r.check(&kit(&verifiers), &Case::valid("signed by CryptoKit", &v.pk, &v.msg, ctx, &sig));
    eprint!("{}", r.summary());
    r.failures.assert_none("RFC 10073 vector with CryptoKit and OpenSSL");
}

/// Changed inputs, ordinary signatures of the message used as halves, and halves used alone.
#[test]
fn changed_software_signatures_are_rejected_everywhere() {
    let verifiers = with_openssl();
    let mut rng = testkit::rng("composite_cryptokit_negative", 52);
    let (mut r, mut alone) = (Report::default(), Failures::default());
    for i in 0..testkit::count("PQ_NEGATIVE", 4, 12) {
        let (sk, other) = (kit::random_key(&mut rng), kit::random_key(&mut rng));
        let (key, other) =
            (Key::software(sk.clone(), &CryptoKit, &CryptoKit), Key::software(other, &CryptoKit, &CryptoKit));
        let len = random_len(&mut rng, 4096);
        let msg = random_bytes(&mut rng, len);
        let ctx = context_for(i, &mut rng);
        let ctx = ctx.as_deref();
        let mut bad = kit::rejected(&key, &other, &msg, ctx, 4, &mut rng);
        bad.extend(kit::ordinary_halves(&sk, &CryptoKit, &CryptoKit, &msg, ctx));
        for case in &bad {
            r.check(&kit(&verifiers), case);
        }
        let valid = Case::valid("valid", &key.pk[..], &msg, ctx, &(key.sign)(&msg, ctx));
        r.check(&kit(&verifiers), &valid);
        kit::check_halves_alone(&kit(&verifiers), &valid, &mut alone);
    }
    eprint!("{}", r.summary());
    r.failures.assert_none("changed composite inputs with CryptoKit and OpenSSL");
    alone.assert_none("halves used alone");
}

// The Secure Enclave.

const SILENT: Option<Duration> = Some(Duration::from_secs(15));

fn se_key(policy: AccessPolicy, protection: Protection) -> SeKey {
    SeKey::generate(KeyType::Composite, policy, protection)
        .unwrap_or_else(|e| panic!("{policy} {protection}: no composite key: {e}"))
}

fn none_key() -> SeKey {
    se_key(AccessPolicy::None, Protection::AfterFirstUnlock)
}

/// `key` in the form the test kit takes. It signs in the Secure Enclave, without a dialog.
fn signing(key: &SeKey) -> Key<'_> {
    let pk = key.public_key().try_into().expect("composite public key");
    let sign = |msg: &[u8], ctx: Option<&[u8]>| {
        key.sign(msg, ctx, &AuthContext::non_interactive(), SILENT).expect("Secure Enclave signature")
    };
    Key { pk: Box::new(pk), sign: Box::new(sign) }
}

#[test]
fn secure_enclave_signatures_verify_everywhere() {
    if !common::se_ready("secure_enclave_signatures_verify_everywhere") {
        return;
    }
    let key = none_key();
    let (verifiers, samples) = (Verifiers::all(false), with_openssl());
    let auth = AuthContext::non_interactive();
    let mut rng = testkit::rng("se_composite_signatures", 61);
    let n = testkit::count("PQSE_SE_SIGNATURES", 100, 500);
    let mut r = Report::default();
    let mut times = Vec::with_capacity(n);
    for i in 0..n {
        let ctx = context_for(i, &mut rng);
        let len = random_len(&mut rng, 16 * 1024);
        let msg = random_bytes(&mut rng, len);
        let start = Instant::now();
        let sig = key.sign(&msg, ctx.as_deref(), &auth, SILENT).unwrap_or_else(|e| panic!("signature {i}: {e}"));
        times.push(start.elapsed());
        assert!(KeyType::Composite.signature_len().contains(&sig.len()), "{} bytes", sig.len());
        r.signatures += 1;
        let judges = if i % 20 == 0 { &samples } else { &verifiers };
        let name = format!("Secure Enclave signature {i}, {len}-byte message");
        r.check(&kit(judges), &Case::valid(name, key.public_key(), &msg, ctx.as_deref(), &sig));
    }
    times.sort();
    eprint!("{}", r.summary());
    eprintln!(
        "Secure Enclave signing, both halves: p50 {:?}, p95 {:?}, max {:?}",
        times[n / 2],
        times[n * 95 / 100],
        times[n - 1]
    );
    r.failures.assert_none("composite Secure Enclave signatures");
}

#[test]
fn changed_secure_enclave_signatures_are_rejected_everywhere() {
    if !common::se_ready("changed_secure_enclave_signatures_are_rejected_everywhere") {
        return;
    }
    let verifiers = with_openssl();
    let (key, other) = (none_key(), none_key());
    let (key, other) = (signing(&key), signing(&other));
    let mut rng = testkit::rng("se_composite_negative", 62);
    let (mut r, mut alone) = (Report::default(), Failures::default());
    for i in 0..testkit::count("PQSE_SE_NEGATIVE", 4, 12) {
        let ctx = context_for(i, &mut rng);
        let ctx = ctx.as_deref();
        let len = random_len(&mut rng, 4096);
        let msg = random_bytes(&mut rng, len);
        for case in kit::rejected(&key, &other, &msg, ctx, 4, &mut rng) {
            r.check(&kit(&verifiers), &case);
        }
        // Not a defect: new valid signatures can be made from two valid ones.
        for case in kit::recombined(&key, &msg, ctx) {
            r.check(&kit(&verifiers), &case);
        }
        let valid = Case::valid("valid", &key.pk[..], &msg, ctx, &(key.sign)(&msg, ctx));
        kit::check_halves_alone(&kit(&verifiers), &valid, &mut alone);
    }
    eprint!("{}", r.summary());
    r.failures.assert_none("changed composite Secure Enclave signatures");
    alone.assert_none("halves used alone");
}

#[test]
fn both_halves_are_randomized() {
    if !common::se_ready("both_halves_are_randomized") {
        return;
    }
    let key = none_key();
    let sign = signing(&key).sign;
    for ctx in [None, Some(&b""[..]), Some(&b"context"[..])] {
        let (a, b) = (sign(b"same message", ctx), sign(b"same message", ctx));
        let halves = |sig| KeyType::Composite.split_signature(sig);
        for ((half, x), (_, y)) in halves(&a).into_iter().zip(halves(&b)) {
            assert_ne!(x, y, "two signatures of the same message have the same {half} half (context {ctx:?})");
        }
    }
}

/// The way a key signs when a dialog is allowed. None appears here: the key needs no
/// authentication, and one that does is asked only with contexts that `sign_prompting` is done with.
/// tests/touch_id.rs has the interactive test.
#[test]
fn signing_with_dialogs_allowed() {
    if !common::se_ready("signing_with_dialogs_allowed") {
        return;
    }
    let key = none_key();
    let reason = "sign a test message (pqse tests: no dialog should appear)";
    let auth = AuthContext::prompting(reason);
    let timeout = Duration::from_secs(15);
    let (sig, dialogs) = key.sign_prompting(b"message", Some(b"ctx"), &auth, reason, timeout).expect("sign");
    assert_eq!(dialogs, 1, "one dialog was allowed for both halves");
    let mut r = Report::default();
    r.check(&kit(&Verifiers::all(false)), &Case::valid("prompting", key.public_key(), b"message", Some(b"ctx"), &sig));
    r.failures.assert_none("a signature made with dialogs allowed");

    // Afterwards the context shows no dialog, whether there is a signature or not.
    let failed = AuthContext::prompting(reason);
    let e = key.sign_prompting(b"message", Some(&[0; 256]), &failed, reason, timeout).expect_err("256-byte context");
    assert_eq!(e.kind, ErrorKind::InvalidArgument, "{e}");
    let gated = se_key(AccessPolicy::UserPresence, Protection::AfterFirstUnlock);
    for auth in [auth, failed] {
        for half in Half::BOTH {
            let e = gated.sign_half(half, b"message", None, &auth, SILENT).expect_err("signed without authentication");
            assert_eq!((e.kind, e.half), (ErrorKind::InteractionNotAllowed, Some(half)), "{e}");
        }
    }
}

#[test]
fn key_survives_a_reload_of_its_blobs() {
    if !common::se_ready("key_survives_a_reload_of_its_blobs") {
        return;
    }
    let key = none_key();
    let again = SeKey::load(key.blobs(), key.public_key()).expect("reload");
    assert_eq!((again.key_type(), again.public_key()), (KeyType::Composite, key.public_key()));
    let sig = (signing(&again).sign)(b"after reload", None);
    let mut r = Report::default();
    r.check(&kit(&Verifiers::all(false)), &Case::valid("after reload", key.public_key(), b"after reload", None, &sig));
    r.failures.assert_none("a reloaded key");
}

/// The blobs must give the key with the stated public key, in both halves. Every blob here is as
/// the Secure Enclave returned it: only the public key next to it is another key's.
#[test]
fn blobs_of_another_key_are_refused() {
    if !common::se_ready("blobs_of_another_key_are_refused") {
        return;
    }
    let (a, b) = (none_key(), none_key());
    let halves = |k: &SeKey| (k.public_key()[..PK_LEN].to_vec(), k.public_key()[PK_LEN..].to_vec());
    let ((a_mldsa, a_p384), (b_mldsa, b_p384)) = (halves(&a), halves(&b));
    let mixed = Blobs { mldsa: a.blobs().mldsa, p384: b.blobs().p384 };
    for (what, blobs, public_key, half) in [
        ("b's public key", a.blobs(), [&b_mldsa[..], &b_p384].concat(), Half::MlDsa87),
        ("b's ML-DSA-87 public key", a.blobs(), [&b_mldsa[..], &a_p384].concat(), Half::MlDsa87),
        ("b's P-384 public key", a.blobs(), [&a_mldsa[..], &b_p384].concat(), Half::P384),
        ("b's P-384 blob", mixed, a.public_key().to_vec(), Half::P384),
    ] {
        let e = SeKey::load(blobs, &public_key).expect_err(what);
        assert_eq!((e.kind, e.half), (ErrorKind::KeyInvalid, Some(half)), "{what}: {e}");
    }
    // The public key of one half alone is no public key of these blobs.
    let e = SeKey::load(a.blobs(), &a_mldsa).expect_err("ML-DSA-87 public key for a composite key");
    assert_eq!(e.kind, ErrorKind::InvalidArgument, "{e}");
}

/// Both blobs of fresh composite keys have the layouts pqse's check expects, for every policy and
/// protection class, exactly, and the observed sizes. Makes keys (no dialog).
#[test]
fn fresh_blobs_have_the_observed_layout() {
    if !common::se_ready("fresh_blobs_have_the_observed_layout") {
        return;
    }
    let biometry = common::biometry_ready("fresh_blobs_have_the_observed_layout");
    for policy in [AccessPolicy::None, AccessPolicy::TouchId, AccessPolicy::TouchIdAny, AccessPolicy::UserPresence] {
        if policy.needs_biometry() && !biometry {
            continue;
        }
        for protection in [Protection::WhenUnlocked, Protection::AfterFirstUnlock] {
            let key = se_key(policy, protection);
            let layout = key.layout().unwrap_or_else(|e| panic!("{policy} {protection}: {e}"));
            assert_eq!((layout.sign.policy(), layout.protection), (policy, protection));
            assert!(layout.public_key == key.public_key(), "{policy} {protection}: the blobs hold the public key");
            let sizes = match policy {
                AccessPolicy::None => (2857, 358),
                AccessPolicy::TouchId => (3102, 603),
                AccessPolicy::TouchIdAny => (2969, 470),
                AccessPolicy::UserPresence => (2960, 461),
            };
            let blobs = key.blobs();
            let p384 = blobs.p384.expect("a composite key has two blobs");
            assert_eq!((blobs.mldsa.len(), p384.len()), sizes, "{policy} {protection}: the sizes of both blobs");
        }
    }
}
