//! Composite signatures of RFC 10073 with software keys, every half through every library that
//! can judge it: the RFC's own vector, every pair of signers, inputs that must be rejected, and
//! what a composite signature does not promise.
//!
//! aws-lc-rs judges only the P-384 half: the ML-DSA-87 half has a context string, which its
//! ML-DSA API does not take.

use pq_backends::composite::{self, LABEL, PK_LEN, PREFIX, SPKI_PREFIX, SecretKey};
use pq_backends::testkit::composite::{self as kit, Case, Key, Report, Verifiers};
use pq_backends::testkit::{self, Failures, context_for, random_bytes, random_len, refs};
use pq_backends::{mldsa87, p384};

struct Libraries {
    mldsa: Vec<Box<dyn mldsa87::Verifier>>,
    p384: Vec<Box<dyn p384::Verifier>>,
    /// The ML-DSA-87 signers that take a context string.
    mldsa_signers: Vec<Box<dyn mldsa87::SeedSigner>>,
    p384_signers: Vec<Box<dyn p384::Signer>>,
}

impl Libraries {
    fn new() -> Self {
        let mut mldsa_signers = mldsa87::seed_signers();
        mldsa_signers.retain(|s| s.caps().ctx.allows(Some(&LABEL[..])));
        assert_eq!(mldsa_signers.len(), 4);
        Libraries { mldsa: mldsa87::verifiers(), p384: p384::verifiers(), mldsa_signers, p384_signers: p384::signers() }
    }

    fn verifiers(&self) -> Verifiers<'_> {
        Verifiers { mldsa: refs(&self.mldsa), p384: refs(&self.p384) }
    }

    /// Another pair of signers for every `i`.
    fn signers(&self, i: usize) -> (&dyn mldsa87::SeedSigner, &dyn p384::Signer) {
        let (n, m) = (self.mldsa_signers.len(), self.p384_signers.len());
        (self.mldsa_signers[i % n].as_ref(), self.p384_signers[i / n % m].as_ref())
    }
}

#[test]
fn rfc_vector_signatures() {
    let libs = Libraries::new();
    let v = kit::rfc_vector();
    let ctx = Some(&v.ctx[..]);
    let mut r = Report::default();
    r.check(&libs.verifiers(), &Case::valid("no context", &v.pk, &v.msg, None, &v.sig));
    r.check(&libs.verifiers(), &Case::valid("empty context", &v.pk, &v.msg, Some(b""), &v.sig));
    r.check(&libs.verifiers(), &Case::valid("with context", &v.pk, &v.msg, ctx, &v.sig_with_ctx));

    // The certificate signs itself: its signed part is the message, without a context.
    let (tbs, algorithm, sig) = kit::split_certificate(&v.certificate);
    assert_eq!(algorithm, &SPKI_PREFIX[4..16], "AlgorithmIdentifier: the OID, no parameters");
    r.check(&libs.verifiers(), &Case::valid("certificate", &v.pk, tbs, None, sig));

    for (name, ctx, sig) in
        [("the signature without context, context given", ctx, &v.sig), ("and the reverse", None, &v.sig_with_ctx)]
    {
        let case = Case { mldsa_ok: false, p384_ok: false, ..Case::valid(name, &v.pk, &v.msg, ctx, sig) };
        r.check(&libs.verifiers(), &case);
    }
    eprint!("{}", r.summary());
    r.failures.assert_none("RFC 10073 vector");
    assert_eq!((r.cases, r.accepted, r.rejected), (6, 4 * (4 + 2), 2 * (4 + 2)));
}

#[test]
fn rfc_vector_keys() {
    let libs = Libraries::new();
    let v = kit::rfc_vector();
    let pk: &[u8; PK_LEN] = v.pk.as_slice().try_into().expect("public key size");

    let spki = composite::spki_der(pk);
    let (tbs, _, _) = kit::split_certificate(&v.certificate);
    assert!(tbs.windows(spki.len()).any(|w| w == spki), "the certificate holds our SubjectPublicKeyInfo");

    // PKCS #8: version 0, the algorithm, and the raw key as an OCTET STRING.
    let pkcs8 = [&[0x30, 0x71, 0x02, 0x01, 0x00][..], &SPKI_PREFIX[4..16], &[0x04, 0x60], &v.sk].concat();
    assert_eq!(v.sk_pkcs8, pkcs8);

    let sk = SecretKey::from_bytes(&v.sk).expect("private key");
    assert_eq!(sk.to_bytes(), v.sk);
    let mut r = Report::default();
    for a in &libs.mldsa_signers {
        for b in &libs.p384_signers {
            let name = format!("signed by {} and {}", a.info().id, b.info().id);
            assert_eq!(&sk.public_key(a.as_ref(), b.as_ref()).expect("public key")[..], &pk[..], "{name}");
            let sig = sk.sign(a.as_ref(), b.as_ref(), &v.msg, Some(&v.ctx)).expect("sign");
            r.check(&libs.verifiers(), &Case::valid(name, &pk[..], &v.msg, Some(&v.ctx), &sig));
        }
    }
    r.failures.assert_none("signatures with the RFC's private key");
}

#[test]
fn every_signature_verifies_everywhere() {
    let libs = Libraries::new();
    let all = mldsa87::seed_signers();
    let mut rng = testkit::rng("composite_matrix", 41);
    let n = testkit::count("PQ_SIGS", 100, 1000);
    let r = kit::cross_verify(&refs(&all), &refs(&libs.p384_signers), &libs.verifiers(), n, 64 * 1024, &mut rng);
    eprint!("{}", r.summary());
    r.failures.assert_none("composite cross verification");
    assert_eq!(r.signatures, n * 8, "4 ML-DSA-87 signers × 2 P-384 signers");
}

#[test]
fn changed_inputs_are_rejected_everywhere() {
    let libs = Libraries::new();
    let mut rng = testkit::rng("composite_negative", 42);
    let mut r = Report::default();
    let cases = testkit::count("PQ_NEGATIVE", 20, 100);
    for i in 0..cases {
        let (a, b) = libs.signers(i);
        let (sk, other) = (kit::random_key(&mut rng), kit::random_key(&mut rng));
        let len = random_len(&mut rng, 4096);
        let msg = random_bytes(&mut rng, len);
        let ctx = context_for(i, &mut rng);
        let ctx = ctx.as_deref();
        let (key, other) = (Key::software(sk.clone(), a, b), Key::software(other, a, b));
        let mut bad = kit::rejected(&key, &other, &msg, ctx, 4, &mut rng);
        bad.extend(kit::ordinary_halves(&sk, a, b, &msg, ctx));
        for case in &bad {
            assert!(!(case.mldsa_ok && case.p384_ok), "{}", case.name);
            r.check(&libs.verifiers(), case);
        }
    }
    eprint!("{}", r.summary());
    r.failures.assert_none("changed composite inputs");
    assert!(r.cases >= cases * 45, "{} inputs", r.cases);
}

/// 255 bytes of context work. 256 do not, in either direction, and the length byte in M' does not
/// wrap: a signature over the M' it would give is refused too.
#[test]
fn context_length_limit() {
    let libs = Libraries::new();
    let mut rng = testkit::rng("composite_context", 43);
    let (a, b) = libs.signers(0);
    let sk = kit::random_key(&mut rng);
    let pk = sk.public_key(a, b).expect("public key");
    let mut r = Report::default();

    let longest = [0x5a; 255];
    let sig = sk.sign(a, b, b"message", Some(&longest)).expect("255 bytes are allowed");
    r.check(&libs.verifiers(), &Case::valid("255 bytes", &pk[..], b"message", Some(&longest), &sig));

    let too_long = [0x5a; 256];
    let e = sk.sign(a, b, b"message", Some(&too_long)).expect_err("signed with a 256-byte context");
    assert!(e.to_string().contains("context is 256 bytes"), "{e}");
    let digest = &composite::message_representative(b"message", None).unwrap()[66..];
    let wrapped = [&PREFIX[..], &LABEL[..], &[0], &too_long, digest].concat();
    let sig = composite::join_signature(
        &a.sign(&sk.mldsa_seed, &wrapped, Some(&LABEL[..]), mldsa87::Rnd::Hedged).expect("sign"),
        &b.sign(&sk.p384, &wrapped).expect("sign"),
    );
    let case = Case::valid("256 bytes, length wrapped to 0", &pk[..], b"message", Some(&too_long), &sig);
    r.check(&libs.verifiers(), &Case { mldsa_ok: false, p384_ok: false, ..case });
    r.failures.assert_none("context length limit");
}

#[test]
fn halves_are_not_ordinary_signatures() {
    let libs = Libraries::new();
    let mut rng = testkit::rng("composite_halves", 44);
    let mut f = Failures::default();
    let mut judged = 0;
    for i in 0..8 {
        let (a, b) = libs.signers(i);
        let key = Key::software(kit::random_key(&mut rng), a, b);
        let ctx = context_for(i, &mut rng);
        let sig = (key.sign)(b"pay 10 to carol", ctx.as_deref());
        let case = Case::valid(format!("case #{i}"), &key.pk[..], b"pay 10 to carol", ctx.as_deref(), &sig);
        judged += kit::check_halves_alone(&libs.verifiers(), &case, &mut f);
    }
    f.assert_none("halves used alone");
    assert!(judged >= 8 * (4 * 2 + 2), "{judged} verdicts");
}

/// A documented limit, not a defect: whoever has a valid signature can make another valid one for
/// the same message. Signature bytes must never be used as an identifier.
#[test]
fn valid_signatures_can_be_recombined() {
    let libs = Libraries::new();
    let mut rng = testkit::rng("composite_recombined", 45);
    let mut r = Report::default();
    for i in 0..8 {
        let (a, b) = libs.signers(i);
        let key = Key::software(kit::random_key(&mut rng), a, b);
        let ctx = context_for(i, &mut rng);
        // RustCrypto's ECDSA is deterministic (RFC 6979), so two signatures of one message share
        // that half; mixing them gives nothing new.
        let cases = match b.info().id {
            "rustcrypto" => {
                let sig = (key.sign)(b"message", ctx.as_deref());
                let (mldsa, ec) = sig.split_first_chunk().expect("signature");
                let second = composite::join_signature(mldsa, &kit::second_form(ec));
                assert_ne!(second, sig);
                vec![Case::valid("second form", &key.pk[..], b"message", ctx.as_deref(), &second)]
            }
            _ => kit::recombined(&key, b"message", ctx.as_deref()),
        };
        for case in &cases {
            r.check(&libs.verifiers(), case);
        }
    }
    r.failures.assert_none("recombined signatures");
}
