//! Composite keys and signatures (RFC 10073): the RFC's own vector, the matrix of signers and
//! verifiers, and inputs that must be rejected. `pqse` adds CryptoKit, OpenSSL and Secure Enclave
//! keys to the same runs.
//!
//! No library here knows composite signatures, so every check goes half by half: all ML-DSA-87
//! verifiers judge one half, all P-384 verifiers the other. A [`Case`] says which of its halves
//! must verify, and [`Report::check`] holds every verifier to exactly that: a test input that is
//! wrong in one half must still be right in the other, or the test would not show what it claims.

use std::collections::BTreeMap;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use rand::RngExt;
use serde::Deserialize;
use sha2::{Digest, Sha256, Sha512};

use super::{ChaCha20Rng, Failures, context_for, random_array, random_bytes, random_len};
use crate::common::Verdict;
use crate::composite::{self, Half, LABEL, PK_LEN, Parts, SIG_MAX, SecretKey, combine, join_signature};
use crate::{CTX_MAX, SIG_LEN, mldsa87, p384};

/// The verifiers of each half.
pub struct Verifiers<'a> {
    pub mldsa: Vec<&'a dyn mldsa87::Verifier>,
    pub p384: Vec<&'a dyn p384::Verifier>,
}

/// A composite input, and which of its halves must verify.
#[derive(Clone, Debug)]
pub struct Case {
    pub name: String,
    pub pk: Vec<u8>,
    pub msg: Vec<u8>,
    pub ctx: Option<Vec<u8>>,
    pub sig: Vec<u8>,
    pub mldsa_ok: bool,
    pub p384_ok: bool,
}

impl Case {
    /// An input that must be accepted.
    pub fn valid(name: impl Into<String>, pk: &[u8], msg: &[u8], ctx: Option<&[u8]>, sig: &[u8]) -> Self {
        Case {
            name: name.into(),
            pk: pk.to_vec(),
            msg: msg.to_vec(),
            ctx: ctx.map(<[u8]>::to_vec),
            sig: sig.to_vec(),
            mldsa_ok: true,
            p384_ok: true,
        }
    }
}

/// Counts of one run.
#[derive(Debug, Default)]
pub struct Report {
    pub signatures: usize,
    pub cases: usize,
    /// Verdicts on halves, as expected.
    pub accepted: usize,
    pub rejected: usize,
    /// What an API cannot express → how often.
    pub unsupported: BTreeMap<String, usize>,
    pub failures: Failures,
}

impl Report {
    /// Gives each half of `case` to every verifier of that half. Every one must say what the
    /// case says, and no pair of them may accept the whole unless both halves are right.
    pub fn check(&mut self, v: &Verifiers, case: &Case) {
        let (pk, msg, ctx, sig) = (&case.pk[..], &case.msg[..], case.ctx.as_deref(), &case.sig[..]);
        let parts = Parts::new(pk, msg, ctx, sig);
        // (verifier, verdict, whether its API can express the half)
        let mldsa: Vec<(&str, Verdict, bool)> = v
            .mldsa
            .iter()
            .map(|v| (v.info().id, parts.verify_mldsa(*v), v.ctx_support().allows(Some(&LABEL[..]))))
            .collect();
        let p384: Vec<(&str, Verdict, bool)> =
            v.p384.iter().map(|v| (v.info().id, parts.verify_p384(*v), true)).collect();

        for (half, expected, verdicts) in [(Half::MlDsa87, case.mldsa_ok, &mldsa), (Half::P384, case.p384_ok, &p384)] {
            for (id, verdict, expressible) in verdicts {
                match verdict {
                    Verdict::Accept if expected => self.accepted += 1,
                    Verdict::Reject(_) if !expected => self.rejected += 1,
                    Verdict::Unsupported(_) if !expressible => {
                        *self.unsupported.entry(format!("{id}: no context string, so no {half} half")).or_default() += 1
                    }
                    other => self.failures.push(format!(
                        "\"{}\": {half} half, {id}: {} {} (expected {})",
                        case.name,
                        other.label(),
                        other.reason(),
                        if expected { "ACCEPT" } else { "REJECT" }
                    )),
                }
            }
        }

        let valid = case.mldsa_ok && case.p384_ok;
        for (a, x, _) in &mldsa {
            for (b, y, _) in &p384 {
                if combine(x.clone(), y.clone()).is_accept() && !valid {
                    self.failures.push(format!("\"{}\": {a} and {b} together ACCEPTED the signature", case.name));
                }
            }
        }
        // `composite::verify` says the same, reason included, with another pair for every case.
        if !mldsa.is_empty() && !p384.is_empty() {
            let (i, j) = (self.cases % mldsa.len(), self.cases % p384.len());
            let whole = composite::verify(v.mldsa[i], v.p384[j], pk, msg, ctx, sig);
            let expected = combine(mldsa[i].1.clone(), p384[j].1.clone());
            if whole != expected {
                self.failures.push(format!(
                    "\"{}\": verify() with {} and {}: {whole:?}, expected {expected:?}",
                    case.name, mldsa[i].0, p384[j].0
                ));
            }
        }
        self.cases += 1;
    }

    pub fn summary(&self) -> String {
        let mut s = format!(
            "composite: {} signatures, {} inputs; halves accepted {}, rejected {}, all as expected unless listed below\n",
            self.signatures, self.cases, self.accepted, self.rejected
        );
        for (what, n) in &self.unsupported {
            s.push_str(&format!("  not judged {n}: {what}\n"));
        }
        s
    }
}

/// A random software key. (48 random bytes are a P-384 private key, except with negligible
/// probability.)
pub fn random_key(rng: &mut ChaCha20Rng) -> SecretKey {
    SecretKey { mldsa_seed: random_array(rng), p384: random_array(rng) }
}

/// Every pair of signers signs; every verifier checks its half of every signature. The same
/// private key must give the same public key with every pair. Messages and contexts as in
/// [`matrix::cross_verify`](super::matrix::cross_verify).
pub fn cross_verify(
    mldsa: &[&dyn mldsa87::SeedSigner],
    p384: &[&dyn p384::Signer],
    v: &Verifiers,
    cases: usize,
    max_len: usize,
    rng: &mut ChaCha20Rng,
) -> Report {
    let mut r = Report::default();
    for i in 0..cases {
        let sk = random_key(rng);
        let len = if i == 0 { 0 } else { random_len(rng, max_len) };
        let msg = random_bytes(rng, len);
        let ctx = context_for(i, rng);
        let mut first_pk: Option<Box<[u8; PK_LEN]>> = None;
        for a in mldsa {
            if !a.caps().ctx.allows(Some(&LABEL[..])) {
                *r.unsupported.entry(format!("{}: cannot sign with a context string", a.info().id)).or_default() += 1;
                continue;
            }
            for b in p384 {
                let name = format!("case #{i}, signed by {} and {}", a.info().id, b.info().id);
                let made = sk.public_key(*a, *b).and_then(|pk| Ok((pk, sk.sign(*a, *b, &msg, ctx.as_deref())?)));
                let (pk, sig) = match made {
                    Ok(m) => m,
                    Err(e) => {
                        r.failures.push(format!("{name}: {e}"));
                        continue;
                    }
                };
                r.signatures += 1;
                if first_pk.get_or_insert_with(|| pk.clone()) != &pk {
                    r.failures.push(format!("{name}: the public key differs from the other signers'"));
                }
                if sig.len() > SIG_MAX {
                    r.failures.push(format!("{name}: the signature is {} bytes, more than {SIG_MAX}", sig.len()));
                }
                r.check(v, &Case::valid(name, &pk[..], &msg, ctx.as_deref(), &sig));
            }
        }
    }
    r
}

type SignFn<'a> = Box<dyn Fn(&[u8], Option<&[u8]>) -> Vec<u8> + 'a>;

/// A composite key that signs: a software key with the implementations to use, or a key in the
/// Secure Enclave.
pub struct Key<'a> {
    pub pk: Box<[u8; PK_LEN]>,
    /// Signs (message, context).
    pub sign: SignFn<'a>,
}

impl<'a> Key<'a> {
    pub fn software(sk: SecretKey, mldsa: &'a dyn mldsa87::SeedSigner, p384: &'a dyn p384::Signer) -> Self {
        let pk = sk.public_key(mldsa, p384).expect("public key");
        Key { pk, sign: Box::new(move |msg, ctx| sk.sign(mldsa, p384, msg, ctx).expect("sign")) }
    }
}

fn flip(bytes: &[u8], bit: usize) -> Vec<u8> {
    let mut v = bytes.to_vec();
    v[bit / 8] ^= 1 << (bit % 8);
    v
}

/// Inputs that must be rejected, made from a valid signature of `msg` with `ctx` by `key`: a
/// half that is missing, changed or taken from another signature, and a changed message, context
/// or public key. `flips` random bits are flipped in each half, plus the first and the last one.
/// `other` is another key.
pub fn rejected(
    key: &Key,
    other: &Key,
    msg: &[u8],
    ctx: Option<&[u8]>,
    flips: usize,
    rng: &mut ChaCha20Rng,
) -> Vec<Case> {
    let sig = (key.sign)(msg, ctx);
    let (mldsa, ec) = sig.split_at(SIG_LEN);
    let (mldsa_pk, ec_pk) = key.pk.split_at(crate::PK_LEN);
    let (other_mldsa_pk, other_ec_pk) = other.pk.split_at(crate::PK_LEN);
    let valid = Case::valid("", &key.pk[..], msg, ctx, &sig);
    let mut out = Vec::new();

    // The signature: (what, signature, does the ML-DSA-87 half verify, does the P-384 half).
    let mut signatures: Vec<(String, Vec<u8>, bool, bool)> = vec![
        ("no P-384 half".into(), mldsa.to_vec(), true, false),
        ("no ML-DSA-87 half".into(), ec.to_vec(), false, false),
        ("empty signature".into(), Vec::new(), false, false),
        ("the halves in the wrong order".into(), [ec, mldsa].concat(), false, false),
        ("signature truncated by 1".into(), sig[..sig.len() - 1].to_vec(), true, false),
        ("signature extended by 1".into(), [&sig[..], &[0]].concat(), true, false),
        ("the P-384 half twice".into(), [&sig[..], ec].concat(), true, false),
        ("ML-DSA-87 half all zero".into(), [&[0; SIG_LEN][..], ec].concat(), false, true),
        ("P-384 half all zero".into(), [mldsa, &vec![0; ec.len()][..]].concat(), true, false),
    ];
    for (half, range, mldsa_ok, p384_ok) in
        [("ML-DSA-87", 0..SIG_LEN * 8, false, true), ("P-384", SIG_LEN * 8..sig.len() * 8, true, false)]
    {
        let mut bits = vec![range.start, range.end - 1];
        bits.extend((0..flips).map(|_| rng.random_range(range.clone())));
        for bit in bits {
            signatures.push((format!("{half} half: flip bit {bit}"), flip(&sig, bit), mldsa_ok, p384_ok));
        }
    }
    // Halves of signatures that are valid for something else.
    let other_msg = [msg, b"!"].concat();
    let other_ctx = [ctx.unwrap_or(&[]), b"!"].concat();
    let other_ctx = if other_ctx.len() > CTX_MAX { &other_ctx[2..] } else { &other_ctx[..] };
    for (what, foreign) in [
        ("another message", (key.sign)(&other_msg, ctx)),
        ("another context", (key.sign)(msg, Some(other_ctx))),
        ("another key", (other.sign)(msg, ctx)),
    ] {
        let (foreign_mldsa, foreign_ec) = foreign.split_at(SIG_LEN);
        signatures.push((format!("ML-DSA-87 half of {what}"), [foreign_mldsa, ec].concat(), false, true));
        signatures.push((format!("P-384 half of {what}"), [mldsa, foreign_ec].concat(), true, false));
        signatures.push((format!("signature of {what}"), foreign.clone(), false, false));
    }
    for (name, sig, mldsa_ok, p384_ok) in signatures {
        out.push(Case { name, sig, mldsa_ok, p384_ok, ..valid.clone() });
    }

    // The message and the context: both halves cover them.
    let changed = |name: &str, msg: Vec<u8>, ctx: Option<Vec<u8>>| Case {
        name: name.into(),
        msg,
        ctx,
        mldsa_ok: false,
        p384_ok: false,
        ..valid.clone()
    };
    let same_ctx = valid.ctx.clone();
    out.push(changed("message extended by 1", [msg, &[0]].concat(), same_ctx.clone()));
    out.push(changed("message replaced by its SHA-512", Sha512::digest(msg).to_vec(), same_ctx.clone()));
    if !msg.is_empty() {
        out.push(changed("message: flip a bit", flip(msg, rng.random_range(0..msg.len() * 8)), same_ctx));
    }
    match ctx {
        Some(c) if !c.is_empty() => {
            out.push(changed("context: flip a bit", msg.to_vec(), Some(flip(c, rng.random_range(0..c.len() * 8)))));
            out.push(changed("context dropped", msg.to_vec(), None));
            // Where the context ends and the message begins is fixed.
            let (last, rest) = c.split_last().expect("not empty");
            out.push(changed("last context byte moved to the message", [&[*last], msg].concat(), Some(rest.to_vec())));
        }
        _ => out.push(changed("context added", msg.to_vec(), Some(vec![0]))),
    }
    out.push(changed("256-byte context", msg.to_vec(), Some(vec![0x5a; CTX_MAX + 1])));

    // The public key.
    let compressed = [&[2 + (ec_pk[96] & 1)], &ec_pk[1..49]].concat();
    let hybrid = [&[6 + (ec_pk[96] & 1)], &ec_pk[1..]].concat();
    for (name, pk, mldsa_ok, p384_ok) in [
        ("ML-DSA-87 key: flip a bit", flip(&key.pk[..], rng.random_range(0..crate::PK_LEN * 8)), false, true),
        ("P-384 key: flip the last bit", flip(&key.pk[..], PK_LEN * 8 - 8), true, false),
        ("P-384 key compressed", [mldsa_pk, &compressed].concat(), true, false),
        ("P-384 key in hybrid form", [mldsa_pk, &hybrid].concat(), true, false),
        ("P-384 key without its first byte", [mldsa_pk, &ec_pk[1..]].concat(), true, false),
        ("no P-384 key", mldsa_pk.to_vec(), true, false),
        ("no ML-DSA-87 key", ec_pk.to_vec(), false, false),
        ("public key extended by 1", [&key.pk[..], &[0]].concat(), true, false),
        ("another ML-DSA-87 key", [other_mldsa_pk, ec_pk].concat(), false, true),
        ("another P-384 key", [mldsa_pk, other_ec_pk].concat(), true, false),
        ("another key", other.pk.to_vec(), false, false),
    ] {
        out.push(Case { name: name.into(), pk, mldsa_ok, p384_ok, ..valid.clone() });
    }
    out
}

/// Ordinary signatures of the message, made with the private keys of the two halves, must not
/// pass as halves. Needs the private keys, so only for software keys.
pub fn ordinary_halves(
    sk: &SecretKey,
    mldsa: &dyn mldsa87::SeedSigner,
    p384: &dyn p384::Signer,
    msg: &[u8],
    ctx: Option<&[u8]>,
) -> Vec<Case> {
    let pk = sk.public_key(mldsa, p384).expect("public key");
    let sig = sk.sign(mldsa, p384, msg, ctx).expect("sign");
    let (a, b) = sig.split_at(SIG_LEN);
    let m = composite::message_representative(msg, ctx).expect("context length");
    let sign = |msg: &[u8], ctx: Option<&[u8]>| {
        mldsa.sign(&sk.mldsa_seed, msg, ctx, mldsa87::Rnd::Hedged).expect("ML-DSA-87 signature").to_vec()
    };
    let label = Some(&LABEL[..]);
    let ecdsa = p384.sign(&sk.p384, msg).expect("ECDSA signature");
    let valid = Case::valid("", &pk[..], msg, ctx, &sig);
    [
        ("ML-DSA-87 signature of the message", [&sign(msg, ctx)[..], b].concat(), false, true),
        ("ML-DSA-87 signature of the message, the label as context", [&sign(msg, label)[..], b].concat(), false, true),
        ("ML-DSA-87 signature of M' without the label", [&sign(&m, None)[..], b].concat(), false, true),
        ("ECDSA signature of the message", [a, &ecdsa].concat(), true, false),
    ]
    .into_iter()
    .map(|(name, sig, mldsa_ok, p384_ok)| Case { name: name.into(), sig, mldsa_ok, p384_ok, ..valid.clone() })
    .collect()
}

/// The halves of a valid signature, taken alone, are not ordinary signatures of the message (in
/// the RFC's terms: non-separability, section 9.2.3). Returns how many verdicts that took.
pub fn check_halves_alone(v: &Verifiers, case: &Case, f: &mut Failures) -> usize {
    let (mldsa_pk, ec_pk) = case.pk.split_at(crate::PK_LEN);
    let (mldsa, ec) = case.sig.split_at(SIG_LEN);
    let m = composite::message_representative(&case.msg, case.ctx.as_deref()).expect("context length");
    let mut judged = 0;
    for v in &v.mldsa {
        // Over M' the ML-DSA-87 half needs the label as context, so it does not pass there either.
        for (over, msg, ctx) in [("the message", &case.msg, case.ctx.as_deref()), ("M'", &m, None)] {
            match mldsa87::verify_caught(*v, mldsa_pk, msg, ctx, mldsa) {
                Verdict::Reject(_) => judged += 1,
                Verdict::Unsupported(_) if !v.ctx_support().allows(ctx) => {}
                other => f.push(format!(
                    "\"{}\": the ML-DSA-87 half alone over {over}: {} {}",
                    case.name,
                    v.info().id,
                    other.label()
                )),
            }
        }
    }
    for v in &v.p384 {
        match p384::verify_caught(*v, ec_pk, &case.msg, ec) {
            Verdict::Reject(_) => judged += 1,
            other => f.push(format!("\"{}\": the P-384 half alone: {} {}", case.name, v.info().id, other.label())),
        }
    }
    judged
}

/// The other form of an ECDSA signature, (r, n − s): anyone can compute it, and it is as valid.
pub fn second_form(der: &[u8]) -> Vec<u8> {
    let sig = ::p384::ecdsa::Signature::from_der(der).expect("DER signature");
    let (r, s) = sig.split_scalars();
    ::p384::ecdsa::Signature::from_scalars(r, -s).expect("scalars").to_der().as_bytes().to_vec()
}

/// New valid signatures made from two valid ones of the same message, without the private key.
/// Both must be accepted: composite signatures are not strongly unforgeable (RFC 10073, section
/// 9.2.2), and nothing may rely on them being so.
pub fn recombined(key: &Key, msg: &[u8], ctx: Option<&[u8]>) -> Vec<Case> {
    let (one, two) = ((key.sign)(msg, ctx), (key.sign)(msg, ctx));
    let (mldsa, ec) = one.split_first_chunk::<SIG_LEN>().expect("signature");
    let made = [
        ("the second form of the P-384 half", join_signature(mldsa, &second_form(ec))),
        ("the halves of two signatures", join_signature(mldsa, &two[SIG_LEN..])),
    ];
    made.into_iter()
        .map(|(name, sig)| {
            assert!(sig != one && sig != two, "{name}: not a new signature");
            Case::valid(name, &key.pk[..], msg, ctx, &sig)
        })
        .collect()
}

const RFC_VECTOR: &[u8] = include_bytes!("../../testdata/rfc10073/id-MLDSA87-ECDSA-P384-SHA512.json");
const RFC_VECTOR_SHA256: &str = "ea52a6726be2f9b34cf17ab50582c0366e54b93408365f36d5705af4cd1caa30";

#[derive(Deserialize)]
struct RfcFile {
    m: String,
    ctx: String,
    tests: Vec<RfcTest>,
}

#[derive(Deserialize)]
struct RfcTest {
    #[serde(rename = "tcId")]
    tc_id: String,
    pk: String,
    x5c: String,
    sk: String,
    sk_pkcs8: String,
    s: String,
    #[serde(rename = "sWithContext")]
    s_with_context: String,
}

/// The vector of `id-MLDSA87-ECDSA-P384-SHA512` in RFC 10073, Appendix E (see
/// testdata/rfc10073/PROVENANCE.md).
pub struct RfcVector {
    pub msg: Vec<u8>,
    pub ctx: Vec<u8>,
    pub pk: Vec<u8>,
    /// A self-signed certificate for `pk`, DER.
    pub certificate: Vec<u8>,
    pub sk: Vec<u8>,
    /// `sk` in a PKCS #8 structure, DER.
    pub sk_pkcs8: Vec<u8>,
    /// Signature of `msg` without a context.
    pub sig: Vec<u8>,
    /// Signature of `msg` with `ctx`.
    pub sig_with_ctx: Vec<u8>,
}

pub fn rfc_vector() -> RfcVector {
    assert_eq!(
        hex::encode(Sha256::digest(RFC_VECTOR)),
        RFC_VECTOR_SHA256,
        "the vendored RFC 10073 vector changed (see testdata/rfc10073/PROVENANCE.md)"
    );
    let file: RfcFile = serde_json::from_slice(RFC_VECTOR).expect("RFC 10073 vector: JSON");
    let [t] = &file.tests[..] else { panic!("RFC 10073 vector: {} entries, expected 1", file.tests.len()) };
    assert_eq!(t.tc_id, composite::ALGORITHM);
    let b64 = |s: &str| B64.decode(s).expect("RFC 10073 vector: base64");
    RfcVector {
        msg: b64(&file.m),
        ctx: b64(&file.ctx),
        pk: b64(&t.pk),
        certificate: b64(&t.x5c),
        sk: b64(&t.sk),
        sk_pkcs8: b64(&t.sk_pkcs8),
        sig: b64(&t.s),
        sig_with_ctx: b64(&t.s_with_context),
    }
}

/// A certificate's signed part (`tbsCertificate`), its signature algorithm (both with their DER
/// headers) and its signature. Reads the pinned vector only: panics on anything unexpected.
pub fn split_certificate(der: &[u8]) -> (&[u8], &[u8], &[u8]) {
    /// The first element of `der`: its content, the element with its header, and what follows.
    fn element(der: &[u8], tag: u8) -> (&[u8], &[u8], &[u8]) {
        assert_eq!(der[0], tag, "DER tag");
        let (len, header) = match der[1] {
            n @ 0..=0x7f => (usize::from(n), 2),
            0x82 => (usize::from(u16::from_be_bytes([der[2], der[3]])), 4),
            n => panic!("DER length form {n:#04x}"),
        };
        let (whole, rest) = der.split_at(header + len);
        (&whole[header..], whole, rest)
    }
    const SEQUENCE: u8 = 0x30;
    const BIT_STRING: u8 = 0x03;
    let (content, _, rest) = element(der, SEQUENCE);
    assert!(rest.is_empty(), "bytes after the certificate");
    let (_, tbs, rest) = element(content, SEQUENCE);
    let (_, algorithm, rest) = element(rest, SEQUENCE);
    let (bits, _, rest) = element(rest, BIT_STRING);
    assert!(rest.is_empty() && bits[0] == 0, "the signature ends the certificate and has no unused bits");
    (tbs, algorithm, &bits[1..])
}
