//! Wycheproof vectors (C2SP/wycheproof, pinned; see testdata/wycheproof/PROVENANCE.md).
//!
//! - `mldsa_87_verify_test`: 241 (public key, message, context, signature) cases, 71 valid and
//!   170 invalid, many of them edge cases of the verification algorithm.
//! - `mldsa_87_sign_seed_test`: 96 cases giving the seed ξ, the public key and the
//!   deterministic signature: key generation and signing known answers.
//! - `ecdsa_secp384r1_sha384_test`: 504 (public key, message, DER signature) cases, 194 valid and
//!   310 invalid: the P-384 half of a composite key.
//!
//! Rules for the verify runs ([`run_verify`] and [`run_verify_p384`]):
//! - an invalid case accepted by any verifier is a failure, always;
//! - a valid case rejected is a failure unless the (verifier, tcId) pair is on the explicit
//!   allowlist given by the caller, with a reason; allowlist entries may only name valid cases
//!   (tc 241, a forgery, can never be named), and an entry that no longer matches is a failure;
//! - `Unsupported` (a context the API cannot express) is counted, not judged;
//! - every case must get the same decision from every verifier that judged it.

use std::collections::BTreeMap;
use std::io::Read;

use serde::Deserialize;
use sha2::{Digest, Sha256};

use super::{Failures, short_hex};
use crate::mldsa87::{
    CtxSupport, Rnd, SeedSigner, SignError, Verdict, Verifier, public_key_caught, sign_caught, verify_caught,
};
use crate::{PK_LEN, SEED_LEN, SIG_LEN, p384};

const VERIFY_GZ: &[u8] = include_bytes!("../../testdata/wycheproof/mldsa_87_verify_test.json.gz");
const VERIFY_SHA256: &str = "54adffe10f6dad7941ffd97f77ad4e5c85cb3a54d44cf5ce1c95cb1757b9ba14";
const VERIFY_TESTS: usize = 241;

const SIGN_SEED_GZ: &[u8] = include_bytes!("../../testdata/wycheproof/mldsa_87_sign_seed_test.json.gz");
const SIGN_SEED_SHA256: &str = "6e801c2916fee64e71cd845928513726cdbfe688ef41be4544e472e4d8742c8e";
const SIGN_SEED_TESTS: usize = 96;

const P384_GZ: &[u8] = include_bytes!("../../testdata/wycheproof/ecdsa_secp384r1_sha384_test.json.gz");
const P384_SHA256: &str = "8a5b3ae1760975143414811f13588c24d951d9d8c904195087ba327591dfe9cc";
const P384_TESTS: usize = 504;

/// tcId of the "missing reduction" forgery (eprint 2026/1032). Never allowlistable.
pub const FORGERY_TC: u32 = 241;

fn gunzip_checked(gz: &[u8], expected_sha256: &str, name: &str) -> Vec<u8> {
    let mut json = Vec::new();
    flate2::read::GzDecoder::new(gz).read_to_end(&mut json).unwrap_or_else(|e| panic!("{name}: gunzip: {e}"));
    let got = hex::encode(Sha256::digest(&json));
    assert_eq!(
        got, expected_sha256,
        "{name}: SHA-256 of the vendored vectors changed (see testdata/wycheproof/PROVENANCE.md)"
    );
    json
}

fn unhex(s: &str, what: &str, tc: u32) -> Vec<u8> {
    hex::decode(s).unwrap_or_else(|e| panic!("tc {tc}: {what} is not hex: {e}"))
}

fn expected_valid(result: &str, tc: u32) -> bool {
    match result {
        "valid" => true,
        "invalid" => false,
        other => panic!("tc {tc}: unexpected result {other:?} (this harness knows valid/invalid)"),
    }
}

#[derive(Deserialize)]
struct WFile<G> {
    algorithm: String,
    #[serde(rename = "numberOfTests")]
    number_of_tests: usize,
    #[serde(rename = "testGroups")]
    test_groups: Vec<G>,
}

#[derive(Deserialize)]
struct WVerifyGroup {
    #[serde(rename = "publicKey")]
    public_key: String,
    #[serde(rename = "publicKeyDer")]
    public_key_der: Option<String>,
    tests: Vec<WVerifyTest>,
}

#[derive(Deserialize)]
struct WVerifyTest {
    #[serde(rename = "tcId")]
    tc_id: u32,
    comment: String,
    msg: String,
    ctx: Option<String>,
    sig: String,
    result: String,
    flags: Vec<String>,
}

/// One verification test.
#[derive(Clone, Debug)]
pub struct VerifyCase {
    pub tc_id: u32,
    pub comment: String,
    pub pk: Vec<u8>,
    /// SubjectPublicKeyInfo DER of `pk`, when the vector gives it.
    pub pk_der: Option<Vec<u8>>,
    pub msg: Vec<u8>,
    /// `None` when the vector has no context field.
    pub ctx: Option<Vec<u8>>,
    pub sig: Vec<u8>,
    pub valid: bool,
    pub flags: Vec<String>,
}

pub fn verify_cases() -> Vec<VerifyCase> {
    let json = gunzip_checked(VERIFY_GZ, VERIFY_SHA256, "mldsa_87_verify_test");
    let file: WFile<WVerifyGroup> = serde_json::from_slice(&json).expect("mldsa_87_verify_test: JSON");
    assert_eq!(file.algorithm, "ML-DSA-87");
    let mut cases = Vec::new();
    for g in file.test_groups {
        for t in g.tests {
            let pk = unhex(&g.public_key, "publicKey", t.tc_id);
            let pk_der = g.public_key_der.as_deref().map(|d| unhex(d, "publicKeyDer", t.tc_id));
            cases.push(VerifyCase {
                pk_der,
                tc_id: t.tc_id,
                comment: t.comment,
                msg: unhex(&t.msg, "msg", t.tc_id),
                ctx: t.ctx.as_deref().map(|c| unhex(c, "ctx", t.tc_id)),
                sig: unhex(&t.sig, "sig", t.tc_id),
                valid: expected_valid(&t.result, t.tc_id),
                flags: t.flags,
                pk,
            });
        }
    }
    assert_eq!(cases.len(), file.number_of_tests);
    assert_eq!(cases.len(), VERIFY_TESTS);
    cases
}

#[derive(Deserialize)]
struct WSignGroup {
    #[serde(rename = "privateSeed")]
    private_seed: String,
    /// `null` for the groups whose seed has the wrong length (no key exists).
    #[serde(rename = "publicKey")]
    public_key: Option<String>,
    tests: Vec<WSignTest>,
}

#[derive(Deserialize)]
struct WSignTest {
    #[serde(rename = "tcId")]
    tc_id: u32,
    comment: String,
    msg: Option<String>,
    mu: Option<String>,
    ctx: Option<String>,
    rnd: Option<String>,
    sig: String,
    result: String,
    flags: Vec<String>,
}

/// One signing test: seed ξ, expected public key and expected signature.
#[derive(Clone, Debug)]
pub struct SignCase {
    pub tc_id: u32,
    pub comment: String,
    /// ξ as given; not always 32 bytes (some cases test wrong lengths).
    pub seed: Vec<u8>,
    /// Empty when the seed has the wrong length.
    pub pk: Vec<u8>,
    /// Absent for external-μ cases.
    pub msg: Option<Vec<u8>>,
    pub mu: Option<Vec<u8>>,
    pub ctx: Option<Vec<u8>>,
    /// Present for the randomized case; otherwise the signature is deterministic (rnd = 0).
    pub rnd: Option<[u8; 32]>,
    pub sig: Vec<u8>,
    pub valid: bool,
    pub flags: Vec<String>,
}

pub fn sign_cases() -> Vec<SignCase> {
    let json = gunzip_checked(SIGN_SEED_GZ, SIGN_SEED_SHA256, "mldsa_87_sign_seed_test");
    let file: WFile<WSignGroup> = serde_json::from_slice(&json).expect("mldsa_87_sign_seed_test: JSON");
    assert_eq!(file.algorithm, "ML-DSA-87");
    let mut cases = Vec::new();
    for g in file.test_groups {
        for t in g.tests {
            let rnd = t.rnd.as_deref().map(|r| {
                unhex(r, "rnd", t.tc_id).try_into().unwrap_or_else(|_| panic!("tc {}: rnd is not 32 bytes", t.tc_id))
            });
            cases.push(SignCase {
                tc_id: t.tc_id,
                comment: t.comment,
                seed: unhex(&g.private_seed, "privateSeed", t.tc_id),
                pk: g.public_key.as_deref().map(|p| unhex(p, "publicKey", t.tc_id)).unwrap_or_default(),
                msg: t.msg.as_deref().map(|m| unhex(m, "msg", t.tc_id)),
                mu: t.mu.as_deref().map(|m| unhex(m, "mu", t.tc_id)),
                ctx: t.ctx.as_deref().map(|c| unhex(c, "ctx", t.tc_id)),
                sig: unhex(&t.sig, "sig", t.tc_id),
                valid: expected_valid(&t.result, t.tc_id),
                flags: t.flags,
                rnd,
            });
        }
    }
    assert_eq!(cases.len(), file.number_of_tests);
    assert_eq!(cases.len(), SIGN_SEED_TESTS);
    cases
}

#[derive(Deserialize)]
struct WP384Group {
    #[serde(rename = "publicKey")]
    public_key: WP384Key,
    #[serde(rename = "publicKeyDer")]
    public_key_der: String,
    sha: String,
    tests: Vec<WP384Test>,
}

#[derive(Deserialize)]
struct WP384Key {
    curve: String,
    uncompressed: String,
}

#[derive(Deserialize)]
struct WP384Test {
    #[serde(rename = "tcId")]
    tc_id: u32,
    comment: String,
    msg: String,
    sig: String,
    result: String,
    flags: Vec<String>,
}

/// One ECDSA P-384 verification test (SHA-384, DER signature).
#[derive(Clone, Debug)]
pub struct P384Case {
    pub tc_id: u32,
    pub comment: String,
    /// The uncompressed point.
    pub pk: Vec<u8>,
    /// SubjectPublicKeyInfo DER of `pk`.
    pub pk_der: Vec<u8>,
    pub msg: Vec<u8>,
    pub sig: Vec<u8>,
    pub valid: bool,
    pub flags: Vec<String>,
}

pub fn p384_cases() -> Vec<P384Case> {
    let json = gunzip_checked(P384_GZ, P384_SHA256, "ecdsa_secp384r1_sha384_test");
    let file: WFile<WP384Group> = serde_json::from_slice(&json).expect("ecdsa_secp384r1_sha384_test: JSON");
    assert_eq!(file.algorithm, "ECDSA");
    let mut cases = Vec::new();
    for g in file.test_groups {
        assert_eq!((g.public_key.curve.as_str(), g.sha.as_str()), ("secp384r1", "SHA-384"));
        for t in g.tests {
            cases.push(P384Case {
                tc_id: t.tc_id,
                comment: t.comment,
                pk: unhex(&g.public_key.uncompressed, "publicKey", t.tc_id),
                pk_der: unhex(&g.public_key_der, "publicKeyDer", t.tc_id),
                msg: unhex(&t.msg, "msg", t.tc_id),
                sig: unhex(&t.sig, "sig", t.tc_id),
                valid: expected_valid(&t.result, t.tc_id),
                flags: t.flags,
            });
        }
    }
    assert_eq!(cases.len(), file.number_of_tests);
    assert_eq!(cases.len(), P384_TESTS);
    cases
}

/// Excuses one verifier rejecting one *valid* case, with the reason written down.
#[derive(Clone, Copy, Debug)]
pub struct Allow {
    pub verifier: &'static str,
    pub tc_id: u32,
    pub reason: &'static str,
}

/// Per-verifier counts.
#[derive(Clone, Debug, Default)]
pub struct Tally {
    pub accepted_valid: usize,
    pub rejected_invalid: usize,
    pub unsupported: usize,
    pub allowlisted: usize,
    pub wrong: usize,
}

#[derive(Debug, Default)]
pub struct VerifyReport {
    /// The algorithm.
    pub what: &'static str,
    pub cases: usize,
    pub verdicts: usize,
    pub per_verifier: BTreeMap<String, Tally>,
    /// (verifier, tcId, reason) actually used.
    pub allowlisted: Vec<(String, u32, String)>,
    pub failures: Failures,
}

impl VerifyReport {
    pub fn summary(&self) -> String {
        let mut s = format!("Wycheproof verify, {}: {} cases, {} verdicts\n", self.what, self.cases, self.verdicts);
        for (id, t) in &self.per_verifier {
            s.push_str(&format!(
                "  {id:<11} valid accepted {:>3}  invalid rejected {:>3}  unsupported {:>2}  allowlisted {:>2}  wrong {:>2}\n",
                t.accepted_valid, t.rejected_invalid, t.unsupported, t.allowlisted, t.wrong
            ));
        }
        for (v, tc, why) in &self.allowlisted {
            s.push_str(&format!("  allowlisted: {v} tc {tc}: {why}\n"));
        }
        s
    }
}

/// Runs every ML-DSA-87 verify case through every verifier. See the module docs for the rules.
pub fn run_verify(verifiers: &[&dyn Verifier], allow: &[Allow]) -> VerifyReport {
    let cases = verify_cases();
    assert!(cases.iter().any(|c| c.tc_id == FORGERY_TC && !c.valid), "tc {FORGERY_TC} is the forgery");
    let judged = cases.iter().map(|c| Judged {
        tc_id: c.tc_id,
        comment: &c.comment,
        flags: &c.flags,
        valid: c.valid,
        verdicts: verifiers
            .iter()
            .map(|v| {
                let ctx = c.ctx.as_deref();
                (v.info().id, verify_caught(*v, &c.pk, &c.msg, ctx, &c.sig), v.ctx_support().allows(ctx))
            })
            .collect(),
    });
    report("ML-DSA-87", judged, allow)
}

/// Runs every ECDSA P-384 case through every verifier. See the module docs for the rules.
pub fn run_verify_p384(verifiers: &[&dyn p384::Verifier], allow: &[Allow]) -> VerifyReport {
    let cases = p384_cases();
    let judged = cases.iter().map(|c| Judged {
        tc_id: c.tc_id,
        comment: &c.comment,
        flags: &c.flags,
        valid: c.valid,
        verdicts: verifiers
            .iter()
            .map(|v| (v.info().id, p384::verify_caught(*v, &c.pk, &c.msg, &c.sig), true))
            .collect(),
    });
    report("ECDSA P-384", judged, allow)
}

/// One case with the verdict of every verifier.
struct Judged<'a> {
    tc_id: u32,
    comment: &'a str,
    flags: &'a [String],
    valid: bool,
    /// (verifier, verdict, whether its API can express the case).
    verdicts: Vec<(&'static str, Verdict, bool)>,
}

/// Applies the rules in the module docs.
fn report<'a>(what: &'static str, cases: impl Iterator<Item = Judged<'a>>, allow: &[Allow]) -> VerifyReport {
    let cases: Vec<Judged> = cases.collect();
    let mut report = VerifyReport { what, cases: cases.len(), ..Default::default() };
    for a in allow {
        let case = cases.iter().find(|c| c.tc_id == a.tc_id);
        match case {
            None => report.failures.push(format!("allowlist names unknown tc {}", a.tc_id)),
            Some(c) if !c.valid => report
                .failures
                .push(format!("allowlist names tc {} ({}): only valid cases can be allowlisted", a.tc_id, c.comment)),
            Some(_) => {}
        }
    }
    let mut used = vec![false; allow.len()];
    for case in &cases {
        let mut decisions: Vec<(&str, bool)> = Vec::new();
        for (id, verdict, expressible) in &case.verdicts {
            let id = *id;
            let tally = report.per_verifier.entry(id.to_owned()).or_default();
            report.verdicts += 1;
            let tag = format!("tc {} ({}) {id}", case.tc_id, case.comment);
            match (verdict, case.valid) {
                (Verdict::Panic(p), _) => {
                    tally.wrong += 1;
                    report.failures.push(format!("{tag}: PANIC {p}"));
                }
                (Verdict::Unsupported(why), _) => {
                    if *expressible {
                        tally.wrong += 1;
                        report.failures.push(format!("{tag}: unsupported although expressible: {why}"));
                    } else {
                        tally.unsupported += 1;
                    }
                }
                (Verdict::Accept, true) => {
                    tally.accepted_valid += 1;
                    decisions.push((id, true));
                }
                (Verdict::Reject(_), false) => {
                    tally.rejected_invalid += 1;
                    decisions.push((id, false));
                }
                (Verdict::Accept, false) => {
                    tally.wrong += 1;
                    decisions.push((id, true));
                    report.failures.push(format!("{tag}: ACCEPTED AN INVALID SIGNATURE ({:?})", case.flags));
                }
                (Verdict::Reject(why), true) => {
                    if let Some(i) = allow.iter().position(|a| a.verifier == id && a.tc_id == case.tc_id) {
                        used[i] = true;
                        tally.allowlisted += 1;
                        report.allowlisted.push((id.to_owned(), case.tc_id, allow[i].reason.to_owned()));
                    } else {
                        tally.wrong += 1;
                        decisions.push((id, false));
                        report.failures.push(format!("{tag}: rejected a valid signature: {why}"));
                    }
                }
            }
        }
        if let Some((_, first)) = decisions.first()
            && decisions.iter().any(|(_, d)| d != first)
        {
            let who: Vec<String> =
                decisions.iter().map(|(id, d)| format!("{id}={}", if *d { "accept" } else { "reject" })).collect();
            report.failures.push(format!(
                "tc {} ({}): verifiers disagree: {}",
                case.tc_id,
                case.comment,
                who.join(" ")
            ));
        }
    }
    for (a, used) in allow.iter().zip(used) {
        if !used {
            report.failures.push(format!(
                "stale allowlist entry ({}, tc {}): the verifier no longer rejects it, remove the entry",
                a.verifier, a.tc_id
            ));
        }
    }
    report
}

#[derive(Debug, Default)]
pub struct SignReport {
    pub keygen_checked: usize,
    pub deterministic_checked: usize,
    pub explicit_checked: usize,
    pub invalid_checked: usize,
    pub kat_verifications: usize,
    /// What could not be run, and why (counted, not failed).
    pub skipped: BTreeMap<String, usize>,
    pub failures: Failures,
}

impl SignReport {
    pub fn summary(&self) -> String {
        let mut s = format!(
            "Wycheproof sign_seed: {} key generations, {} deterministic and {} explicit-rnd signatures matched byte for byte, {} invalid inputs refused, {} verifications of the expected signatures\n",
            self.keygen_checked,
            self.deterministic_checked,
            self.explicit_checked,
            self.invalid_checked,
            self.kat_verifications
        );
        for (why, n) in &self.skipped {
            s.push_str(&format!("  skipped {n}: {why}\n"));
        }
        s
    }

    fn skip(&mut self, why: &str) {
        *self.skipped.entry(why.to_owned()).or_default() += 1;
    }
}

/// Key generation and signing known answers, for every signer that can express the case, and
/// verification of every expected signature by every verifier.
pub fn run_sign_seed(signers: &[&dyn SeedSigner], verifiers: &[&dyn Verifier]) -> SignReport {
    let mut report = SignReport::default();
    let cases = sign_cases();
    let mut keygen_done: Vec<Vec<u8>> = Vec::new();
    for case in &cases {
        let tag = format!("tc {} ({})", case.tc_id, case.comment);
        let Ok(seed) = <[u8; SEED_LEN]>::try_from(case.seed.as_slice()) else {
            // The interface takes [u8; 32]: a wrong-length seed cannot even be passed.
            assert!(!case.valid, "{tag}: valid case with a {}-byte seed", case.seed.len());
            report.skip("seed of the wrong length (not expressible: the API takes [u8; 32])");
            continue;
        };
        if !keygen_done.contains(&case.seed) {
            keygen_done.push(case.seed.clone());
            for s in signers {
                report.keygen_checked += 1;
                match public_key_caught(*s, &seed) {
                    Ok(pk) if pk.as_slice() == case.pk.as_slice() => {}
                    Ok(pk) => report.failures.push(format!(
                        "{tag} {}: public key {} != expected {}",
                        s.info().id,
                        short_hex(pk.as_slice()),
                        short_hex(&case.pk)
                    )),
                    Err(e) => report.failures.push(format!("{tag} {}: keygen failed: {e}", s.info().id)),
                }
            }
        }
        let Some(msg) = &case.msg else {
            report.skip("external μ (signing from μ is not in the common interface)");
            continue;
        };
        let rnd = match case.rnd {
            Some(r) => Rnd::Explicit(r),
            None => Rnd::Deterministic,
        };
        for s in signers {
            let id = s.info().id;
            let caps = s.caps();
            if !caps.supports(rnd) {
                report.skip(&format!("{id}: no {} signing", rnd_name(rnd)));
                continue;
            }
            if !caps.ctx.allows(case.ctx.as_deref()) {
                report.skip(&format!("{id}: non-empty context"));
                continue;
            }
            match (sign_caught(*s, &seed, msg, case.ctx.as_deref(), rnd), case.valid) {
                (Ok(sig), true) if sig.as_slice() == case.sig.as_slice() => match rnd {
                    Rnd::Explicit(_) => report.explicit_checked += 1,
                    _ => report.deterministic_checked += 1,
                },
                (Ok(sig), true) => report.failures.push(format!(
                    "{tag} {id}: {} signature differs from the expected one ({} vs {})",
                    rnd_name(rnd),
                    short_hex(sig.as_slice()),
                    short_hex(&case.sig)
                )),
                (Err(e), true) => report.failures.push(format!("{tag} {id}: signing failed: {e}")),
                (Ok(_), false) => {
                    report.failures.push(format!("{tag} {id}: signed although the case is invalid ({:?})", case.flags))
                }
                (Err(SignError::Panic(p)), false) => {
                    report.failures.push(format!("{tag} {id}: PANIC on invalid input: {p}"))
                }
                (Err(_), false) => report.invalid_checked += 1,
            }
        }
        if case.valid {
            for v in verifiers {
                if !v.ctx_support().allows(case.ctx.as_deref()) {
                    report.skip(&format!("{}: verify with non-empty context", v.info().id));
                    continue;
                }
                report.kat_verifications += 1;
                let verdict = verify_caught(*v, &case.pk, msg, case.ctx.as_deref(), &case.sig);
                if !verdict.is_accept() {
                    report.failures.push(format!(
                        "{tag} {}: expected signature not accepted: {} {}",
                        v.info().id,
                        verdict.label(),
                        verdict.reason()
                    ));
                }
            }
        }
    }
    report
}

fn rnd_name(rnd: Rnd) -> &'static str {
    match rnd {
        Rnd::Deterministic => "deterministic",
        Rnd::Explicit(_) => "explicit-rnd",
        Rnd::Hedged => "hedged",
    }
}

/// Sanity checks on the vendored files themselves, independent of any implementation.
pub fn inventory() -> String {
    let v = verify_cases();
    let s = sign_cases();
    let p = p384_cases();
    let valid = v.iter().filter(|c| c.valid).count();
    let with_ctx = v.iter().filter(|c| c.ctx.is_some()).count();
    let pk_ok = v.iter().filter(|c| c.pk.len() == PK_LEN).count();
    let sig_ok = v.iter().filter(|c| c.sig.len() == SIG_LEN).count();
    let ctx_full = CtxSupport::Full.allows(None);
    format!(
        "verify: {} cases ({valid} valid, {with_ctx} with a context field, {pk_ok} with a {PK_LEN}-byte key, {sig_ok} with a {SIG_LEN}-byte signature); sign_seed: {} cases; full ctx support sanity: {ctx_full}; ECDSA P-384: {} cases ({} valid)",
        v.len(),
        s.len(),
        p.len(),
        p.iter().filter(|c| c.valid).count()
    )
}
