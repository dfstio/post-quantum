//! Mutations of a valid (public key, message, context, signature) that every verifier must
//! reject, plus the one transformation that must keep it valid (absent context ≡ empty context).
//!
//! ML-DSA-87 signature layout (sigEncode): c̃ (64 bytes) ‖ z (7 × 640 bytes) ‖ h (ω + k = 83 bytes).
//! Structural hint and ‖z‖∞ edge cases are covered by Wycheproof; here the point is that any
//! change, wherever it lands, is caught by every implementation.

use std::collections::BTreeMap;

use rand::RngExt;

use super::{ChaCha20Rng, Failures, random_bytes};
use crate::mldsa87::{Verdict, Verifier, verify_caught};
use crate::{PK_LEN, SIG_LEN};

pub const C_TILDE: std::ops::Range<usize> = 0..64;
pub const Z: std::ops::Range<usize> = 64..64 + 7 * 640;
pub const H: std::ops::Range<usize> = 64 + 7 * 640..SIG_LEN;

const _: () = assert!(H.end - H.start == 75 + 8);

/// One input to a verifier that must be rejected.
#[derive(Clone, Debug)]
pub struct Mutation {
    pub name: String,
    pub pk: Vec<u8>,
    pub msg: Vec<u8>,
    pub ctx: Option<Vec<u8>>,
    pub sig: Vec<u8>,
}

fn flip(bytes: &[u8], bit: usize) -> Vec<u8> {
    let mut v = bytes.to_vec();
    v[bit / 8] ^= 1 << (bit % 8);
    v
}

/// The mutations of one valid tuple. `other_pk` is a different valid key. `flips` random bit
/// flips are drawn in each of c̃, z and h (plus the first and last bit of each).
pub fn mutations(
    pk: &[u8],
    msg: &[u8],
    ctx: Option<&[u8]>,
    sig: &[u8],
    other_pk: &[u8],
    flips: usize,
    rng: &mut ChaCha20Rng,
) -> Vec<Mutation> {
    assert_eq!(pk.len(), PK_LEN);
    assert_eq!(sig.len(), SIG_LEN);
    let base = |name: String| Mutation {
        name,
        pk: pk.to_vec(),
        msg: msg.to_vec(),
        ctx: ctx.map(<[u8]>::to_vec),
        sig: sig.to_vec(),
    };
    let mut out = Vec::new();

    for (part, range) in [("c̃", C_TILDE), ("z", Z), ("h", H)] {
        let bits = range.start * 8..range.end * 8;
        let mut picks = vec![bits.start, bits.end - 1];
        picks.extend((0..flips).map(|_| rng.random_range(bits.clone())));
        for bit in picks {
            let mut m = base(format!("signature {part}: flip bit {bit}"));
            m.sig = flip(sig, bit);
            out.push(m);
        }
    }

    for (name, s) in [
        ("signature empty", Vec::new()),
        ("signature truncated by 1", sig[..SIG_LEN - 1].to_vec()),
        ("signature extended by 1", [sig, &[0]].concat()),
        ("signature 1 MiB", {
            let mut s = sig.to_vec();
            s.resize(1 << 20, 0);
            s
        }),
        ("signature all zero", vec![0; SIG_LEN]),
        ("signature random", random_bytes(rng, SIG_LEN)),
    ] {
        let mut m = base(name.to_owned());
        m.sig = s;
        out.push(m);
    }

    if !msg.is_empty() {
        let bit = rng.random_range(0..msg.len() * 8);
        let mut m = base(format!("message: flip bit {bit}"));
        m.msg = flip(msg, bit);
        out.push(m);
        let mut m = base("message truncated by 1".to_owned());
        m.msg.pop();
        out.push(m);
    }
    let mut m = base("message extended by 1".to_owned());
    m.msg.push(0);
    out.push(m);

    match ctx {
        Some(c) if !c.is_empty() => {
            let bit = rng.random_range(0..c.len() * 8);
            let mut m = base(format!("context: flip bit {bit}"));
            m.ctx = Some(flip(c, bit));
            out.push(m);
            let mut m = base("context dropped".to_owned());
            m.ctx = None;
            out.push(m);
        }
        _ => {
            let mut m = base("context added (1 byte)".to_owned());
            m.ctx = Some(vec![0]);
            out.push(m);
        }
    }

    for (name, bit) in [
        ("public key ρ: flip bit 0", 0),
        ("public key t1: flip a bit", 8 * 32 + rng.random_range(0..(PK_LEN - 32) * 8)),
    ] {
        let mut m = base(name.to_owned());
        m.pk = flip(pk, bit);
        out.push(m);
    }
    let mut m = base("wrong public key".to_owned());
    m.pk = other_pk.to_vec();
    out.push(m);
    let mut m = base("public key truncated by 1".to_owned());
    m.pk.pop();
    out.push(m);
    let mut m = base("public key extended by 1".to_owned());
    m.pk.push(0);
    out.push(m);
    out
}

#[derive(Debug, Default)]
pub struct NegativeReport {
    pub mutations: usize,
    pub rejections: usize,
    pub unsupported: BTreeMap<String, usize>,
    pub failures: Failures,
}

impl NegativeReport {
    pub fn summary(&self) -> String {
        let mut s = format!(
            "negative: {} mutations, {} rejections, no acceptance unless listed below\n",
            self.mutations, self.rejections
        );
        for (who, n) in &self.unsupported {
            s.push_str(&format!("  unsupported {n}: {who}\n"));
        }
        s
    }
}

/// Every verifier must reject every mutation (or report it unsupported when its API cannot
/// express the context).
pub fn check_rejected(verifiers: &[&dyn Verifier], muts: &[Mutation], report: &mut NegativeReport) {
    for m in muts {
        report.mutations += 1;
        for v in verifiers {
            let id = v.info().id;
            match verify_caught(*v, &m.pk, &m.msg, m.ctx.as_deref(), &m.sig) {
                Verdict::Reject(_) => report.rejections += 1,
                Verdict::Unsupported(_) if !v.ctx_support().allows(m.ctx.as_deref()) => {
                    *report.unsupported.entry(id.to_owned()).or_default() += 1;
                }
                other => report.failures.push(format!("{id} on \"{}\": {} {}", m.name, other.label(), other.reason())),
            }
        }
    }
}

/// FIPS 204: no context and the empty context are the same input. Every verifier must accept a
/// valid signature made with one when given the other.
pub fn check_absent_equals_empty(
    verifiers: &[&dyn Verifier],
    pk: &[u8],
    msg: &[u8],
    ctx: Option<&[u8]>,
    sig: &[u8],
    f: &mut Failures,
) {
    let swapped: Option<&[u8]> = match ctx {
        None => Some(&[]),
        Some([]) => None,
        Some(_) => return,
    };
    for v in verifiers {
        let verdict = verify_caught(*v, pk, msg, swapped, sig);
        if !verdict.is_accept() {
            f.push(format!(
                "{}: absent and empty context treated differently: {} {}",
                v.info().id,
                verdict.label(),
                verdict.reason()
            ));
        }
    }
}
