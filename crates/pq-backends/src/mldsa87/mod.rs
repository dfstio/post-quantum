//! The common interface over ML-DSA-87 implementations, and the five Rust-callable ones.

use std::panic::{AssertUnwindSafe, catch_unwind};

use crate::{CTX_MAX, PK_LEN, SIG_LEN};

mod awslc;
mod fips204;
mod lean;
mod libcrux;
mod rustcrypto;

pub use awslc::AwsLc;
pub use fips204::Fips204;
pub use lean::Lean;
pub use libcrux::Libcrux;
pub use rustcrypto::RustCrypto;

/// What an implementation is, where it comes from, and what its authors claim for it.
#[derive(Debug)]
pub struct Info {
    /// Short id, used on the command line (`--only`) and in tables.
    pub id: &'static str,
    /// Display name.
    pub name: &'static str,
    /// Package and exact version in use (pinned with `=` in the workspace manifest).
    pub version: &'static str,
    pub language: &'static str,
    /// Code origin. Two implementations with the same lineage are not independent evidence.
    pub lineage: &'static str,
    /// What upstream claims (not verified by this project), one line.
    pub assurance: &'static str,
}

/// Which context strings an implementation's API accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CtxSupport {
    /// Any context of 0..=255 bytes.
    Full,
    /// The API has no context parameter: only the empty context (FIPS 204's default).
    EmptyOnly,
}

impl CtxSupport {
    pub fn allows(self, ctx: Option<&[u8]>) -> bool {
        match self {
            CtxSupport::Full => true,
            CtxSupport::EmptyOnly => ctx.is_none_or(<[u8]>::is_empty),
        }
    }
}

/// The outcome of one verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Accept,
    /// Rejected; the reason is the library's own error where it gives one.
    Reject(String),
    /// The implementation cannot express this input (for example a non-empty context through
    /// an API without a context parameter). Neither accept nor reject.
    Unsupported(String),
    /// The implementation panicked. Always a failure.
    Panic(String),
}

impl Verdict {
    pub fn is_accept(&self) -> bool {
        matches!(self, Verdict::Accept)
    }

    pub fn is_reject(&self) -> bool {
        matches!(self, Verdict::Reject(_))
    }

    pub fn label(&self) -> &'static str {
        match self {
            Verdict::Accept => "ACCEPT",
            Verdict::Reject(_) => "REJECT",
            Verdict::Unsupported(_) => "UNSUPPORTED",
            Verdict::Panic(_) => "PANIC",
        }
    }

    pub fn reason(&self) -> &str {
        match self {
            Verdict::Accept => "",
            Verdict::Reject(r) | Verdict::Unsupported(r) | Verdict::Panic(r) => r,
        }
    }
}

/// An ML-DSA-87 verifier.
///
/// `ctx` is `None` when the caller has no context: implementations with a context-less API
/// overload use it (CryptoKit has both), the others use the empty context, which FIPS 204
/// defines as the same thing.
pub trait Verifier: Send + Sync {
    fn info(&self) -> &'static Info;
    fn ctx_support(&self) -> CtxSupport;
    fn verify(&self, pk: &[u8], msg: &[u8], ctx: Option<&[u8]>, sig: &[u8]) -> Verdict;
}

/// Signing randomness (FIPS 204 Algorithm 2, `rnd`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rnd {
    /// rnd = 0³², the deterministic variant. Same (key, message, context) → same signature.
    Deterministic,
    /// Caller-chosen rnd: lets independent implementations be compared byte for byte.
    Explicit([u8; 32]),
    /// Fresh randomness from the operating system: the default "hedged" variant.
    Hedged,
}

/// What a signer can do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignerCaps {
    pub deterministic: bool,
    pub explicit_rnd: bool,
    pub ctx: CtxSupport,
}

impl SignerCaps {
    pub fn supports(&self, rnd: Rnd) -> bool {
        match rnd {
            Rnd::Deterministic => self.deterministic,
            Rnd::Explicit(_) => self.explicit_rnd,
            Rnd::Hedged => true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignError {
    /// The signer cannot do this (randomness mode or context not supported).
    Unsupported(String),
    /// The signer tried and failed (context too long, library error).
    Failed(String),
    Panic(String),
}

impl std::fmt::Display for SignError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SignError::Unsupported(r) => write!(f, "unsupported: {r}"),
            SignError::Failed(r) => write!(f, "failed: {r}"),
            SignError::Panic(r) => write!(f, "panicked: {r}"),
        }
    }
}

impl std::error::Error for SignError {}

/// A signer that derives its key pair from the FIPS 204 seed ξ (ML-DSA.KeyGen_internal), so
/// that the same seed gives the same key in every implementation.
pub trait SeedSigner: Send + Sync {
    fn info(&self) -> &'static Info;
    fn caps(&self) -> SignerCaps;
    fn public_key(&self, seed: &[u8; 32]) -> Result<Box<[u8; PK_LEN]>, SignError>;
    fn sign(&self, seed: &[u8; 32], msg: &[u8], ctx: Option<&[u8]>, rnd: Rnd) -> Result<Box<[u8; SIG_LEN]>, SignError>;
}

/// The five Rust verifiers, in display order.
pub fn verifiers() -> Vec<Box<dyn Verifier>> {
    vec![Box::new(RustCrypto), Box::new(Lean), Box::new(Libcrux), Box::new(Fips204), Box::new(AwsLc)]
}

/// The five Rust seed signers, in display order.
pub fn seed_signers() -> Vec<Box<dyn SeedSigner>> {
    vec![Box::new(RustCrypto), Box::new(Lean), Box::new(Libcrux), Box::new(Fips204), Box::new(AwsLc)]
}

/// [`Verifier::verify`] with panics turned into [`Verdict::Panic`], so that one misbehaving
/// implementation cannot take down a whole run.
pub fn verify_caught(v: &dyn Verifier, pk: &[u8], msg: &[u8], ctx: Option<&[u8]>, sig: &[u8]) -> Verdict {
    catch_unwind(AssertUnwindSafe(|| v.verify(pk, msg, ctx, sig))).unwrap_or_else(|p| Verdict::Panic(panic_message(&p)))
}

/// [`SeedSigner::sign`] with panics turned into [`SignError::Panic`].
pub fn sign_caught(
    s: &dyn SeedSigner,
    seed: &[u8; 32],
    msg: &[u8],
    ctx: Option<&[u8]>,
    rnd: Rnd,
) -> Result<Box<[u8; SIG_LEN]>, SignError> {
    catch_unwind(AssertUnwindSafe(|| s.sign(seed, msg, ctx, rnd)))
        .unwrap_or_else(|p| Err(SignError::Panic(panic_message(&p))))
}

/// [`SeedSigner::public_key`] with panics turned into [`SignError::Panic`].
pub fn public_key_caught(s: &dyn SeedSigner, seed: &[u8; 32]) -> Result<Box<[u8; PK_LEN]>, SignError> {
    catch_unwind(AssertUnwindSafe(|| s.public_key(seed))).unwrap_or_else(|p| Err(SignError::Panic(panic_message(&p))))
}

fn panic_message(p: &Box<dyn std::any::Any + Send>) -> String {
    p.downcast_ref::<&str>()
        .map(|s| (*s).to_owned())
        .or_else(|| p.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "panic with a non-string payload".to_owned())
}

/// Reason text for a rejection by a library that only says "no": names the first input that
/// is malformed on its face, else blames the signature.
pub fn reject_reason(pk: &[u8], ctx: Option<&[u8]>, sig: &[u8]) -> String {
    if pk.len() != PK_LEN {
        format!("public key is {} bytes, expected {PK_LEN}", pk.len())
    } else if sig.len() != SIG_LEN {
        format!("signature is {} bytes, expected {SIG_LEN}", sig.len())
    } else if let Some(c) = ctx.filter(|c| c.len() > CTX_MAX) {
        format!("context is {} bytes, more than {CTX_MAX}", c.len())
    } else {
        "signature does not verify".to_owned()
    }
}

/// Fresh signing randomness for [`Rnd::Hedged`].
pub(crate) fn os_rnd() -> Result<[u8; 32], SignError> {
    let mut r = [0u8; 32];
    getrandom::fill(&mut r).map_err(|e| SignError::Failed(format!("OS randomness: {e}")))?;
    Ok(r)
}

/// rnd bytes for implementations that take rnd as an argument.
pub(crate) fn rnd_bytes(rnd: Rnd) -> Result<[u8; 32], SignError> {
    match rnd {
        Rnd::Deterministic => Ok([0u8; 32]),
        Rnd::Explicit(r) => Ok(r),
        Rnd::Hedged => os_rnd(),
    }
}

pub(crate) fn boxed<const N: usize>(bytes: &[u8]) -> Result<Box<[u8; N]>, SignError> {
    let arr: [u8; N] = bytes
        .try_into()
        .map_err(|_| SignError::Failed(format!("library returned {} bytes, expected {N}", bytes.len())))?;
    Ok(Box::new(arr))
}
