//! What the interfaces of [`mldsa87`](crate::mldsa87), [`p384`](crate::p384) and
//! [`composite`](crate::composite) share: what an implementation is, its verdicts, and signing
//! errors.

use std::panic::{AssertUnwindSafe, catch_unwind};

/// What an implementation is, where it comes from, and what its authors claim for it.
#[derive(Debug)]
pub struct Info {
    /// Short id, used on the command line (`--only`) and in tables. A library that has both
    /// algorithms has one id.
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

/// Runs a verifier with panics turned into [`Verdict::Panic`], so that one misbehaving
/// implementation cannot take down a whole run.
pub(crate) fn catch_verdict(f: impl FnOnce() -> Verdict) -> Verdict {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|p| Verdict::Panic(panic_message(&p)))
}

/// Runs a signer with panics turned into [`SignError::Panic`].
pub(crate) fn catch_sign<T>(f: impl FnOnce() -> Result<T, SignError>) -> Result<T, SignError> {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|p| Err(SignError::Panic(panic_message(&p))))
}

fn panic_message(p: &Box<dyn std::any::Any + Send>) -> String {
    p.downcast_ref::<&str>()
        .map(|s| (*s).to_owned())
        .or_else(|| p.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "panic with a non-string payload".to_owned())
}
