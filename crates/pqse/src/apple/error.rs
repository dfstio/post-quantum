//! Errors from the Swift bridge, classified from the numeric (domain, code) chain.
//!
//! pqse maps Apple's public LAError, TKError and Security (OSStatus) codes to kinds.
//! `pqse touchid-check` and the tests print the raw chain next to the kind, and the README's
//! "measured facts" table lists the chains measured on a real Mac.

use std::fmt;

use pq_backends::composite::Half;

use super::ffi::{
    RawErr, STATUS_BUFFER_TOO_SMALL, STATUS_INVALID_ARGUMENT, STATUS_OTHER_KEY, STATUS_TIMEOUT, STATUS_UNAVAILABLE,
};

/// Error domains as numbered by the bridge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Domain {
    LocalAuthentication,
    CryptoTokenKit,
    OsStatus,
    CryptoKit,
    Bridge,
    Mach,
    Posix,
    Cocoa,
    CoreCrypto,
    Other(i32),
}

impl Domain {
    pub fn from_id(id: i32) -> Self {
        match id {
            1 => Domain::LocalAuthentication,
            2 => Domain::CryptoTokenKit,
            3 => Domain::OsStatus,
            4 => Domain::CryptoKit,
            5 => Domain::Bridge,
            6 => Domain::Mach,
            7 => Domain::Posix,
            8 => Domain::Cocoa,
            9 => Domain::CoreCrypto,
            other => Domain::Other(other),
        }
    }

    pub fn short(self) -> &'static str {
        match self {
            Domain::LocalAuthentication => "LA",
            Domain::CryptoTokenKit => "TK",
            Domain::OsStatus => "OSStatus",
            Domain::CryptoKit => "CryptoKit",
            Domain::Bridge => "bridge",
            Domain::Mach => "Mach",
            Domain::Posix => "POSIX",
            Domain::Cocoa => "Cocoa",
            Domain::CoreCrypto => "corecrypto",
            Domain::Other(_) => "other",
        }
    }
}

/// What went wrong, in terms a caller can act on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ErrorKind {
    /// kIOReturnNotPermitted: the Mac is locked (data protection class unavailable). Not seen so
    /// far: with the screen locked, a `when-unlocked` key without authentication failed with
    /// OSStatus -25308, which is `InteractionNotAllowed`.
    Locked,
    /// The key blob is corrupt, belongs to another Mac or another public key, or the key was
    /// invalidated (for example a `touch-id` key after a change to the enrolled fingers).
    KeyInvalid,
    /// User interaction was needed, but no dialog was allowed or possible: the key requires
    /// authentication and the context forbids dialogs (measured: LA -1004), the screen is locked
    /// (measured for a `when-unlocked` key without authentication: OSStatus -25308), or there is
    /// no GUI session.
    InteractionNotAllowed,
    /// The user chose "Use Password…" on a key that accepts only biometry.
    PasswordFallbackChosen,
    UserCanceled,
    /// No answer before the deadline; pqse invalidated the context.
    Timeout,
    AuthFailed,
    BiometryLockout,
    BiometryUnavailable,
    /// The LAContext was invalidated (by pqse or by the system).
    ContextInvalid,
    /// The Secure Enclave or its token service is not reachable (no Secure Enclave, a sandbox, or
    /// no GUI session, for example over SSH).
    Unavailable,
    /// `PQSE_SKIP_SE` is set: pqse made no Secure Enclave call ([`super::se_switched_off`]).
    SwitchedOff,
    InvalidArgument,
    BufferTooSmall,
    Crypto,
    Internal,
}

impl ErrorKind {
    pub fn describe(self) -> &'static str {
        match self {
            ErrorKind::Locked => "the Mac is locked",
            ErrorKind::KeyInvalid => "key blob invalid (corrupt, from another Mac, or key invalidated)",
            ErrorKind::InteractionNotAllowed => "user interaction required, but no dialog was allowed or possible",
            ErrorKind::PasswordFallbackChosen => "password chosen, but this key accepts only biometry",
            ErrorKind::UserCanceled => "canceled",
            ErrorKind::Timeout => "timed out",
            ErrorKind::AuthFailed => "authentication failed",
            ErrorKind::BiometryLockout => "biometry locked out (too many failed attempts)",
            ErrorKind::BiometryUnavailable => "biometry unavailable",
            ErrorKind::ContextInvalid => "authentication context invalidated",
            ErrorKind::Unavailable => "Secure Enclave not reachable",
            ErrorKind::SwitchedOff => "Secure Enclave calls are switched off (PQSE_SKIP_SE is set)",
            ErrorKind::InvalidArgument => "invalid argument",
            ErrorKind::BufferTooSmall => "buffer too small",
            ErrorKind::Crypto => "cryptographic error",
            ErrorKind::Internal => "unexpected error",
        }
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.describe())
    }
}

/// An error from the bridge: its kind, the level of the chain that decided the kind, the whole
/// chain, and the frameworks' own text.
#[derive(Clone, Debug)]
pub struct SeError {
    pub kind: ErrorKind,
    /// The half of a composite key it concerns.
    pub half: Option<Half>,
    pub status: i32,
    pub decided_by: Option<(Domain, i64)>,
    pub chain: Vec<(Domain, i64)>,
    pub text: String,
}

impl SeError {
    pub(crate) fn from_raw(raw: &RawErr, status: i32, watchdog_fired: bool) -> Self {
        let chain: Vec<(Domain, i64)> = raw.chain().into_iter().map(|(d, c)| (Domain::from_id(d), c)).collect();
        let (kind, decided_by) = classify(status, &chain, watchdog_fired);
        SeError { kind, half: None, status, decided_by, chain, text: raw.text() }
    }

    pub(crate) fn internal(text: impl Into<String>) -> Self {
        Self::refused_here(ErrorKind::Internal, -1, text)
    }

    /// An argument refused on the Rust side.
    pub(crate) fn invalid_argument(text: impl Into<String>) -> Self {
        Self::refused_here(ErrorKind::InvalidArgument, STATUS_INVALID_ARGUMENT, text)
    }

    /// A stored key blob refused by pqse's layout check, and why.
    pub(crate) fn unknown_layout(why: String) -> Self {
        let text = format!("key blob not in a layout pqse knows: {why}");
        Self::refused_here(ErrorKind::KeyInvalid, STATUS_INVALID_ARGUMENT, text)
    }

    /// The same for the blob of a key just made.
    pub(crate) fn unknown_new_layout(why: String) -> Self {
        Self::internal(format!(
            "this macOS wrote a key blob in a layout pqse does not know ({why}); see \"The key blob\" in the README"
        ))
    }

    /// A key blob that gives a key with another public key than stated.
    pub(crate) fn other_key() -> Self {
        Self::refused_here(ErrorKind::KeyInvalid, STATUS_OTHER_KEY, "the key blob gives another public key")
    }

    /// `PQSE_SKIP_SE` is set: the Secure Enclave call is refused.
    pub(crate) fn switched_off() -> Self {
        Self::refused_here(ErrorKind::SwitchedOff, STATUS_UNAVAILABLE, "")
    }

    /// An error found on the Rust side, without a chain.
    fn refused_here(kind: ErrorKind, status: i32, text: impl Into<String>) -> Self {
        SeError { kind, half: None, status, decided_by: None, chain: Vec::new(), text: text.into() }
    }

    /// The same error, naming the half of a composite key it concerns.
    pub(crate) fn of_half(mut self, half: Half) -> Self {
        self.half = Some(half);
        self
    }

    /// "LA -1004", the level that decided the kind; "pqse" for errors found on the Rust side.
    pub fn code(&self) -> String {
        match self.decided_by.or_else(|| self.chain.first().copied()) {
            Some((d, c)) => format!("{} {c}", d.short()),
            None => "pqse".to_owned(),
        }
    }
}

impl fmt::Display for SeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(half) = self.half {
            write!(f, "{half} half: ")?;
        }
        write!(f, "{} [{}]", self.kind, self.code())?;
        if !self.text.is_empty() {
            write!(f, ": {}", self.text)?;
        }
        Ok(())
    }
}

impl std::error::Error for SeError {}

/// kIOReturnNotPermitted, seen as an OSStatus (signed) or a Mach error (unsigned).
const IO_RETURN_NOT_PERMITTED: [i64; 2] = [0xe000_02e2_u32 as i32 as i64, 0xe000_02e2];

/// Classification, first match wins: one chain can hold several codes, so the order of the
/// rules matters.
pub(crate) fn classify(
    status: i32,
    chain: &[(Domain, i64)],
    watchdog_fired: bool,
) -> (ErrorKind, Option<(Domain, i64)>) {
    use Domain::*;
    use ErrorKind::*;

    match status {
        STATUS_BUFFER_TOO_SMALL => return (BufferTooSmall, None),
        STATUS_UNAVAILABLE => return (Unavailable, None),
        STATUS_TIMEOUT => return (Timeout, None),
        STATUS_INVALID_ARGUMENT => return (InvalidArgument, None),
        STATUS_OTHER_KEY => return (KeyInvalid, None),
        _ => {}
    }
    let find = |pred: &dyn Fn(Domain, i64) -> bool| chain.iter().copied().find(|&(d, c)| pred(d, c));
    let la = |codes: &'static [i64]| move |d: Domain, c: i64| d == LocalAuthentication && codes.contains(&c);
    let tk = |codes: &'static [i64]| move |d: Domain, c: i64| d == CryptoTokenKit && codes.contains(&c);
    let os = |codes: &'static [i64]| move |d: Domain, c: i64| d == OsStatus && codes.contains(&c);

    type Rule<'a> = (ErrorKind, &'a dyn Fn(Domain, i64) -> bool);
    let rules: &[Rule] = &[
        (Locked, &|d, c| matches!(d, OsStatus | Mach | Other(_)) && IO_RETURN_NOT_PERMITTED.contains(&c)),
        // A key the Secure Enclave cannot use (corrupt, from another Mac, or invalidated), by the
        // SDK's names: TK -3 corruptedData, TK -10 invalidatedDeviceKey, errSecDecode,
        // errSecItemNotFound.
        (KeyInvalid, &|d, c| tk(&[-3, -10])(d, c) || os(&[-26275, -25300])(d, c)),
        // LA -1004 notInteractive (measured), TK -9 authenticationNeeded, errSecInteractionNotAllowed
        // (measured: a `when-unlocked` key without authentication, with the screen locked).
        (InteractionNotAllowed, &|d, c| la(&[-1004])(d, c) || tk(&[-9])(d, c) || os(&[-25308])(d, c)),
        (PasswordFallbackChosen, &la(&[-3])),
        // The watchdog invalidated the context: LA -9 appCancel (measured for an unanswered
        // dialog: "Invalidated by client"), -10 invalidContext, TK -2 communicationError (measured
        // for a composite key with an invalidated context) or any cancel-like code is the timeout,
        // not a user's cancel.
        (Timeout, &|d, c| watchdog_fired && (la(&[-2, -4, -9, -10])(d, c) || tk(&[-2, -4])(d, c) || os(&[-128])(d, c))),
        (UserCanceled, &|d, c| la(&[-2, -4])(d, c) || tk(&[-4])(d, c) || os(&[-128])(d, c)),
        (AuthFailed, &|d, c| la(&[-1])(d, c) || tk(&[-5])(d, c) || os(&[-25293])(d, c)),
        (BiometryLockout, &la(&[-8])),
        // -5 is passcodeNotSet (no login password), the others biometry. LA -11
        // (companionNotAvailable: no Apple Watch or other companion nearby) is not a biometry
        // error, and no pqse ACL requires a companion: it falls through to Internal.
        (BiometryUnavailable, &la(&[-5, -6, -7, -12, -13])),
        (ContextInvalid, &la(&[-9, -10])),
        (Unavailable, &tk(&[-2, -7])),
        // TK -8 badParameter, errSecParam. (The bridge's own checks have a status of their own. With
        // status 1 its error means that macOS returned something unexpected: Internal.)
        (InvalidArgument, &|d, c| tk(&[-8])(d, c) || os(&[-50])(d, c)),
        (Crypto, &|d, _| matches!(d, CryptoKit | CoreCrypto)),
    ];
    for (kind, pred) in rules {
        if let Some(level) = find(*pred) {
            return (*kind, Some(level));
        }
    }
    if watchdog_fired {
        return (Timeout, None);
    }
    (Internal, chain.first().copied())
}

#[cfg(test)]
mod tests {
    use super::Domain::*;
    use super::ErrorKind::*;
    use super::*;

    fn kind(chain: &[(Domain, i64)]) -> ErrorKind {
        classify(1, chain, false).0
    }

    #[test]
    fn known_chains() {
        // Silent signing with a gated key (measured on macOS 27.2.1).
        assert_eq!(kind(&[(LocalAuthentication, -1004)]), InteractionNotAllowed);
        // Context longer than 255 bytes in CryptoKit (measured).
        assert_eq!(kind(&[(CryptoKit, 4), (CoreCrypto, -7)]), Crypto);
        // A `when-unlocked` key without authentication, with the screen locked (measured).
        assert_eq!(kind(&[(OsStatus, -25308)]), InteractionNotAllowed);
        // A dialog nobody answered, closed by the watchdog (measured).
        assert_eq!(classify(1, &[(LocalAuthentication, -9)], true).0, Timeout);
        // The dialog's Cancel button (measured).
        assert_eq!(kind(&[(LocalAuthentication, -2)]), UserCanceled);
    }

    /// One code per rule, by its SDK name.
    #[test]
    fn one_code_per_rule() {
        assert_eq!(kind(&[(CryptoTokenKit, -3)]), KeyInvalid); // corruptedData
        assert_eq!(kind(&[(CryptoTokenKit, -9)]), InteractionNotAllowed); // authenticationNeeded
        assert_eq!(kind(&[(LocalAuthentication, -3)]), PasswordFallbackChosen); // userFallback
        assert_eq!(kind(&[(LocalAuthentication, -2)]), UserCanceled); // userCancel
        assert_eq!(kind(&[(CryptoTokenKit, -5)]), AuthFailed); // authenticationFailed
        assert_eq!(kind(&[(LocalAuthentication, -8)]), BiometryLockout); // biometryLockout
        assert_eq!(kind(&[(LocalAuthentication, -7)]), BiometryUnavailable); // biometryNotEnrolled
        assert_eq!(kind(&[(LocalAuthentication, -5)]), BiometryUnavailable); // passcodeNotSet
        assert_eq!(kind(&[(LocalAuthentication, -10)]), ContextInvalid); // invalidContext
        assert_eq!(kind(&[(LocalAuthentication, -11)]), Internal); // companionNotAvailable
        assert_eq!(kind(&[(CryptoTokenKit, -7)]), Unavailable); // tokenNotFound
        assert_eq!(kind(&[(OsStatus, -50)]), InvalidArgument); // errSecParam
        assert_eq!(kind(&[(Bridge, 1)]), Internal); // for example, a new key without a key blob
    }

    #[test]
    fn precedence() {
        assert_eq!(kind(&[(OsStatus, -25308), (OsStatus, 0xe000_02e2_u32 as i32 as i64)]), Locked);
        assert_eq!(kind(&[(CryptoTokenKit, -4), (LocalAuthentication, -2)]), UserCanceled);
        assert_eq!(kind(&[(LocalAuthentication, -3), (CryptoTokenKit, -5)]), PasswordFallbackChosen);
        assert_eq!(kind(&[(LocalAuthentication, -9)]), ContextInvalid);
        assert_eq!(classify(1, &[(LocalAuthentication, -9)], true).0, Timeout);
        // A cancel after the watchdog fired is the timeout; without it, the user's.
        assert_eq!(classify(1, &[(CryptoTokenKit, -4), (LocalAuthentication, -9)], true).0, Timeout);
        assert_eq!(classify(1, &[(CryptoTokenKit, -4), (LocalAuthentication, -2)], true).0, Timeout);
        assert_eq!(classify(1, &[(CryptoTokenKit, -4), (LocalAuthentication, -2)], false).0, UserCanceled);
        // The same for an invalidated context (TK -2, measured with a composite key).
        assert_eq!(classify(1, &[(CryptoTokenKit, -2)], true).0, Timeout);
        assert_eq!(classify(1, &[(CryptoTokenKit, -2)], false).0, Unavailable);
        // Rule order: a matching rule wins over the watchdog fallback.
        assert_eq!(classify(1, &[(LocalAuthentication, -1)], true).0, AuthFailed);
        assert_eq!(classify(1, &[(Other(99), 7)], true).0, Timeout);
        assert_eq!(kind(&[(Other(99), 7)]), Internal);
        assert_eq!(classify(STATUS_TIMEOUT, &[(LocalAuthentication, -9)], false).0, Timeout);
        // The bridge's own status, not its place in the chain, decides.
        assert_eq!(classify(STATUS_OTHER_KEY, &[(Bridge, 6)], false).0, KeyInvalid);
    }

    #[test]
    fn errors_name_the_half_of_a_composite_key() {
        let e = SeError::invalid_argument("too long");
        assert_eq!(e.to_string(), "invalid argument [pqse]: too long");
        assert_eq!(e.of_half(Half::P384).to_string(), "P-384 half: invalid argument [pqse]: too long");
    }
}
