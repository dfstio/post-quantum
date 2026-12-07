//! Safe Rust over the Swift bridge: Secure Enclave ML-DSA-87 keys, LocalAuthentication
//! contexts, and CryptoKit's software ML-DSA-87.

pub mod auth;
pub mod blob;
pub mod error;
pub mod ffi;
pub mod policy;

use std::time::{Duration, Instant};

use pq_backends::{CTX_MAX, PK_LEN, SEED_LEN, SIG_LEN};

pub use auth::{AuthContext, AuthOptions, Canceller, Watchdog};
pub use blob::{Layout, SignConstraint};
pub use error::{Domain, ErrorKind, SeError};
pub use policy::{AccessPolicy, Protection};

use ffi::{BLOB_CAP, RawErr, STATUS_OK, raw};

/// The longest message [`SeMlDsa87Key::sign`] takes: 1 MiB, the longest one measured with the
/// Secure Enclave (macOS 27.2.1). Longer messages are refused.
pub const MAX_MESSAGE_LEN: usize = 1 << 20;

/// Whether Secure Enclave calls are switched off: `PQSE_SKIP_SE` is set to anything but empty or
/// `0`, as the tests read it. Every call that would reach the Secure Enclave (creating, loading
/// or signing with a key, evaluating an access control) then fails with
/// [`ErrorKind::SwitchedOff`], after pqse's own checks, and [`se_available`] returns false without
/// asking. The tests that need no Secure Enclave then behave the same on any Mac, also where it
/// cannot be used (CI, SSH).
pub fn se_switched_off() -> bool {
    switched_off(std::env::var_os("PQSE_SKIP_SE").as_deref())
}

fn switched_off(value: Option<&std::ffi::OsStr>) -> bool {
    value.is_some_and(|v| !v.is_empty() && v != "0")
}

/// Called right before each call into the Secure Enclave.
pub(crate) fn refuse_if_switched_off() -> Result<(), SeError> {
    if se_switched_off() { Err(SeError::switched_off()) } else { Ok(()) }
}

/// `SecureEnclave.isAvailable`. Says nothing about whether this process can use it; see
/// [`se_usable`]. False when [switched off](se_switched_off).
pub fn se_available() -> bool {
    !se_switched_off() && ffi::pqse_se_available()
}

/// Functional probe: create a throwaway `none` key, sign with it without any dialog, and verify
/// the signature with CryptoKit. Fails on a locked Mac (for `WhenUnlocked`), in sandboxes that
/// block the token service, over SSH without a GUI session, or without a Secure Enclave.
pub fn se_usable(protection: Protection) -> Result<Duration, SeError> {
    let start = Instant::now();
    let key = SeMlDsa87Key::generate(AccessPolicy::None, protection)?;
    let msg = b"pqse functional probe";
    let sig = key.sign(msg, None, &AuthContext::non_interactive(), Some(Duration::from_secs(15)))?;
    match cryptokit::verify(key.public_key(), msg, None, sig.as_slice())? {
        true => Ok(start.elapsed()),
        false => Err(SeError::internal("probe signature did not verify")),
    }
}

/// Biometry hardware as LocalAuthentication sees it right now.
#[derive(Clone, Copy, Debug)]
pub struct Biometry {
    /// `canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics)`.
    pub usable: bool,
    /// LAError code when not usable.
    pub la_code: i64,
    /// 0 none, 1 Touch ID, 2 Face ID, 3 Optic ID.
    pub kind: i32,
}

impl Biometry {
    pub fn describe(&self) -> String {
        let sensor = match self.kind {
            0 => "no biometry",
            1 => "Touch ID",
            2 => "Face ID",
            3 => "Optic ID",
            _ => "unknown biometry",
        };
        if self.usable {
            return format!("{sensor}: available");
        }
        let why = match self.la_code {
            -5 => "no login password set",
            -6 => "not available (no sensor, lid closed, or keyboard disconnected)",
            -7 => "no finger enrolled",
            -8 => "locked out after failed attempts (unlock with the password)",
            -12 => "keyboard with Touch ID not paired",
            -13 => "keyboard with Touch ID disconnected",
            _ => "not usable",
        };
        format!("{sensor}: {why} (LA {})", self.la_code)
    }
}

pub fn biometry() -> Biometry {
    let (mut la_code, mut kind) = (0i64, 0i32);
    // SAFETY: valid out-pointers.
    let usable = unsafe { ffi::pqse_biometry_status(&mut la_code, &mut kind) };
    Biometry { usable, la_code, kind }
}

/// An ML-DSA-87 private key inside this Mac's Secure Enclave, held as its wrapped blob.
///
/// The blob is useless on another Mac and contains no usable secret, but it is a capability on
/// this one: any process of this user that has it can ask the Secure Enclave to sign, subject
/// to the key's access control (its ACL is inside the blob; see [`blob`]).
#[derive(Clone)]
pub struct SeMlDsa87Key {
    blob: Vec<u8>,
    public_key: Box<[u8; PK_LEN]>,
}

impl std::fmt::Debug for SeMlDsa87Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeMlDsa87Key")
            .field("blob_len", &self.blob.len())
            .field("public_key", &hex::encode(&self.public_key[..8]))
            .finish()
    }
}

impl SeMlDsa87Key {
    /// Creates a key in the Secure Enclave. No dialog, whatever the policy.
    pub fn generate(policy: AccessPolicy, protection: Protection) -> Result<Self, SeError> {
        refuse_if_switched_off()?;
        let mut blob = vec![0u8; BLOB_CAP];
        let mut blob_len: isize = 0;
        let mut pk = Box::new([0u8; PK_LEN]);
        let mut err = RawErr::new();
        // SAFETY: buffers sized as declared; err is valid.
        let st = unsafe {
            ffi::pqse_se_mldsa87_generate(
                policy.flags(),
                protection.id(),
                blob.as_mut_ptr(),
                BLOB_CAP as isize,
                &mut blob_len,
                pk.as_mut_ptr(),
                &mut *err,
            )
        };
        if st != STATUS_OK {
            return Err(SeError::from_raw(&err, st, false));
        }
        let n = usize::try_from(blob_len).map_err(|_| SeError::internal("negative blob length"))?;
        blob.truncate(n);
        // A key pqse could not load again is useless: refuse it now, while nothing depends on it.
        if !blob::unchecked() {
            blob::check(&blob).map_err(|e| {
                SeError::internal(format!(
                    "this macOS wrote a key blob in a layout pqse does not know ({e}); \
                     see \"The key blob\" in the README"
                ))
            })?;
        }
        Ok(SeMlDsa87Key { blob, public_key: pk })
    }

    /// Wraps a stored blob, deriving the public key through the Secure Enclave (no dialog).
    ///
    /// The blob's layout is checked first ([`blob::check`]), unless `PQSE_UNCHECKED_BLOBS=1`.
    pub fn load(blob: Vec<u8>) -> Result<Self, SeError> {
        if !blob::unchecked() {
            blob::check(&blob)
                .map_err(|e| SeError::unknown_layout(format!("key blob not in a layout pqse knows: {e}")))?;
        }
        refuse_if_switched_off()?;
        let mut pk = Box::new([0u8; PK_LEN]);
        let mut err = RawErr::new();
        let (bp, bn) = raw(&blob);
        // SAFETY: valid input slice, PK_LEN output, valid err.
        let st = unsafe { ffi::pqse_se_mldsa87_public_key(bp, bn, pk.as_mut_ptr(), &mut *err) };
        if st != STATUS_OK {
            return Err(SeError::from_raw(&err, st, false));
        }
        Ok(SeMlDsa87Key { blob, public_key: pk })
    }

    pub fn blob(&self) -> &[u8] {
        &self.blob
    }

    pub fn public_key(&self) -> &[u8; PK_LEN] {
        &self.public_key
    }

    /// What the blob says: what the Secure Enclave will require for signing (from the blob's
    /// ACL), the protection class, and the public key. An error if the layout is unknown, which
    /// only a key used with `PQSE_UNCHECKED_BLOBS=1` can have.
    pub fn layout(&self) -> Result<Layout, String> {
        blob::check(&self.blob)
    }

    /// Signs `msg` (hedged ML-DSA-87), at most [`MAX_MESSAGE_LEN`] bytes. `ctx`: `None` uses
    /// CryptoKit's `signature(for:)`, `Some` uses `signature(for:context:)`, at most 255 bytes.
    /// Longer messages and contexts are refused with `InvalidArgument`.
    ///
    /// With `timeout`, a watchdog invalidates `auth` if the call has not returned in time (an
    /// unanswered dialog). That closes the dialog, and the error is then `Timeout` (measured:
    /// LA -9, "Invalidated by client"; any cancel-like error counts). `auth` can show no new
    /// dialog.
    pub fn sign(
        &self,
        msg: &[u8],
        ctx: Option<&[u8]>,
        auth: &AuthContext,
        timeout: Option<Duration>,
    ) -> Result<Box<[u8; SIG_LEN]>, SeError> {
        if msg.len() > MAX_MESSAGE_LEN {
            return Err(SeError::invalid_argument(format!(
                "the message is {} bytes; at most {MAX_MESSAGE_LEN} (the longest measured with the Secure Enclave)",
                msg.len()
            )));
        }
        if let Some(c) = ctx
            && c.len() > CTX_MAX
        {
            return Err(SeError::invalid_argument(format!(
                "the context is {} bytes; FIPS 204 allows at most {CTX_MAX}",
                c.len()
            )));
        }
        refuse_if_switched_off()?;
        let watchdog = timeout.map(|t| Watchdog::arm(auth.canceller(), t));
        let mut sig = Box::new([0u8; SIG_LEN]);
        let mut err = RawErr::new();
        let (bp, bn) = raw(&self.blob);
        let (mp, mn) = raw(msg);
        let (cp, cn) = raw(ctx.unwrap_or(&[]));
        // SAFETY: valid slices, SIG_LEN output, live context, valid err.
        let st = unsafe {
            ffi::pqse_se_mldsa87_sign(bp, bn, mp, mn, cp, cn, ctx.is_some(), auth.ptr(), sig.as_mut_ptr(), &mut *err)
        };
        let fired = watchdog.map(Watchdog::disarm).unwrap_or(false);
        if st != STATUS_OK {
            return Err(SeError::from_raw(&err, st, fired));
        }
        Ok(sig)
    }
}

/// CryptoKit's software ML-DSA-87 (corecrypto), keyed by the FIPS 204 seed ξ.
pub mod cryptokit {
    use super::*;

    pub fn public_key_from_seed(seed: &[u8; SEED_LEN]) -> Result<Box<[u8; PK_LEN]>, SeError> {
        let mut pk = Box::new([0u8; PK_LEN]);
        let mut err = RawErr::new();
        let (sp, sn) = raw(seed);
        // SAFETY: valid slices and err.
        let st = unsafe { ffi::pqse_ck_mldsa87_public_key_from_seed(sp, sn, pk.as_mut_ptr(), &mut *err) };
        if st != STATUS_OK {
            return Err(SeError::from_raw(&err, st, false));
        }
        Ok(pk)
    }

    /// Hedged signature (CryptoKit has no deterministic mode).
    pub fn sign(seed: &[u8; SEED_LEN], msg: &[u8], ctx: Option<&[u8]>) -> Result<Box<[u8; SIG_LEN]>, SeError> {
        let mut sig = Box::new([0u8; SIG_LEN]);
        let mut err = RawErr::new();
        let (sp, sn) = raw(seed);
        let (mp, mn) = raw(msg);
        let (cp, cn) = raw(ctx.unwrap_or(&[]));
        // SAFETY: valid slices and err.
        let st =
            unsafe { ffi::pqse_ck_mldsa87_sign(sp, sn, mp, mn, cp, cn, ctx.is_some(), sig.as_mut_ptr(), &mut *err) };
        if st != STATUS_OK {
            return Err(SeError::from_raw(&err, st, false));
        }
        Ok(sig)
    }

    /// `Ok(valid)`, or `Err` for inputs CryptoKit cannot take (wrong lengths are rejected by
    /// the bridge with `InvalidArgument`).
    pub fn verify(pk: &[u8], msg: &[u8], ctx: Option<&[u8]>, sig: &[u8]) -> Result<bool, SeError> {
        let mut valid = false;
        let mut err = RawErr::new();
        let (pp, pn) = raw(pk);
        let (mp, mn) = raw(msg);
        let (cp, cn) = raw(ctx.unwrap_or(&[]));
        let (gp, gn) = raw(sig);
        // SAFETY: valid slices, out-pointer and err.
        let st = unsafe {
            ffi::pqse_ck_mldsa87_verify(pp, pn, mp, mn, cp, cn, ctx.is_some(), gp, gn, &mut valid, &mut *err)
        };
        if st != STATUS_OK {
            return Err(SeError::from_raw(&err, st, false));
        }
        Ok(valid)
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    #[test]
    fn pqse_skip_se_switches_the_secure_enclave_off() {
        for (value, off) in
            [(None, false), (Some(""), false), (Some("0"), false), (Some("1"), true), (Some("yes"), true)]
        {
            assert_eq!(super::switched_off(value.map(OsStr::new)), off, "PQSE_SKIP_SE={value:?}");
        }
    }
}
