//! P-384 keys in the Secure Enclave, the second half of a composite key ([`crate::key`]), and
//! CryptoKit's software P-384.
//!
//! Of the elliptic curves, CryptoKit offers only P-256 in the Secure Enclave. These keys are made
//! and used with the calls of the Security framework that Apple's `sc_auth create-ctk-identity -k
//! p-384-ne` uses. Apple documents P-384 in the Secure Enclave for `sc_auth` only: its header
//! promises other programs 256-bit elliptic-curve keys, and the attribute that holds the key blob is
//! in no header. So a macOS update could stop these keys from working.

use std::time::Duration;

use pq_backends::p384::{PK_LEN, SIG_MAX, SK_LEN};

use super::auth::{AuthContext, Watchdog};
use super::blob;
use super::error::SeError;
use super::ffi::{self, BLOB_CAP, RawErr, STATUS_OK, raw};
use super::policy::{AccessPolicy, Protection};
use super::refuse_if_switched_off;

/// A P-384 private key inside this Mac's Secure Enclave, held as its wrapped blob.
///
/// Only [`SeKey`](crate::key::SeKey) makes, loads and uses these keys: RFC 10073 (sections 5.3 and
/// 9.3) forbids any use of a composite key's half outside the composite.
#[derive(Clone)]
pub(crate) struct SeP384Key {
    blob: Vec<u8>,
    public_key: [u8; PK_LEN],
}

impl SeP384Key {
    /// Creates a key in the Secure Enclave. No dialog, whatever the policy.
    pub fn generate(policy: AccessPolicy, protection: Protection) -> Result<Self, SeError> {
        refuse_if_switched_off()?;
        let mut blob = vec![0u8; BLOB_CAP];
        let mut blob_len: isize = 0;
        let mut pk = [0u8; PK_LEN];
        let mut err = RawErr::new();
        // SAFETY: buffers sized as declared; err is valid.
        let st = unsafe {
            ffi::pqse_se_p384_generate(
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
            blob::check_p384(&blob).map_err(SeError::unknown_new_layout)?;
        }
        Self::load(blob, &pk)
    }

    /// Wraps a stored blob, which must give the key with public key `public_key` (checked through
    /// the Secure Enclave, no dialog).
    ///
    /// The blob's layout is checked first ([`blob::check_p384`]), unless `PQSE_UNCHECKED_BLOBS=1`.
    pub fn load(blob: Vec<u8>, public_key: &[u8; PK_LEN]) -> Result<Self, SeError> {
        if !blob::unchecked() {
            blob::check_p384(&blob).map_err(SeError::unknown_layout)?;
        }
        refuse_if_switched_off()?;
        let mut err = RawErr::new();
        let (bp, bn) = raw(&blob);
        let (pp, pn) = raw(public_key);
        // SAFETY: valid input slices, valid err.
        let st = unsafe { ffi::pqse_se_p384_load(bp, bn, pp, pn, &mut *err) };
        if st != STATUS_OK {
            return Err(SeError::from_raw(&err, st, false));
        }
        Ok(SeP384Key { blob, public_key: *public_key })
    }

    pub fn blob(&self) -> &[u8] {
        &self.blob
    }

    /// The uncompressed point.
    pub fn public_key(&self) -> &[u8; PK_LEN] {
        &self.public_key
    }

    /// Signs `msg`: ECDSA over its SHA-384, DER, randomized. `timeout` as in
    /// [`SeMlDsa87Key::sign`](super::SeMlDsa87Key::sign).
    pub fn sign(&self, msg: &[u8], auth: &AuthContext, timeout: Option<Duration>) -> Result<Vec<u8>, SeError> {
        refuse_if_switched_off()?;
        let watchdog = timeout.map(|t| Watchdog::arm(auth.canceller(), t));
        let mut sig = vec![0u8; SIG_MAX];
        let mut sig_len: isize = 0;
        let mut err = RawErr::new();
        let (bp, bn) = raw(&self.blob);
        let (pp, pn) = raw(&self.public_key);
        let (mp, mn) = raw(msg);
        // SAFETY: valid slices, output buffer of the stated capacity, live context, valid err.
        let st = unsafe {
            ffi::pqse_se_p384_sign(
                bp,
                bn,
                pp,
                pn,
                mp,
                mn,
                auth.ptr(),
                sig.as_mut_ptr(),
                SIG_MAX as isize,
                &mut sig_len,
                &mut *err,
            )
        };
        drop(watchdog);
        finish(sig, sig_len, &err, st, auth.timed_out())
    }
}

/// A signature of `len` bytes in the buffer `sig`, if the call succeeded.
fn finish(mut sig: Vec<u8>, len: isize, err: &RawErr, status: i32, watchdog_fired: bool) -> Result<Vec<u8>, SeError> {
    if status != STATUS_OK {
        return Err(SeError::from_raw(err, status, watchdog_fired));
    }
    sig.truncate(usize::try_from(len).map_err(|_| SeError::internal("negative signature length"))?);
    Ok(sig)
}

/// CryptoKit's software P-384 (corecrypto): private keys are big-endian scalars, public keys
/// uncompressed points, signatures DER.
pub mod cryptokit {
    use super::*;

    pub fn public_key(sk: &[u8; SK_LEN]) -> Result<[u8; PK_LEN], SeError> {
        let mut pk = [0u8; PK_LEN];
        let mut err = RawErr::new();
        let (sp, sn) = raw(sk);
        // SAFETY: valid slice, PK_LEN output, valid err.
        let st = unsafe { ffi::pqse_ck_p384_public_key(sp, sn, pk.as_mut_ptr(), &mut *err) };
        if st != STATUS_OK {
            return Err(SeError::from_raw(&err, st, false));
        }
        Ok(pk)
    }

    /// ECDSA over the SHA-384 of `msg`, randomized.
    pub fn sign(sk: &[u8; SK_LEN], msg: &[u8]) -> Result<Vec<u8>, SeError> {
        let mut sig = vec![0u8; SIG_MAX];
        let mut sig_len: isize = 0;
        let mut err = RawErr::new();
        let (sp, sn) = raw(sk);
        let (mp, mn) = raw(msg);
        // SAFETY: valid slices, output buffer of the stated capacity, valid err.
        let st = unsafe {
            ffi::pqse_ck_p384_sign(sp, sn, mp, mn, sig.as_mut_ptr(), SIG_MAX as isize, &mut sig_len, &mut *err)
        };
        finish(sig, sig_len, &err, st, false)
    }

    /// `Ok(valid)`, or `Err` for inputs CryptoKit cannot take: a key that is no point on the
    /// curve, a signature that is not DER.
    pub fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool, SeError> {
        let mut valid = false;
        let mut err = RawErr::new();
        let (pp, pn) = raw(pk);
        let (mp, mn) = raw(msg);
        let (gp, gn) = raw(sig);
        // SAFETY: valid slices, out-pointer and err.
        let st = unsafe { ffi::pqse_ck_p384_verify(pp, pn, mp, mn, gp, gn, &mut valid, &mut *err) };
        if st != STATUS_OK {
            return Err(SeError::from_raw(&err, st, false));
        }
        Ok(valid)
    }
}
