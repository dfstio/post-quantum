//! Raw C ABI of `swift/PqseBridge.swift`. Everything here is `unsafe`; [`super`] wraps it.
//!
//! Conventions (see the header of the Swift file):
//! - every function returns a status (`STATUS_*`) and fills a caller-owned [`RawErr`];
//! - lengths are `isize` (Swift `Int`); output buffers are owned by Rust and sized exactly (public
//!   keys, ML-DSA-87 signatures) or given with a capacity (key blobs, ECDSA signatures);
//! - an LAContext is an opaque pointer holding one retain, released with
//!   [`pqse_lacontext_release`].

use std::ffi::c_void;

pub const STATUS_OK: i32 = 0;
/// A framework error; classify it from the chain.
pub const STATUS_ERROR: i32 = 1;
pub const STATUS_INVALID_ARGUMENT: i32 = 2;
pub const STATUS_BUFFER_TOO_SMALL: i32 = 3;
pub const STATUS_TIMEOUT: i32 = 4;
pub const STATUS_UNAVAILABLE: i32 = 5;
/// A key blob gave a key with another public key than stated.
pub const STATUS_OTHER_KEY: i32 = 6;

pub const ERR_LEVELS: usize = 8;
pub const ERR_TEXT: usize = 1024;

/// Room for the SE-wrapped key blob. Measured sizes are far below this; a larger blob makes
/// generation fail with `STATUS_BUFFER_TOO_SMALL` and the needed size.
pub const BLOB_CAP: usize = 16 * 1024;

/// Error report written by Swift at fixed offsets (asserted below).
#[repr(C)]
pub struct RawErr {
    pub status: i32,
    pub levels: i32,
    pub domains: [i32; ERR_LEVELS],
    pub codes: [i64; ERR_LEVELS],
    pub text_len: u32,
    pub reserved: u32,
    pub text: [u8; ERR_TEXT],
}

const _: () = {
    assert!(std::mem::offset_of!(RawErr, status) == 0);
    assert!(std::mem::offset_of!(RawErr, levels) == 4);
    assert!(std::mem::offset_of!(RawErr, domains) == 8);
    assert!(std::mem::offset_of!(RawErr, codes) == 40);
    assert!(std::mem::offset_of!(RawErr, text_len) == 104);
    assert!(std::mem::offset_of!(RawErr, text) == 112);
};

impl RawErr {
    pub fn new() -> Box<Self> {
        Box::new(Self {
            status: 0,
            levels: 0,
            domains: [0; ERR_LEVELS],
            codes: [0; ERR_LEVELS],
            text_len: 0,
            reserved: 0,
            text: [0; ERR_TEXT],
        })
    }

    /// The (domain id, code) pairs Swift filled in, outermost first.
    pub fn chain(&self) -> Vec<(i32, i64)> {
        let n = (self.levels.max(0) as usize).min(ERR_LEVELS);
        (0..n).map(|i| (self.domains[i], self.codes[i])).collect()
    }

    pub fn text(&self) -> String {
        let n = (self.text_len as usize).min(ERR_TEXT);
        String::from_utf8_lossy(&self.text[..n]).into_owned()
    }
}

impl std::fmt::Debug for RawErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RawErr")
            .field("status", &self.status)
            .field("chain", &self.chain())
            .field("text", &self.text())
            .finish()
    }
}

unsafe extern "C" {
    pub safe fn pqse_se_available() -> bool;
    pub fn pqse_biometry_status(la_code: *mut i64, kind: *mut i32) -> bool;

    pub fn pqse_lacontext_new(
        interaction_not_allowed: bool,
        reason: *const u8,
        reason_len: isize,
        show_password_fallback: bool,
        reuse_unlock_secs: f64,
    ) -> *mut c_void;
    pub fn pqse_lacontext_set_interaction_not_allowed(h: *mut c_void, value: bool);
    pub fn pqse_lacontext_set_reason(h: *mut c_void, reason: *const u8, reason_len: isize);
    pub fn pqse_lacontext_invalidate(h: *mut c_void);
    pub fn pqse_lacontext_release(h: *mut c_void);
    pub fn pqse_lacontext_evaluate_ac(
        h: *mut c_void,
        flags: u64,
        protection: i32,
        timeout_secs: f64,
        err: *mut RawErr,
    ) -> i32;

    pub fn pqse_se_mldsa87_generate(
        flags: u64,
        protection: i32,
        blob: *mut u8,
        blob_cap: isize,
        blob_len: *mut isize,
        pk: *mut u8,
        err: *mut RawErr,
    ) -> i32;
    pub fn pqse_se_mldsa87_public_key(blob: *const u8, blob_len: isize, pk: *mut u8, err: *mut RawErr) -> i32;
    #[allow(clippy::too_many_arguments)]
    pub fn pqse_se_mldsa87_sign(
        blob: *const u8,
        blob_len: isize,
        msg: *const u8,
        msg_len: isize,
        ctx: *const u8,
        ctx_len: isize,
        use_context_api: bool,
        la: *mut c_void,
        sig: *mut u8,
        err: *mut RawErr,
    ) -> i32;

    pub fn pqse_se_p384_generate(
        flags: u64,
        protection: i32,
        blob: *mut u8,
        blob_cap: isize,
        blob_len: *mut isize,
        pk: *mut u8,
        err: *mut RawErr,
    ) -> i32;
    pub fn pqse_se_p384_load(blob: *const u8, blob_len: isize, pk: *const u8, pk_len: isize, err: *mut RawErr) -> i32;
    #[allow(clippy::too_many_arguments)]
    pub fn pqse_se_p384_sign(
        blob: *const u8,
        blob_len: isize,
        pk: *const u8,
        pk_len: isize,
        msg: *const u8,
        msg_len: isize,
        la: *mut c_void,
        sig: *mut u8,
        sig_cap: isize,
        sig_len: *mut isize,
        err: *mut RawErr,
    ) -> i32;

    pub fn pqse_ck_mldsa87_public_key_from_seed(seed: *const u8, seed_len: isize, pk: *mut u8, err: *mut RawErr)
    -> i32;
    #[allow(clippy::too_many_arguments)]
    pub fn pqse_ck_mldsa87_sign(
        seed: *const u8,
        seed_len: isize,
        msg: *const u8,
        msg_len: isize,
        ctx: *const u8,
        ctx_len: isize,
        use_context_api: bool,
        sig: *mut u8,
        err: *mut RawErr,
    ) -> i32;
    #[allow(clippy::too_many_arguments)]
    pub fn pqse_ck_mldsa87_verify(
        pk: *const u8,
        pk_len: isize,
        msg: *const u8,
        msg_len: isize,
        ctx: *const u8,
        ctx_len: isize,
        use_context_api: bool,
        sig: *const u8,
        sig_len: isize,
        valid: *mut bool,
        err: *mut RawErr,
    ) -> i32;

    pub fn pqse_ck_p384_public_key(sk: *const u8, sk_len: isize, pk: *mut u8, err: *mut RawErr) -> i32;
    #[allow(clippy::too_many_arguments)]
    pub fn pqse_ck_p384_sign(
        sk: *const u8,
        sk_len: isize,
        msg: *const u8,
        msg_len: isize,
        sig: *mut u8,
        sig_cap: isize,
        sig_len: *mut isize,
        err: *mut RawErr,
    ) -> i32;
    #[allow(clippy::too_many_arguments)]
    pub fn pqse_ck_p384_verify(
        pk: *const u8,
        pk_len: isize,
        msg: *const u8,
        msg_len: isize,
        sig: *const u8,
        sig_len: isize,
        valid: *mut bool,
        err: *mut RawErr,
    ) -> i32;
}

/// Pointer and length of a byte slice, in the form the bridge expects.
pub fn raw(bytes: &[u8]) -> (*const u8, isize) {
    // A slice never exceeds isize::MAX bytes, so the cast is lossless.
    (bytes.as_ptr(), bytes.len() as isize)
}
