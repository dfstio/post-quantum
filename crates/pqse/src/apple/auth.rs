//! LAContext handles, and the watchdog that cancels a dialog nobody answers.
//!
//! One `AuthContext` is one LAContext. Passing the same context to several signatures reuses
//! one authentication: after the first signature has prompted (or after
//! [`AuthContext::evaluate_access_control`]), later signatures with this context did not prompt,
//! for a whole `pqse stress` run (how long the authentication lasts was not measured). Calling
//! [`AuthContext::set_non_interactive`] after the first signature makes any further prompt
//! impossible: if the system wanted one, the signature fails with `InteractionNotAllowed`
//! instead.
//!
//! Invalidating a context cancels a pending dialog but does not end an authentication already
//! granted. Measured on macOS 27.2.1: an authenticated context, once invalidated, still signed
//! within 30 ms and without a dialog. pqse drops each context when its command ends.

use std::ffi::c_void;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use super::error::SeError;
use super::ffi::{self, RawErr, STATUS_OK, raw};
use super::policy::Protection;

struct LaHandle(NonNull<c_void>);

// SAFETY: the handle is an LAContext retained once on its behalf. LAContext may be used from
// any thread, and `invalidate` is designed to be called while another thread waits on an
// evaluation; pqse never mutates a context from two threads at once otherwise.
unsafe impl Send for LaHandle {}
unsafe impl Sync for LaHandle {}

impl Drop for LaHandle {
    fn drop(&mut self) {
        // SAFETY: we own exactly one retain, taken by pqse_lacontext_new.
        unsafe { ffi::pqse_lacontext_release(self.0.as_ptr()) }
    }
}

/// Options for a new context.
#[derive(Clone, Debug)]
pub struct AuthOptions {
    /// May the system show an authentication dialog?
    pub interactive: bool,
    /// Text of the dialog: "APP is trying to REASON".
    pub reason: String,
    /// Show "Use Password…" in Touch ID dialogs (the system decides whether it applies).
    pub password_button: bool,
    /// Accept a Touch ID screen unlock this recent instead of a new touch (0 = never, max 300 s).
    pub reuse_unlock: Duration,
}

impl Default for AuthOptions {
    fn default() -> Self {
        AuthOptions { interactive: false, reason: String::new(), password_button: true, reuse_unlock: Duration::ZERO }
    }
}

/// One LAContext.
#[derive(Clone)]
pub struct AuthContext {
    inner: Arc<LaHandle>,
}

impl AuthContext {
    pub fn new(opts: &AuthOptions) -> Self {
        let (p, n) = raw(opts.reason.as_bytes());
        // SAFETY: valid pointer/length for the reason; the bridge copies it.
        let h = unsafe {
            ffi::pqse_lacontext_new(!opts.interactive, p, n, opts.password_button, opts.reuse_unlock.as_secs_f64())
        };
        let h = NonNull::new(h).expect("pqse_lacontext_new returned null");
        AuthContext { inner: Arc::new(LaHandle(h)) }
    }

    /// A context that never shows a dialog: gated keys fail with `InteractionNotAllowed`.
    pub fn non_interactive() -> Self {
        Self::new(&AuthOptions::default())
    }

    /// A context that may show the system dialog with `reason`.
    pub fn prompting(reason: &str) -> Self {
        Self::new(&AuthOptions { interactive: true, reason: reason.to_owned(), ..AuthOptions::default() })
    }

    /// Forbid (or allow again) dialogs for later operations with this context.
    pub fn set_non_interactive(&self, value: bool) {
        // SAFETY: live handle.
        unsafe { ffi::pqse_lacontext_set_interaction_not_allowed(self.ptr(), value) }
    }

    /// Authenticate now for "sign with a key whose access control is (flags, protection)",
    /// without touching a key (`evaluateAccessControl(_, .useKeySign)`). Blocks until the user
    /// answers or `timeout` passes (then the context is invalidated).
    pub fn evaluate_access_control(
        &self,
        flags: u64,
        protection: Protection,
        timeout: Duration,
    ) -> Result<(), SeError> {
        super::refuse_if_switched_off()?;
        let mut err = RawErr::new();
        // SAFETY: live handle; err is a valid RawErr.
        let st = unsafe {
            ffi::pqse_lacontext_evaluate_ac(self.ptr(), flags, protection.id(), timeout.as_secs_f64(), &mut *err)
        };
        if st == STATUS_OK { Ok(()) } else { Err(SeError::from_raw(&err, st, false)) }
    }

    /// A handle that can only cancel this context, for another thread.
    pub fn canceller(&self) -> Canceller {
        Canceller { inner: self.inner.clone() }
    }

    /// Cancel any pending dialog: the waiting call fails, and the context can show no new one.
    /// This does not end an authentication already granted (see the module documentation).
    pub fn invalidate(&self) {
        self.canceller().cancel();
    }

    pub(crate) fn ptr(&self) -> *mut c_void {
        self.inner.0.as_ptr()
    }
}

/// Cancels one context; `Send + Sync`.
#[derive(Clone)]
pub struct Canceller {
    inner: Arc<LaHandle>,
}

impl Canceller {
    pub fn cancel(&self) {
        // SAFETY: live handle; invalidate is thread-safe.
        unsafe { ffi::pqse_lacontext_invalidate(self.inner.0.as_ptr()) }
    }
}

/// Invalidates a context if not disarmed within the timeout, so that an unanswered (or
/// unexpected) dialog cannot block forever.
pub struct Watchdog {
    state: Arc<(Mutex<bool>, Condvar)>,
    fired: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Watchdog {
    pub fn arm(canceller: Canceller, timeout: Duration) -> Self {
        let state = Arc::new((Mutex::new(false), Condvar::new()));
        let fired = Arc::new(AtomicBool::new(false));
        let (s, f) = (state.clone(), fired.clone());
        let thread = std::thread::Builder::new()
            .name("pqse-watchdog".into())
            .spawn(move || {
                let (lock, cv) = &*s;
                let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                let (disarmed, _) =
                    cv.wait_timeout_while(guard, timeout, |disarmed| !*disarmed).unwrap_or_else(|e| e.into_inner());
                if !*disarmed {
                    f.store(true, Ordering::SeqCst);
                    canceller.cancel();
                }
            })
            .expect("spawn watchdog thread");
        Watchdog { state, fired, thread: Some(thread) }
    }

    /// Stops the watchdog; returns whether it had already fired.
    pub fn disarm(mut self) -> bool {
        self.stop()
    }

    fn stop(&mut self) -> bool {
        {
            let (lock, cv) = &*self.state;
            *lock.lock().unwrap_or_else(|e| e.into_inner()) = true;
            cv.notify_all();
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        self.fired.load(Ordering::SeqCst)
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        self.stop();
    }
}
