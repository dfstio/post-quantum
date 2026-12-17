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
//! granted. Measured on macOS 27.2.1 with an ML-DSA-87 key: an authenticated context, once
//! invalidated, still signed within 30 ms and without a dialog. pqse drops each context when its
//! command ends.

use std::ffi::c_void;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use super::error::SeError;
use super::ffi::{self, RawErr, STATUS_OK, raw};
use super::policy::Protection;

struct LaHandle {
    context: NonNull<c_void>,
    /// A [`Watchdog`] has invalidated the context.
    timed_out: AtomicBool,
}

// SAFETY: the handle is an LAContext retained once on its behalf. LAContext may be used from
// any thread, and `invalidate` is designed to be called while another thread waits on an
// evaluation; pqse never mutates a context from two threads at once otherwise.
unsafe impl Send for LaHandle {}
unsafe impl Sync for LaHandle {}

impl Drop for LaHandle {
    fn drop(&mut self) {
        // SAFETY: we own exactly one retain, taken by pqse_lacontext_new.
        unsafe { ffi::pqse_lacontext_release(self.context.as_ptr()) }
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
        let context = NonNull::new(h).expect("pqse_lacontext_new returned null");
        AuthContext { inner: Arc::new(LaHandle { context, timed_out: AtomicBool::new(false) }) }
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

    /// Replaces the text of this context's next dialog ([`AuthOptions::reason`]).
    pub fn set_reason(&self, reason: &str) {
        let (p, n) = raw(reason.as_bytes());
        // SAFETY: live handle; valid pointer/length for the reason, which the bridge copies.
        unsafe { ffi::pqse_lacontext_set_reason(self.ptr(), p, n) }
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

    /// Whether a [`Watchdog`] has invalidated this context. What fails with it from then on fails
    /// because the time was up.
    pub(crate) fn timed_out(&self) -> bool {
        self.inner.timed_out.load(Ordering::SeqCst)
    }

    pub(crate) fn ptr(&self) -> *mut c_void {
        self.inner.context.as_ptr()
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
        unsafe { ffi::pqse_lacontext_invalidate(self.inner.context.as_ptr()) }
    }
}

/// Invalidates a context if not dropped within the timeout, so that an unanswered (or unexpected)
/// dialog cannot block forever. The context remembers it (`AuthContext::timed_out`).
pub struct Watchdog {
    /// Whether it is disarmed.
    state: Arc<(Mutex<bool>, Condvar)>,
    thread: Option<JoinHandle<()>>,
}

impl Watchdog {
    pub fn arm(canceller: Canceller, timeout: Duration) -> Self {
        let state = Arc::new((Mutex::new(false), Condvar::new()));
        let s = state.clone();
        let thread = std::thread::Builder::new()
            .name("pqse-watchdog".into())
            .spawn(move || {
                let (lock, cv) = &*s;
                let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                let (disarmed, _) =
                    cv.wait_timeout_while(guard, timeout, |disarmed| !*disarmed).unwrap_or_else(|e| e.into_inner());
                if !*disarmed {
                    canceller.inner.timed_out.store(true, Ordering::SeqCst);
                    canceller.cancel();
                }
            })
            .expect("spawn watchdog thread");
        Watchdog { state, thread: Some(thread) }
    }
}

impl Drop for Watchdog {
    /// Disarms it. If it had fired, it has finished invalidating the context when this returns.
    fn drop(&mut self) {
        {
            let (lock, cv) = &*self.state;
            *lock.lock().unwrap_or_else(|e| e.into_inner()) = true;
            cv.notify_all();
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Uses a context only: no key and no dialog.
    #[test]
    fn a_context_remembers_that_its_time_was_up() {
        let auth = AuthContext::non_interactive();
        drop(Watchdog::arm(auth.canceller(), Duration::from_secs(60)));
        assert!(!auth.timed_out(), "the watchdog was dropped in time");
        auth.invalidate();
        assert!(!auth.timed_out(), "not invalidated by a watchdog");
        let watchdog = Watchdog::arm(auth.canceller(), Duration::from_millis(1));
        for _ in 0..5000 {
            if auth.timed_out() {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        drop(watchdog);
        assert!(auth.timed_out());
    }
}
