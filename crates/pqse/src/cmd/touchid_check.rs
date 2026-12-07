//! `pqse touchid-check`: can this key sign without Touch ID?
//!
//! Evidence, not metadata: steps 2 and 3 try to get a signature from the key without a touch,
//! and report what the Secure Enclave did. Step 1 (a throwaway key) and step 4 (a real touch) are
//! the controls. Every signature a step gets is checked by every implementation.
//!
//! 1. Control: a throwaway key without authentication, same protection class, must sign
//!    silently. If it cannot (locked screen, SSH, sandbox), a refusal in step 2 would prove
//!    nothing, so the check stops: INCONCLUSIVE.
//! 2. Silent: sign with a context that forbids any dialog. Signed → the key needs no
//!    authentication. With `--reuse-unlock`, a refusal is followed by the same attempt in a
//!    context that also accepts a recent Touch ID screen unlock. Signed then → that unlock stood
//!    in for a touch. The attempt without the reuse comes first, so it cannot profit from the
//!    other one.
//! 3. Password (`--interactive`): authenticate with the login password only, then sign with
//!    that authentication and dialogs forbidden (judged like step 2's signatures).
//! 4. Touch ID (`--interactive`): the positive control, a real touch must sign.

use std::io::Write;
use std::time::{Duration, Instant};

use anyhow::Result;

use pq_backends::SIG_LEN;
use pqse::adapters::all_verifiers;
use pqse::apple::policy::FLAG_DEVICE_PASSCODE;
use pqse::apple::{self, AccessPolicy, AuthContext, AuthOptions, ErrorKind, SeError, SeMlDsa87Key};

use super::sign::SILENT_TIMEOUT;
use super::{EXIT_BLOCKED, EXIT_ERROR, EXIT_OK, Global, hint};
use crate::report::{Tally, VerifyRow, format_duration, print_verify_table, run_verifiers};

#[derive(clap::Args)]
pub struct Args {
    /// Key label
    label: String,

    /// Also try the login password instead of Touch ID, then Touch ID itself (you answer two
    /// dialogs)
    #[arg(long)]
    interactive: bool,

    /// If the key refuses to sign silently, try again accepting a Touch ID screen unlock within
    /// the last SECS seconds (at most 300) instead of a touch. To test it: lock the screen, unlock
    /// with Touch ID, run the check within SECS
    #[arg(long, default_value_t = 0, value_name = "SECS", value_parser = clap::value_parser!(u64).range(0..=300))]
    reuse_unlock: u64,

    /// Seconds to wait for each dialog
    #[arg(long, default_value_t = 60, value_name = "SECS")]
    timeout: u64,
}

const PROBE_MESSAGE: &[u8] = b"pqse touchid-check probe";

/// A silent signature takes milliseconds: at most about 230 ms measured, under heavy machine load,
/// the first one in a process included. One that takes longer than this may have waited for a
/// dialog that appeared anyway and was answered.
const SLOW_SILENT: Duration = Duration::from_secs(1);

/// What one step gave.
enum Outcome {
    /// The Secure Enclave signed, in this time.
    Signed(Duration, Box<[u8; SIG_LEN]>),
    /// The Secure Enclave refused to sign.
    Refused(SeError),
    /// The step did not get as far as asking the Secure Enclave (the password dialog was
    /// canceled, timed out or could not be shown).
    Incomplete(String),
    Skipped(&'static str),
}

/// What step 2 showed.
enum Silent {
    /// Signed with no authentication at all.
    Signed,
    /// Refused without authentication, signed once a recent Touch ID screen unlock was accepted.
    Reused,
    /// Refused (with `--reuse-unlock`, also with the unlock accepted).
    Refused,
}

pub fn run(g: &Global, a: Args) -> Result<u8> {
    let ks = g.keystore()?;
    let rec = ks.load(&a.label)?;
    let key = rec.open()?;
    let layout = key.layout();
    println!("Key '{}': declared policy {}, protection {}", a.label, rec.policy_declared, rec.protection);
    // The control uses the blob's protection class; the declared one only if the blob's layout
    // is unknown (possible with PQSE_UNCHECKED_BLOBS=1 only).
    let protection = match &layout {
        Ok(l) => {
            println!("The key's ACL (inside the Secure Enclave blob) requires for signing: {}", l.sign.describe());
            l.protection
        }
        Err(e) => {
            println!("The key's ACL could not be read: {e}");
            rec.protection
        }
    };
    let acl_policy = layout.as_ref().ok().map(|l| l.sign.policy());
    let acl_none = matches!(acl_policy, Some(AccessPolicy::None));
    println!("{}", apple::biometry().describe());
    let steps = if a.interactive { 4 } else { 2 };

    // 1. Control.
    print!("\n[1/{steps}] Control: a throwaway key without authentication ({protection}) signs silently … ");
    flush();
    match control(protection) {
        Ok((d, ctl, sig)) => match verify_all(ctl.public_key(), sig.as_slice()) {
            Ok(_) => println!("OK ({})", format_duration(d)),
            Err(rows) => {
                println!("SIGNED, but the signature does not verify");
                return Ok(not_verified(&rows));
            }
        },
        Err(e) => {
            println!("FAILED");
            println!("      {e}");
            print_chain(&e);
            println!(
                "\nINCONCLUSIVE: even a key without authentication cannot sign here, so a refusal would prove \
                 nothing. Locked screen? SSH session, tmux started elsewhere, or a sandbox?"
            );
            return Ok(EXIT_ERROR);
        }
    }

    // 2. Silent: first without the reuse of an unlock, then (if refused) with it.
    print!("[2/{steps}] Silent: sign with '{}', no dialog allowed … ", a.label);
    flush();
    let first = attempt(&key, &AuthContext::non_interactive(), SILENT_TIMEOUT);
    show(&first);
    let silent = match first {
        Outcome::Signed(d, sig) => {
            if !verified_everywhere(&key, sig.as_slice()) {
                return Ok(EXIT_ERROR);
            }
            // A key without authentication cannot have waited for a dialog: slow is only slow.
            if d > SLOW_SILENT && !acl_none {
                return Ok(too_slow(d, TOUCH_NOTHING));
            }
            if a.reuse_unlock > 0 {
                println!("      a Touch ID screen unlock was not needed (--reuse-unlock not tried)");
            }
            Silent::Signed
        }
        Outcome::Refused(e) => {
            if acl_none {
                return Ok(none_key_not_signed(&e));
            }
            if let Some(code) = stops_the_check(&e) {
                return Ok(code);
            }
            match a.reuse_unlock {
                0 => Silent::Refused,
                s => {
                    print!("      again, now also accepting a Touch ID screen unlock within the last {s} s … ");
                    flush();
                    let reuse = AuthContext::new(&AuthOptions {
                        interactive: false,
                        reuse_unlock: Duration::from_secs(s),
                        ..AuthOptions::default()
                    });
                    let second = attempt(&key, &reuse, SILENT_TIMEOUT);
                    show(&second);
                    match second {
                        Outcome::Signed(d, sig) => {
                            if !verified_everywhere(&key, sig.as_slice()) {
                                return Ok(EXIT_ERROR);
                            }
                            if d > SLOW_SILENT {
                                return Ok(too_slow(d, TOUCH_NOTHING));
                            }
                            Silent::Reused
                        }
                        Outcome::Refused(e) => {
                            if let Some(code) = stops_the_check(&e) {
                                return Ok(code);
                            }
                            Silent::Refused
                        }
                        Outcome::Incomplete(_) | Outcome::Skipped(_) => unreachable!("attempt() signs or is refused"),
                    }
                }
            }
        }
        Outcome::Incomplete(_) | Outcome::Skipped(_) => unreachable!("attempt() signs or is refused"),
    };

    // 3. and 4.
    let (password, touch) = match (&silent, a.interactive) {
        (_, false) => (Outcome::Skipped("add --interactive"), Outcome::Skipped("add --interactive")),
        (Silent::Signed | Silent::Reused, true) => {
            println!("[3/{steps}] Password instead of Touch ID: not needed (signed without a dialog)");
            println!("[4/{steps}] Touch ID: not needed (signed without a dialog)");
            (Outcome::Skipped("not needed"), Outcome::Skipped("not needed"))
        }
        (Silent::Refused, true) => {
            let password = password_probe(&key, &a, protection, steps);
            // The signature after the password allows no dialog: judged like step 2's.
            match &password {
                Outcome::Signed(d, sig) => {
                    if !verified_everywhere(&key, sig.as_slice()) {
                        return Ok(EXIT_ERROR);
                    }
                    if *d > SLOW_SILENT {
                        return Ok(too_slow(*d, "Run the check again, and answer only the password dialog."));
                    }
                }
                Outcome::Refused(e) => {
                    if let Some(code) = stops_the_check(e) {
                        return Ok(code);
                    }
                }
                Outcome::Incomplete(_) | Outcome::Skipped(_) => {}
            }
            let touch = touch_probe(&key, &a, steps);
            if let Outcome::Signed(_, sig) = &touch
                && !verified_everywhere(&key, sig.as_slice())
            {
                return Ok(EXIT_ERROR);
            }
            (password, touch)
        }
    };

    // Verdict.
    let question = format!("Can '{}' sign without Touch ID?", a.label);
    println!();
    let code = match silent {
        Silent::Signed => {
            match &layout {
                Ok(l) if l.sign.policy() == AccessPolicy::None => {
                    println!("{question} YES — it needs no authentication at all.")
                }
                Ok(l) => println!(
                    "{question} YES — it signed without any authentication, although its ACL asks for: {}.",
                    l.sign.describe()
                ),
                Err(_) => println!(
                    "{question} YES — it signs without a dialog. Its ACL could not be read (the key file declares {}).",
                    rec.policy_declared
                ),
            }
            EXIT_OK
        }
        Silent::Reused => {
            println!(
                "{question} YES — a Touch ID screen unlock within the last {} s stood in for a touch (without that \
                 reuse it refuses).",
                a.reuse_unlock
            );
            EXIT_OK
        }
        Silent::Refused => {
            let reuse_note = match a.reuse_unlock {
                0 => String::new(),
                s => format!(" A Touch ID screen unlock within the last {s} s did not stand in for a touch."),
            };
            match &password {
                Outcome::Signed(..) => {
                    let watch = match acl_policy {
                        Some(AccessPolicy::UserPresence) => "an Apple Watch paired with this Mac can approve it too",
                        _ => "an Apple Watch may also be accepted",
                    };
                    println!("{question} YES — the login password alone unlocked signing ({watch}).{reuse_note}");
                    return Ok(EXIT_OK);
                }
                Outcome::Refused(e)
                    if e.kind == ErrorKind::InteractionNotAllowed
                        && !matches!(acl_policy, Some(AccessPolicy::UserPresence)) =>
                {
                    println!(
                        "{question} NO — biometry required: it refuses to sign silently, and the login password does \
                         not unlock it.{reuse_note}"
                    )
                }
                _ => {
                    let tested = match &password {
                        Outcome::Skipped(why) => format!("password not tested: {why}"),
                        Outcome::Incomplete(why) => format!("password step not completed: {why}"),
                        Outcome::Refused(e) => format!("password test: {}", e.kind),
                        Outcome::Signed(..) => unreachable!("handled above"),
                    };
                    match acl_policy {
                        Some(AccessPolicy::TouchId | AccessPolicy::TouchIdAny) => println!(
                            "{question} NO — not silently, and its ACL accepts biometry only ({tested}).{reuse_note}"
                        ),
                        Some(AccessPolicy::UserPresence) => println!(
                            "{question} NOT SILENTLY — it needs user authentication, but its ACL accepts the login \
                             password or a paired Apple Watch instead of Touch ID ({tested}).{reuse_note}"
                        ),
                        _ => println!(
                            "{question} NOT SILENTLY — it needs user authentication; its ACL: {} ({tested}).{reuse_note}",
                            layout.as_ref().map(|l| l.sign.describe()).unwrap_or_else(|e| e.clone())
                        ),
                    }
                }
            }
            // Only refusals need the positive control: they could also mean that the key cannot
            // sign at all.
            match &touch {
                Outcome::Signed(d, _) => println!("Positive control: a touch signed ({}).", format_duration(*d)),
                Outcome::Refused(e) => println!(
                    "Positive control not completed ({}): the refusals above could also mean the key cannot sign at \
                     all.",
                    e.kind
                ),
                Outcome::Incomplete(why) => println!(
                    "Positive control not completed ({why}): the refusals above could also mean the key cannot sign \
                     at all."
                ),
                Outcome::Skipped(_) => {}
            }
            EXIT_BLOCKED
        }
    };
    Ok(code)
}

/// Step 1: a throwaway `none` key with the same protection signs without a dialog. Returns the
/// time that took, and the key and its signature for the verifiers.
fn control(protection: apple::Protection) -> Result<(Duration, SeMlDsa87Key, Box<[u8; SIG_LEN]>), SeError> {
    let start = Instant::now();
    let key = SeMlDsa87Key::generate(AccessPolicy::None, protection)?;
    let sig = key.sign(PROBE_MESSAGE, None, &AuthContext::non_interactive(), Some(SILENT_TIMEOUT))?;
    Ok((start.elapsed(), key, sig))
}

fn attempt(key: &SeMlDsa87Key, auth: &AuthContext, timeout: Duration) -> Outcome {
    let start = Instant::now();
    match key.sign(PROBE_MESSAGE, None, auth, Some(timeout)) {
        Ok(sig) => Outcome::Signed(start.elapsed(), sig),
        Err(e) => Outcome::Refused(e),
    }
}

/// Ends the line an attempt started: how it went.
fn show(o: &Outcome) {
    match o {
        Outcome::Signed(d, _) => println!("SIGNED in {}", format_duration(*d)),
        Outcome::Refused(e) => {
            println!("REFUSED");
            println!("      {e}");
            print_chain(e);
        }
        Outcome::Incomplete(_) | Outcome::Skipped(_) => unreachable!("attempt() signs or is refused"),
    }
}

/// Step 2's errors that end the check: everything but a refusal (no dialog allowed, Touch ID
/// unavailable or locked out). Prints the verdict and returns the exit code.
fn stops_the_check(e: &SeError) -> Option<u8> {
    match e.kind {
        ErrorKind::InteractionNotAllowed | ErrorKind::BiometryUnavailable | ErrorKind::BiometryLockout => None,
        ErrorKind::Timeout => {
            println!(
                "\nFAIL: no answer within {} s although no dialog was allowed: a dialog may have appeared anyway \
                 (pqse closed it), or the Secure Enclave stalled.",
                SILENT_TIMEOUT.as_secs()
            );
            Some(EXIT_ERROR)
        }
        _ => {
            println!("\nINCONCLUSIVE: the Secure Enclave failed with an error that is not a refusal ({}).", e.kind);
            if let Some(h) = hint(e.kind) {
                println!("hint: {h}");
            }
            Some(EXIT_ERROR)
        }
    }
}

/// Step 2's verdict when a key whose ACL asks for no authentication does not sign: whatever the
/// reason, it says nothing about authentication.
fn none_key_not_signed(e: &SeError) -> u8 {
    match e.kind {
        ErrorKind::Timeout => println!(
            "\nINCONCLUSIVE: the Secure Enclave did not answer within {} s. The key needs no authentication, so no \
             dialog was involved.",
            SILENT_TIMEOUT.as_secs()
        ),
        ErrorKind::InteractionNotAllowed | ErrorKind::BiometryUnavailable | ErrorKind::BiometryLockout => println!(
            "\nINCONCLUSIVE: the key's ACL asks for no authentication, yet the Secure Enclave refused. Did the screen \
             lock after the control?"
        ),
        _ => {
            println!("\nINCONCLUSIVE: the Secure Enclave failed with an error that is not a refusal ({}).", e.kind);
            if let Some(h) = hint(e.kind) {
                println!("hint: {h}");
            }
        }
    }
    EXIT_ERROR
}

const TOUCH_NOTHING: &str = "Run the check again and touch nothing.";

/// The verdict for a signature that took too long to have been made without a dialog.
fn too_slow(d: Duration, advice: &str) -> u8 {
    println!(
        "\nINCONCLUSIVE: it signed, but in {}. A signature without a dialog takes milliseconds, so a dialog may \
         have appeared and been answered. {advice}",
        format_duration(d)
    );
    EXIT_ERROR
}

/// Checks a signature of the probe message with every implementation: how many accepted, or
/// every implementation's verdict if one did not.
fn verify_all(public_key: &[u8], sig: &[u8]) -> Result<usize, Vec<VerifyRow>> {
    let rows = run_verifiers(&all_verifiers(true), public_key, PROBE_MESSAGE, None, sig);
    let t = Tally::of(&rows);
    if t.all_accept() { Ok(t.accepted) } else { Err(rows) }
}

/// The verdict for a Secure Enclave signature that an implementation did not accept.
fn not_verified(rows: &[VerifyRow]) -> u8 {
    print_verify_table(rows);
    println!("FAIL: the Secure Enclave's signature did not verify everywhere.");
    EXIT_ERROR
}

/// Steps 2 to 4: checks the key's signature with every implementation and says so; false after
/// printing the FAIL.
fn verified_everywhere(key: &SeMlDsa87Key, sig: &[u8]) -> bool {
    match verify_all(key.public_key(), sig) {
        Ok(n) => {
            println!("      the signature verifies with all {n} implementations");
            true
        }
        Err(rows) => {
            not_verified(&rows);
            false
        }
    }
}

/// Step 3: the login password only, then a silent signature with that authentication.
fn password_probe(key: &SeMlDsa87Key, a: &Args, protection: apple::Protection, steps: u32) -> Outcome {
    println!("[3/{steps}] Password instead of Touch ID.");
    println!("      A dialog asks for your login password. Type it. Do NOT touch the sensor.");
    let auth = AuthContext::new(&AuthOptions {
        interactive: true,
        reason: format!("check whether the login password can replace Touch ID for key '{}'", a.label),
        ..AuthOptions::default()
    });
    let start = Instant::now();
    if let Err(e) = auth.evaluate_access_control(FLAG_DEVICE_PASSCODE, protection, Duration::from_secs(a.timeout)) {
        println!("      password step not completed: {e}");
        print_chain(&e);
        return Outcome::Incomplete(e.kind.to_string());
    }
    println!(
        "      password accepted by the system ({}); now signing with that authentication, no dialog allowed …",
        format_duration(start.elapsed())
    );
    auth.set_non_interactive(true);
    let outcome = attempt(key, &auth, SILENT_TIMEOUT);
    match &outcome {
        Outcome::Signed(d, _) => println!("      SIGNED in {}", format_duration(*d)),
        Outcome::Refused(e) => {
            println!("      REFUSED: {e}");
            print_chain(e);
        }
        Outcome::Incomplete(_) | Outcome::Skipped(_) => {}
    }
    auth.invalidate();
    outcome
}

/// Step 4: a real touch must sign (or Cancel, to see the refusal).
fn touch_probe(key: &SeMlDsa87Key, a: &Args, steps: u32) -> Outcome {
    println!("[4/{steps}] Touch ID: touch the sensor when the dialog appears (Cancel shows a refusal).");
    let auth = AuthContext::new(&AuthOptions {
        interactive: true,
        reason: format!("sign a test message with ML-DSA-87 key '{}' (touch-id check)", a.label),
        ..AuthOptions::default()
    });
    let outcome = attempt(key, &auth, Duration::from_secs(a.timeout));
    match &outcome {
        Outcome::Signed(d, _) => println!("      SIGNED in {}", format_duration(*d)),
        Outcome::Refused(e) => {
            let what = match e.kind {
                ErrorKind::UserCanceled => "canceled: no signature",
                ErrorKind::PasswordFallbackChosen => "password chosen: this key accepts only biometry, no signature",
                _ => "not signed",
            };
            println!("      {what}: {e}");
            print_chain(e);
        }
        Outcome::Incomplete(_) | Outcome::Skipped(_) => {}
    }
    auth.invalidate();
    outcome
}

fn flush() {
    let _ = std::io::stdout().flush();
}

fn print_chain(e: &SeError) {
    if !e.chain.is_empty() {
        let chain: Vec<String> = e.chain.iter().map(|(d, c)| format!("{} {c}", d.short())).collect();
        println!("      error chain: {}", chain.join(" → "));
    }
}
