//! `pqse touchid-check` as a user runs it: a child process with a key directory of its own.
//!
//! The automatic tests need nobody at the Mac: the check forbids dialogs, so a key that needs
//! authentication is refused at once (exit 10), and a key without authentication signs (exit 0).
//! For a composite key that is so for both halves.
//!
//! Two interactive scenarios need you at the Mac, with Touch ID. They tell you what to do before
//! each dialog; a finger left on the sensor may answer a dialog at once, so lift it whenever a
//! step asks. The first shows eight dialogs, for ML-DSA-87 keys:
//!
//! ```text
//! PQSE_INTERACTIVE=1 cargo test -p pqse --test touch_id scenario --locked -- --ignored --nocapture
//! ```
//!
//! The second, for a composite key, shows five. It measures whether one touch is enough for both
//! halves (it was on macOS 27.2.1; four dialogs), and whether a touch for one key lets other keys,
//! made separately, sign in the same process (one more; all four tried did):
//!
//! ```text
//! PQSE_INTERACTIVE=1 cargo test -p pqse --test touch_id composite --locked -- --ignored --nocapture
//! ```

#![cfg(target_os = "macos")]

mod common;

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use pq_backends::{composite, mldsa87, p384};
use pqse::adapters::CryptoKit;
use pqse::apple::{AccessPolicy, AuthContext, ErrorKind, Protection};
use pqse::key::{KeyType, SeKey};

/// The watchdog for a signature with dialogs forbidden.
const SILENT: Option<Duration> = Some(Duration::from_secs(15));

#[test]
fn silent_check_of_each_policy() {
    silent_check("silent_check_of_each_policy", &[], &[""]);
}

#[test]
fn silent_check_of_each_policy_with_a_composite_key() {
    let halves = ["ML-DSA-87 half: ", "P-384 half: "];
    silent_check("silent_check_of_each_policy_with_a_composite_key", &["--composite"], &halves);
}

/// `pqse touchid-check` for a key of each policy, made with `options`. A refusal must be reported
/// for each of `halves`, the starts of its lines.
fn silent_check(test: &str, options: &[&str], halves: &[&str]) {
    if !common::se_ready(test) {
        return;
    }
    let biometry = common::biometry_ready(test);
    let dir = tempfile::tempdir().expect("temporary directory");
    for (policy, expected) in [("none", 0), ("user-presence", 10), ("touch-id", 10), ("touch-id-any", 10)] {
        if policy.starts_with("touch-id") && !biometry {
            continue;
        }
        let label = format!("check-{policy}");
        let out = common::pqse(dir.path())
            .args(["keygen", &label, "--auth", policy, "--protection", "after-first-unlock"])
            .args(options)
            .output()
            .expect("run pqse keygen");
        assert!(out.status.success(), "keygen {label}: {}", String::from_utf8_lossy(&out.stderr));
        let out = common::pqse(dir.path())
            .timeout(Duration::from_secs(20))
            .args(["touchid-check", &label])
            .output()
            .expect("run pqse touchid-check");
        let stdout = String::from_utf8_lossy(&out.stdout);
        eprintln!("--- {policy}: exit {:?}\n{stdout}", out.status.code());
        assert_eq!(out.status.code(), Some(expected), "{policy}\n{stdout}\n{}", String::from_utf8_lossy(&out.stderr));
        if expected == 0 {
            assert!(stdout.contains("YES — it needs no authentication at all"), "{stdout}");
            assert!(stdout.contains("verifies with all"), "{stdout}");
        } else {
            assert!(stdout.contains("REFUSED"), "{stdout}");
            let refusal = "user interaction required, but no dialog was allowed or possible [LA -1004]";
            for half in halves {
                assert!(stdout.contains(&format!("      {half}{refusal}")), "{half:?} in\n{stdout}");
            }
        }
    }
}

/// Runs a program of the interactive scenarios with the key directory `keys`: the exit code, and
/// with `capture` what it printed (shown when it ends).
fn run(exe: &Path, keys: &Path, args: &[&str], capture: bool) -> (i32, String) {
    eprintln!("\n$ {} {}", exe.file_name().unwrap().to_string_lossy(), args.join(" "));
    let output = if capture { Stdio::piped } else { Stdio::inherit };
    let out = Command::new(exe)
        .env("PQSE_KEYSTORE", keys)
        // pqse's defaults, as in common::pqse.
        .env_remove("PQSE_OPENSSL")
        .env_remove("PQSE_UNCHECKED_BLOBS")
        .args(args)
        .stdin(Stdio::inherit())
        .stdout(output())
        .stderr(output())
        .output()
        .expect("run pqse");
    let text = format!("{}{}", String::from_utf8_lossy(&out.stderr), String::from_utf8_lossy(&out.stdout));
    let code = out.status.code().unwrap_or(-1);
    eprintln!("{text}(exit {code})");
    (code, text)
}

fn step(text: &str) {
    let line = "=".repeat(80);
    eprintln!("\n{line}\n{text}\n{line}");
}

/// False (with a message) unless PQSE_INTERACTIVE=1. Panics if this Mac cannot run the scenario.
fn interactive(test: &str) -> bool {
    if std::env::var("PQSE_INTERACTIVE").as_deref() != Ok("1") {
        eprintln!("SKIPPED {test}: set PQSE_INTERACTIVE=1 (see this file's documentation)");
        return false;
    }
    assert!(common::se_ready(test), "the Secure Enclave is not usable here");
    assert!(common::biometry_ready(test), "Touch ID is not usable now");
    true
}

#[test]
#[ignore = "needs you at the Mac with Touch ID: see this file's documentation"]
fn interactive_scenario() {
    if !interactive("interactive_scenario") {
        return;
    }
    let dir = tempfile::tempdir().expect("temporary directory");
    let run = |exe: &Path, args: &[&str]| run(exe, dir.path(), args, false).0;
    let pqse = Path::new(env!("CARGO_BIN_EXE_pqse"));

    assert_eq!(run(pqse, &["keygen", "alice", "--auth", "touch-id"]), 0);
    assert_eq!(run(pqse, &["keygen", "carol", "--auth", "user-presence"]), 0);

    step(
        "1/6  touch-id key 'alice'.\n     First dialog: type your login PASSWORD. Do NOT touch the sensor.\n     \
         Second dialog: touch the sensor.",
    );
    let touch_id = run(pqse, &["touchid-check", "alice", "--interactive"]);

    step(
        "2/6  user-presence key 'carol'.\n     First dialog: type your login PASSWORD. Do NOT touch the sensor.\n     \
         Second dialog: touch the sensor.",
    );
    let user_presence = run(pqse, &["touchid-check", "carol", "--interactive"]);

    // A finger left on the sensor may answer a Touch ID dialog the moment it appears: every
    // step that expects a Cancel (or no dialog) asks for the finger to be lifted first.
    step(
        "3/6  ONE touch with the first signature, then 20 more signatures without a dialog (session mode).\n     \
         LIFT your finger right after the touch. If another dialog appears in this step, press CANCEL.",
    );
    let session = run(pqse, &["stress", "alice", "-n", "20", "--auth-mode", "session"]);

    step(
        "4/6  ONE touch up front (evaluateAccessControl), then 20 signatures without a dialog.\n     \
         LIFT your finger right after the touch. If another dialog appears in this step, press CANCEL.",
    );
    let evaluate = run(pqse, &["stress", "alice", "-n", "20", "--auth-mode", "evaluate"]);

    // Nobody answers this dialog: pqse's watchdog must close it after 10 s, with no signature.
    // This needs no click, so it does not depend on what the person at the Mac does.
    step(
        "5/6  Do NOT touch the sensor and do NOT click anything. The dialog must close by itself after \
         10 s, with no signature.\n     (If it is still open after 20 s, press CANCEL.)",
    );
    let unanswered = run(pqse, &["sign", "alice", "-m", "nobody answers", "--timeout", "10", "--out", "/dev/null"]);

    step(
        "6/6  The same binary under another name. Keep your finger OFF the sensor. READ which program \
         the dialog names (note it down), then press CANCEL.",
    );
    let renamed_dir = tempfile::tempdir().expect("temporary directory");
    let renamed = renamed_dir.path().join("renamed-tool");
    std::fs::copy(pqse, &renamed).expect("copy the binary");
    let renamed_code = run(&renamed, &["sign", "alice", "-m", "who is asking?", "--out", "/dev/null"]);

    eprintln!(
        "\nresults: touch-id check {touch_id} (expected 10), user-presence check {user_presence} (expected 0), \
         stress session {session} and evaluate {evaluate} (expected 0: one authentication covered every \
         signature; 3: it expired), unanswered dialog {unanswered} (expected 1: timed out, not signed), \
         renamed {renamed_code} (1 if canceled, 0 if answered; which program did its dialog name?)"
    );
    assert_eq!(touch_id, 10, "touch-id key: the password must not replace Touch ID");
    assert_eq!(user_presence, 0, "user-presence key: the password alone must unlock it");
    assert_eq!(session, 0, "session mode: one dialog must cover every signature");
    assert_eq!(evaluate, 0, "evaluate mode: one evaluateAccessControl must cover every signature");
    assert_eq!(unanswered, 1, "an unanswered dialog must time out with no signature (exit 1)");
}

/// One touch, two halves? The P-384 half signs with the authentication that the ML-DSA-87 half
/// asked for; if the Secure Enclave wants another one, pqse allows a second dialog and says so.
#[test]
#[ignore = "needs you at the Mac with Touch ID: see this file's documentation"]
fn interactive_composite() {
    if !interactive("interactive_composite") {
        return;
    }
    let dir = tempfile::tempdir().expect("temporary directory");
    let pqse = |args: &[&str], capture: bool| run(Path::new(env!("CARGO_BIN_EXE_pqse")), dir.path(), args, capture);
    let sig = dir.path().join("pay.sig");
    let sig = sig.to_str().expect("UTF-8 path");
    let second = "If a second dialog names the P-384 half, touch again.";

    assert_eq!(pqse(&["keygen", "carol", "--composite", "--auth", "touch-id"], true).0, 0);
    step(&format!(
        "1/4  One signature. TOUCH the sensor when the dialog appears, then LIFT your finger.\n     {second}"
    ));
    let (signed, sign_text) = pqse(&["sign", "carol", "-m", "pay 10 to bob", "--out", sig], true);
    let (verified, _) = pqse(&["verify", "--key", "carol", "-m", "pay 10 to bob", "--sig", sig], true);

    step(&format!(
        "2/4  Can it sign without a touch?\n     First dialog: type your login PASSWORD. Do NOT touch the sensor.\n     \
         Second dialog: TOUCH the sensor, then LIFT your finger.\n     {second}"
    ));
    let (check, _) = pqse(&["touchid-check", "carol", "--interactive"], false);

    step(&format!(
        "3/4  20 signatures with one authentication. TOUCH the sensor once, then LIFT your finger.\n     {second}\n     \
         If yet another dialog appears, press CANCEL."
    ));
    let (stress, stress_text) = pqse(&["stress", "carol", "-n", "20"], true);

    step(
        "4/4  One touch for a new key; then four other keys, made separately, are asked to sign in the same \
         process, dialogs forbidden.\n     The dialog names this test program (touch_id-…). TOUCH the sensor \
         once, then LIFT your finger. No other dialog can appear.",
    );
    let other_keys = one_touch_other_keys();

    // pqse says so when the P-384 half needed a dialog of its own.
    let one_touch = |code: i32, text: &str| match (code, text.contains("of its own")) {
        (0, false) => "yes",
        (0, true) => "NO",
        _ => "not measured",
    };
    let line = |start: &str| stress_text.lines().find(|l| l.starts_with(start)).unwrap_or("(no such line)");
    eprintln!(
        "\nresults: sign {signed}, verify {verified}, touchid-check {check} (expected 0, 0 and 10), stress {stress} \
         (expected 0)\n  one touch was enough for both halves: sign {}, stress {}\n  {}\n  {}\n  one touch, other keys \
         in the same process:\n    {}",
        one_touch(signed, &sign_text),
        one_touch(stress, &stress_text),
        line("authentication: "),
        line("after invalidating the context: "),
        other_keys.join("\n    "),
    );
    assert_eq!((signed, verified), (0, 0), "a touch must give a valid signature");
    assert_eq!(check, 10, "neither half may sign silently or with the password");
    assert_eq!(stress, 0, "the authentication must cover every further signature of both halves");
}

/// Step 4 of `interactive_composite`, in this process: no pqse command uses two keys in one process.
/// One touch signs with a new composite `touch-id` key; then keys made separately are asked to sign
/// with the same context, dialogs forbidden. Before the touch, each of them must refuse on a context
/// of its own (the control). Every signature is verified. Returns one line per key.
fn one_touch_other_keys() -> Vec<String> {
    let make = |kind: KeyType, policy| {
        SeKey::generate(kind, policy, Protection::WhenUnlocked)
            .unwrap_or_else(|e| panic!("{} {policy} key: {e}", kind.name()))
    };
    let touched = make(KeyType::Composite, AccessPolicy::TouchId);
    let others = [
        (KeyType::Composite, AccessPolicy::TouchId),
        (KeyType::MlDsa87, AccessPolicy::TouchId),
        (KeyType::MlDsa87, AccessPolicy::TouchIdAny),
        (KeyType::MlDsa87, AccessPolicy::UserPresence),
    ]
    .map(|(kind, policy)| (format!("another {} {policy} key", kind.name()), make(kind, policy)));
    let msg = b"one touch, other keys";

    for (name, key) in &others {
        let e = key.sign(msg, None, &AuthContext::non_interactive(), SILENT).expect_err(name);
        assert_eq!(e.kind, ErrorKind::InteractionNotAllowed, "{name}, control: {e}");
    }

    let reason = "sign a test message with a new composite key (one touch, other keys)";
    let auth = AuthContext::prompting(reason);
    let (sig, dialogs) = touched
        .sign_prompting(msg, None, &auth, reason, Duration::from_secs(60))
        .unwrap_or_else(|e| panic!("the touched key: {e}"));
    assert!(verifies(&touched, msg, &sig), "the touched key's signature");
    // From here on `auth` forbids dialogs.
    let mut lines =
        vec![format!("the touched key: signed, {dialogs} dialog(s); each key below refused on a context of its own")];
    for (name, key) in &others {
        let start = Instant::now();
        lines.push(match key.sign(msg, None, &auth, SILENT) {
            Ok(sig) => {
                assert!(verifies(key, msg, &sig), "{name}: its signature does not verify");
                format!(
                    "{name}: SIGNED without a dialog in {:.1} ms; the signature verifies",
                    start.elapsed().as_secs_f64() * 1e3
                )
            }
            Err(e) => format!("{name}: refused [{}] after {:.1} ms", e.code(), start.elapsed().as_secs_f64() * 1e3),
        });
    }
    lines
}

/// Whether CryptoKit and RustCrypto accept `sig` as `key`'s signature of `msg`.
fn verifies(key: &SeKey, msg: &[u8], sig: &[u8]) -> bool {
    let pk = key.public_key();
    match key.key_type() {
        KeyType::MlDsa87 => [
            mldsa87::verify_caught(&CryptoKit, pk, msg, None, sig),
            mldsa87::verify_caught(&mldsa87::RustCrypto, pk, msg, None, sig),
        ]
        .iter()
        .all(|v| v.is_accept()),
        KeyType::Composite => [
            composite::verify(&CryptoKit, &CryptoKit, pk, msg, None, sig),
            composite::verify(&mldsa87::RustCrypto, &p384::RustCrypto, pk, msg, None, sig),
        ]
        .iter()
        .all(|v| v.is_accept()),
    }
}
