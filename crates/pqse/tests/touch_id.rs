//! `pqse touchid-check` as a user runs it: a child process with a key directory of its own.
//!
//! The automatic test needs nobody at the Mac: the check forbids dialogs, so a key that needs
//! authentication is refused at once (exit 10), and a key without authentication signs (exit 0).
//!
//! The interactive scenario needs you at the Mac, with Touch ID (it shows eight dialogs and
//! tells you what to do in each; a finger left on the sensor may answer a dialog at once, so
//! lift it whenever a step asks):
//!
//! ```text
//! PQSE_INTERACTIVE=1 cargo test -p pqse --test touch_id -- --ignored --test-threads=1 --nocapture
//! ```

#![cfg(target_os = "macos")]

mod common;

use std::path::Path;
use std::process::Command;
use std::time::Duration;

fn keygen(dir: &Path, label: &str, policy: &str, protection: &str) {
    let out = common::pqse(dir)
        .args(["keygen", label, "--auth", policy, "--protection", protection])
        .output()
        .expect("run pqse keygen");
    assert!(out.status.success(), "keygen {label} --auth {policy}: {}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn silent_check_of_each_policy() {
    if !common::se_ready("silent_check_of_each_policy") {
        return;
    }
    let biometry = common::biometry_ready("silent_check_of_each_policy");
    let dir = tempfile::tempdir().expect("temporary directory");
    for (policy, expected) in [("none", 0), ("user-presence", 10), ("touch-id", 10), ("touch-id-any", 10)] {
        if policy.starts_with("touch-id") && !biometry {
            continue;
        }
        let label = format!("check-{policy}");
        keygen(dir.path(), &label, policy, "after-first-unlock");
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
            assert!(stdout.contains("REFUSED") && stdout.contains("[LA -1004]"), "{stdout}");
        }
    }
}

#[test]
#[ignore = "needs you at the Mac with Touch ID: see this file's documentation"]
fn interactive_scenario() {
    if std::env::var("PQSE_INTERACTIVE").as_deref() != Ok("1") {
        eprintln!("SKIPPED: set PQSE_INTERACTIVE=1 (and run with --ignored --test-threads=1 --nocapture)");
        return;
    }
    assert!(common::se_ready("interactive_scenario"), "the Secure Enclave is not usable here");
    assert!(common::biometry_ready("interactive_scenario"), "Touch ID is not usable now");
    let dir = tempfile::tempdir().expect("temporary directory");
    let run = |exe: &Path, args: &[&str]| -> i32 {
        eprintln!("\n$ {} {}", exe.file_name().unwrap().to_string_lossy(), args.join(" "));
        let status = Command::new(exe)
            .env("PQSE_KEYSTORE", dir.path())
            // pqse's defaults, as in common::pqse.
            .env_remove("PQSE_OPENSSL")
            .env_remove("PQSE_UNCHECKED_BLOBS")
            .args(args)
            .status()
            .expect("run pqse");
        let code = status.code().unwrap_or(-1);
        eprintln!("(exit {code})");
        code
    };
    let pqse = Path::new(env!("CARGO_BIN_EXE_pqse"));
    let step = |text: &str| {
        eprintln!(
            "\n================================================================================\n{text}\n================================================================================"
        )
    };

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
