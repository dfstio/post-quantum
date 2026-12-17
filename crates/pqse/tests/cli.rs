//! The command line end to end, in a throwaway key directory: exit codes, files and formats,
//! a tampered signature or message, key files whose metadata lies, and OpenSSL reading what pqse
//! writes. Composite keys go through the same, except OpenSSL, which cannot read them.
//!
//! No dialog can appear: keys use policy `none`, or are only used with `--no-prompt`. Two tests,
//! `key_file_and_input_checks` and `composite_key_files_must_agree_with_themselves`, need no Secure
//! Enclave and also run with `PQSE_SKIP_SE=1`.

#![cfg(target_os = "macos")]

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use pq_backends::{PK_LEN, SIG_LEN};
use pqse::apple::{AccessPolicy, MAX_MESSAGE_LEN, Protection};
use pqse::key::KeyType;
use pqse::keystore::{self, KeyRecord, P384Record};
use serde_json::Value;
use sha2::{Digest, Sha256};

struct Cli {
    keys: tempfile::TempDir,
    work: tempfile::TempDir,
    /// Set for every run, after `common::pqse`'s own settings.
    env: Vec<(&'static str, &'static str)>,
}

struct Out {
    code: i32,
    stdout: String,
    stderr: String,
    raw_stdout: Vec<u8>,
}

impl Cli {
    fn new() -> Self {
        Cli {
            keys: tempfile::tempdir().expect("temporary directory"),
            work: tempfile::tempdir().expect("temporary directory"),
            env: Vec::new(),
        }
    }

    /// The same for commands that make no Secure Enclave call (`PQSE_SKIP_SE=1`).
    fn without_secure_enclave() -> Self {
        let mut t = Cli::new();
        t.env.push(("PQSE_SKIP_SE", "1"));
        t
    }

    fn run_with(&self, args: &[&str], stdin: Option<Vec<u8>>) -> Out {
        let mut cmd = common::pqse(self.keys.path());
        cmd.args(args);
        for (k, v) in &self.env {
            cmd.env(k, v);
        }
        if let Some(input) = stdin {
            cmd.write_stdin(input);
        }
        let out = cmd.output().expect("run pqse");
        Out {
            code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            raw_stdout: out.stdout,
        }
    }

    fn run(&self, args: &[&str]) -> Out {
        self.run_with(args, Some(Vec::new()))
    }

    /// Runs and checks the exit code; returns the output.
    fn expect(&self, code: i32, args: &[&str]) -> Out {
        let out = self.run(args);
        assert_eq!(out.code, code, "pqse {}\n--- stdout\n{}\n--- stderr\n{}", args.join(" "), out.stdout, out.stderr);
        out
    }

    /// Exit 2 with pqse's own reason `why`, not the PQSE_SKIP_SE error.
    fn refused(&self, args: &[&str], why: &str) -> Out {
        let out = self.expect(2, args);
        let all = format!("{}{}", out.stdout, out.stderr);
        assert!(all.contains(why), "pqse {}: expected {why:?} in\n{all}", args.join(" "));
        assert!(
            !all.contains("PQSE_SKIP_SE"),
            "pqse {}: expected pqse's own reason, got the PQSE_SKIP_SE error:\n{all}",
            args.join(" ")
        );
        out
    }

    /// [`Cli::refused`] for every command that opens a key.
    fn cannot_open(&self, label: &str, why: &str) {
        let sig = self.file("zero.sig");
        fs::write(&sig, vec![0u8; SIG_LEN]).unwrap();
        for args in [
            &["sign", label, "-m", "hello", "--no-prompt"][..],
            &["pubkey", label],
            &["verify", "--key", label, "-m", "hello", "--sig", s(&sig)],
            &["stress", label, "-n", "1"],
            &["touchid-check", label],
        ] {
            self.refused(args, why);
        }
    }

    fn file(&self, name: &str) -> PathBuf {
        self.work.path().join(name)
    }

    fn key_file(&self, label: &str) -> PathBuf {
        self.keys.path().join(format!("{label}.json"))
    }

    fn read_key(&self, label: &str) -> Value {
        serde_json::from_slice(&fs::read(self.key_file(label)).unwrap()).unwrap()
    }

    fn write_key(&self, label: &str, key: &impl serde::Serialize) {
        fs::write(self.key_file(label), serde_json::to_vec_pretty(key).unwrap()).unwrap();
    }
}

fn s(p: &Path) -> &str {
    p.to_str().expect("UTF-8 path")
}

/// A key file as `keygen` writes it here, but with bytes that are not a key blob.
fn record(label: &str, kind: KeyType) -> KeyRecord {
    let blob = b"not a key blob";
    let pk = vec![0u8; kind.public_key_len()];
    let (version, p384) = match kind {
        KeyType::MlDsa87 => (1, None),
        KeyType::Composite => (2, Some(P384Record { se_blob: B64.encode(blob), se_blob_len: blob.len() })),
    };
    KeyRecord {
        version,
        algorithm: kind.algorithm().to_owned(),
        label: label.to_owned(),
        created_at: "2026-01-01T00:00:00Z".to_owned(),
        policy_declared: AccessPolicy::None,
        ac_flags: AccessPolicy::None.swift_flags().to_owned(),
        protection: Protection::AfterFirstUnlock,
        public_key: B64.encode(&pk),
        public_key_sha256: hex::encode(Sha256::digest(&pk)),
        se_blob: B64.encode(blob),
        se_blob_len: blob.len(),
        p384,
        host_uuid: Some(keystore::host_uuid().expect("this Mac's hardware UUID")),
        uid: Some(keystore::current_uid()),
    }
}

#[test]
fn keygen_sign_verify_and_tampering() {
    if !common::se_ready("keygen_sign_verify_and_tampering") {
        return;
    }
    let t = Cli::new();
    t.expect(0, &["keygen", "bob", "--auth", "none", "--protection", "after-first-unlock"]);
    let sig = t.file("hello.sig");
    let out = t.expect(0, &["sign", "bob", "-m", "hello", "--context", "demo", "--no-prompt", "--out", s(&sig)]);
    assert!(out.stderr.contains("Signed without authentication"), "{}", out.stderr);
    assert_eq!(fs::read(&sig).unwrap().len(), pq_backends::SIG_LEN);

    let verify = |extra: &[&str]| {
        let mut args = vec!["verify", "--key", "bob", "--sig", s(&sig), "--no-openssl"];
        args.extend_from_slice(extra);
        args.iter().map(|a| a.to_string()).collect::<Vec<_>>()
    };
    let run = |args: Vec<String>, code: i32, needle: &str| {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let out = t.expect(code, &args);
        assert!(out.stdout.contains(needle), "{needle:?} not in\n{}", out.stdout);
    };
    run(verify(&["-m", "hello", "--context", "demo"]), 0, "VALID");
    run(verify(&["-m", "hellO", "--context", "demo"]), 1, "INVALID");
    run(verify(&["-m", "hello", "--context", "dem0"]), 1, "INVALID");
    run(verify(&["-m", "hello"]), 1, "INVALID");
    run(verify(&["--message-hex", "68656c6c6f", "--context-hex", "64656d6f"]), 0, "VALID");

    // One flipped bit in the signature file.
    let mut bytes = fs::read(&sig).unwrap();
    bytes[1000] ^= 0x10;
    let bad = t.file("bad.sig");
    fs::write(&bad, &bytes).unwrap();
    let out = t.expect(1, &["verify", "--key", "bob", "--sig", s(&bad), "-m", "hello", "--context", "demo"]);
    assert!(out.stdout.contains("INVALID"), "{}", out.stdout);

    // Base64 on standard output, verified from standard input; message from a file.
    let msg = t.file("msg.bin");
    fs::write(&msg, b"from a file\n").unwrap();
    let out = t.expect(0, &["sign", "bob", "--in", s(&msg), "--no-prompt"]);
    let sig_b64 = out.raw_stdout;
    assert_eq!(B64.decode(String::from_utf8(sig_b64.clone()).unwrap().trim()).unwrap().len(), pq_backends::SIG_LEN);
    let out = t.run_with(&["verify", "--key", "bob", "--sig", "-", "--in", s(&msg), "--no-openssl"], Some(sig_b64));
    assert_eq!(out.code, 0, "{}\n{}", out.stdout, out.stderr);

    // The public key in every format.
    for format in ["pem", "raw", "hex", "base64"] {
        let pk = t.file(&format!("bob.{format}"));
        t.expect(0, &["pubkey", "bob", "--format", format, "--out", s(&pk)]);
        t.expect(
            0,
            &["verify", "--pubkey", s(&pk), "--sig", s(&sig), "-m", "hello", "--context", "demo", "--no-openssl"],
        );
    }
}

#[test]
fn refusals_and_usage_errors() {
    if !common::se_ready("refusals_and_usage_errors") {
        return;
    }
    let t = Cli::new();
    // Usage errors (clap) and invalid labels.
    t.expect(2, &["keygen", "x"]);
    t.expect(2, &["keygen", "../x", "--auth", "none"]);
    t.expect(2, &["keygen", ".hidden", "--auth", "none"]);
    t.expect(0, &["keygen", "bob", "--auth", "none", "--protection", "after-first-unlock"]);
    let out = t.expect(2, &["keygen", "bob", "--auth", "none"]);
    assert!(out.stderr.contains("already exists"), "{}", out.stderr);

    // A key that needs authentication, with dialogs forbidden: refused at once, exit 1.
    t.expect(0, &["keygen", "carol", "--auth", "user-presence", "--protection", "after-first-unlock"]);
    let out = t.expect(1, &["sign", "carol", "-m", "hello", "--no-prompt"]);
    assert!(out.stderr.contains("LA -1004"), "{}", out.stderr);
    assert!(out.stdout.is_empty(), "no signature on standard output");

    t.expect(2, &["sign", "nobody", "-m", "hello", "--no-prompt"]);
    // A context over 255 bytes or a message over 1 MiB: refused.
    let long_ctx = "x".repeat(256);
    t.expect(2, &["sign", "bob", "-m", "hello", "--context", &long_ctx, "--no-prompt"]);
    let big = t.file("big.bin");
    fs::write(&big, vec![0u8; (1 << 20) + 1]).unwrap();
    let out = t.expect(2, &["sign", "bob", "--in", s(&big), "--no-prompt"]);
    assert!(out.stderr.contains("at most 1048576"), "{}", out.stderr);
    t.expect(2, &["stress", "bob", "-n", "1", "--max-len", "1048577"]);

    let sig = t.file("s.sig");
    t.expect(0, &["sign", "bob", "-m", "hello", "--no-prompt", "--out", s(&sig)]);
    t.expect(2, &["verify", "--key", "bob", "-m", "hello", "--sig", s(&sig), "--only", "nope"]);
    // aws-lc-rs has no context parameter: with a context nobody selected can judge.
    let out =
        t.expect(2, &["verify", "--key", "bob", "-m", "hello", "--context", "c", "--sig", s(&sig), "--only", "aws-lc"]);
    assert!(out.stdout.contains("INCONCLUSIVE"), "{}", out.stdout);
    t.expect(0, &["verify", "--key", "bob", "-m", "hello", "--sig", s(&sig), "--only", "aws-lc,lean"]);
    t.expect(2, &["verify", "--key", "bob", "-m", "hello", "--sig", s(&t.file("missing.sig"))]);
    t.expect(2, &["verify", "-m", "hello", "--sig", s(&sig)]);
    // The message and the signature cannot both come from standard input.
    t.expect(2, &["verify", "--key", "bob", "--sig", "-"]);
}

#[test]
fn key_file_metadata_is_not_trusted() {
    if common::se_ready("key_file_metadata_is_not_trusted") {
        lying_key_files(&[]);
        lying_key_files(&["--composite"]);
    }
}

/// With keys made with `options`.
fn lying_key_files(options: &[&str]) {
    let t = Cli::new();
    for (label, auth) in [("bob", "none"), ("carol", "user-presence")] {
        let keygen = ["keygen", label, "--auth", auth, "--protection", "after-first-unlock"];
        t.expect(0, &[&keygen, options].concat());
    }
    t.expect(0, &["list"]);

    // The file claims carol needs no authentication: `list` flags it, the Secure Enclave
    // still enforces the key's own ACL.
    let original = t.read_key("carol");
    let mut lie = original.clone();
    lie["policy_declared"] = "none".into();
    t.write_key("carol", &lie);
    let out = t.expect(2, &["list"]);
    assert!(out.stdout.contains("MISMATCH"), "{}", out.stdout);
    let out = t.expect(1, &["sign", "carol", "-m", "hello", "--no-prompt"]);
    assert!(out.stderr.contains("LA -1004"), "{}", out.stderr);

    // Another key's public key in carol's file: refused.
    let mut swapped = original.clone();
    swapped["public_key"] = t.read_key("bob")["public_key"].clone();
    t.write_key("carol", &swapped);
    let out = t.expect(2, &["sign", "carol", "-m", "hello", "--no-prompt"]);
    assert!(out.stderr.contains("modified"), "{}", out.stderr);

    // A key file made on another Mac, or by another user: refused.
    assert!(original["host_uuid"].as_str().is_some_and(|u| u.len() == 36), "keygen records the Mac");
    let mut moved = original.clone();
    moved["host_uuid"] = "00000000-0000-0000-0000-000000000000".into();
    t.write_key("carol", &moved);
    let out = t.expect(2, &["sign", "carol", "-m", "hello", "--no-prompt"]);
    assert!(out.stderr.contains("another Mac"), "{}", out.stderr);
    let out = t.expect(2, &["list"]);
    assert!(out.stdout.contains("another Mac"), "{}", out.stdout);
    let mut other_user = original.clone();
    other_user["uid"] = (u32::MAX - 1).into();
    t.write_key("carol", &other_user);
    let out = t.expect(2, &["sign", "carol", "-m", "hello", "--no-prompt"]);
    assert!(out.stderr.contains("another user"), "{}", out.stderr);

    t.write_key("carol", &original);
    t.expect(0, &["list"]);
}

/// pqse's own checks of key files and inputs, run with PQSE_SKIP_SE=1. The key files hold bytes
/// that are not a key blob.
#[test]
fn key_file_and_input_checks() {
    let t = Cli::without_secure_enclave();
    let me = keystore::current_uid();
    // Each file once for an ML-DSA-87 key, and once (c-) for a composite key.
    for (prefix, kind) in [("", KeyType::MlDsa87), ("c-", KeyType::Composite)] {
        let rec = |label| record(&format!("{prefix}{label}"), kind);
        for rec in [
            KeyRecord { host_uuid: Some("00000000-0000-0000-0000-000000000000".to_owned()), ..rec("abroad") },
            KeyRecord { uid: Some(me.wrapping_add(1)), ..rec("stranger") },
            KeyRecord { host_uuid: None, uid: None, ..rec("no-origin") },
            rec("unknown-layout"),
        ] {
            t.write_key(&rec.label, &rec);
        }
    }

    // Inputs over the size limits are refused first, whatever the key file.
    let big = t.file("big.bin");
    fs::write(&big, vec![0u8; MAX_MESSAGE_LEN + 1]).unwrap();
    t.refused(&["sign", "abroad", "--in", s(&big), "--no-prompt"], "at most 1048576");
    t.refused(&["sign", "abroad", "-m", "hello", "--context", &"x".repeat(256), "--no-prompt"], "at most 255");
    t.refused(&["stress", "abroad", "-n", "1", "--max-len", "1048577"], "at most 1048576");

    // Every command that opens a key refuses a key file from another Mac or another user, one that
    // does not say which Mac and user made it, and one with a blob not in a layout pqse knows.
    let files = [
        ("abroad", "another Mac"),
        ("stranger", "another user"),
        ("no-origin", "does not say which Mac"),
        ("unknown-layout", "not in a layout pqse knows"),
    ];
    for (label, why) in files {
        t.cannot_open(label, why);
        t.cannot_open(&format!("c-{label}"), why);
    }

    // `list` gives the same reasons, and says that it cannot read the blob of any of them.
    let out = t.refused(&["list"], "8 key(s) with problems");
    for (label, why) in files {
        let rows: Vec<&str> = out.stdout.lines().filter(|l| l.contains(&format!("{label} "))).collect();
        let reported = |row: &&str| row.contains(why) && row.contains("unknown blob layout");
        assert!(rows.len() == 2 && rows.iter().all(reported), "{label}: {why:?} in\n{}", out.stdout);
    }

    // PQSE_UNCHECKED_BLOBS=1 turns the layout check off, and pqse warns about it. In an empty key
    // directory `list` succeeds, so the warning is the only difference.
    for (value, warned) in [("0", false), ("1", true)] {
        let mut empty = Cli::without_secure_enclave();
        empty.env.push(("PQSE_UNCHECKED_BLOBS", value));
        let out = empty.expect(0, &["list"]);
        assert_eq!(
            out.stderr.contains("without pqse's layout check"),
            warned,
            "PQSE_UNCHECKED_BLOBS={value}: {}",
            out.stderr
        );
    }
}

/// A key file says in three places which type of key it holds, and has one blob and one public key
/// part for each half. If they do not fit together, no command uses the key. The blobs are not key
/// blobs, as in `key_file_and_input_checks`.
#[test]
fn composite_key_files_must_agree_with_themselves() {
    let t = Cli::without_secure_enclave();
    let plain = |label| record(label, KeyType::MlDsa87);
    let composite = |label| record(label, KeyType::Composite);
    let name = |kind: KeyType| kind.algorithm().to_owned();
    let p384 = |se_blob: &str, se_blob_len| Some(P384Record { se_blob: se_blob.to_owned(), se_blob_len });
    let (contradiction, not_a_blob) = ("its file contradicts itself", "not in a layout pqse knows: ML-DSA-87 half: ");
    let files = [
        (KeyRecord { version: 1, ..composite("c-version") }, contradiction),
        (KeyRecord { algorithm: name(KeyType::MlDsa87), ..composite("c-algorithm") }, contradiction),
        (KeyRecord { p384: None, ..composite("c-one-half") }, contradiction),
        (KeyRecord { version: 2, ..plain("p-version") }, contradiction),
        (KeyRecord { algorithm: name(KeyType::Composite), ..plain("p-algorithm") }, contradiction),
        (KeyRecord { p384: composite("").p384, ..plain("p-two-halves") }, contradiction),
        (
            KeyRecord { public_key: plain("").public_key, ..composite("c-pk") },
            "public_key is 2592 bytes, expected 2689",
        ),
        (
            KeyRecord { public_key: composite("").public_key, ..plain("p-pk") },
            "public_key is 2689 bytes, expected 2592",
        ),
        (
            KeyRecord { p384: p384("AAAA", 4), ..composite("c-length") },
            "p384.se_blob is 3 bytes, p384.se_blob_len says 4",
        ),
        (KeyRecord { p384: p384("?", 1), ..composite("c-base64") }, "p384.se_blob is not base64"),
    ];
    for (rec, why) in &files {
        t.write_key(&rec.label, rec);
        t.cannot_open(&rec.label, why);
    }
    t.write_key("c-blobs", &composite("c-blobs"));
    t.cannot_open("c-blobs", not_a_blob);

    // `list` gives each reason, and such a key can be deleted.
    let out = t.refused(&["list"], "11 key(s) with problems");
    for (rec, why) in &files {
        let row = out.stdout.lines().find(|l| l.contains(&rec.label)).expect("a row for every key");
        assert!(row.contains(why), "{why:?} in\n{row}");
        t.expect(0, &["delete", &rec.label, "--yes"]);
    }

    // A version this pqse does not know.
    t.write_key("later", &KeyRecord { version: 3, ..composite("later") });
    t.cannot_open("later", "unknown format version 3");
}

/// Composite keys end to end: the key file, signatures and public keys in every format, and the
/// answer of `verify` when a half is wrong or cannot be judged.
#[test]
fn composite_keys_end_to_end() {
    if !common::se_ready("composite_keys_end_to_end") {
        return;
    }
    let t = Cli::new();
    let out = t.expect(0, &["keygen", "bob", "--composite", "--auth", "none", "--protection", "after-first-unlock"]);
    assert!(out.stdout.contains("id-MLDSA87-ECDSA-P384-SHA512") && out.stdout.contains("2689 bytes"), "{}", out.stdout);
    let out = t.expect(0, &["list"]);
    assert!(out.stdout.contains("ML-DSA-87 + P-384"), "{}", out.stdout);

    let (hello, other) = (t.file("hello.sig"), t.file("other.sig"));
    let out = t.expect(0, &["sign", "bob", "-m", "hello", "--context", "demo", "--no-prompt", "--out", s(&hello)]);
    assert!(out.stderr.contains("Both halves verified"), "{}", out.stderr);
    t.expect(0, &["sign", "bob", "-m", "other", "--context", "demo", "--no-prompt", "--out", s(&other)]);

    let verify = |sig: &Path, args: &[&str], code: i32, answer: &str| {
        let out = t.expect(code, &[&["verify", "--key", "bob", "--sig", s(sig)], args].concat());
        let last = out.stdout.lines().last().unwrap_or_default();
        assert!(last.starts_with(answer), "{args:?}: {answer:?} expected, got\n{}", out.stdout);
    };
    const MESSAGE: [&str; 4] = ["-m", "hello", "--context", "demo"];
    let valid = "VALID: accepted in both halves.";
    let (no_mldsa, no_p384, no_both) = (
        "INVALID: rejected in the ML-DSA-87 half",
        "INVALID: rejected in the P-384 half",
        "INVALID: rejected in both halves",
    );
    verify(&hello, &MESSAGE, 0, valid);
    verify(&hello, &["--message-hex", "68656c6c6f", "--context-hex", "64656d6f"], 0, valid);
    verify(&hello, &["-m", "hellO", "--context", "demo"], 1, no_both);
    verify(&hello, &["-m", "hello", "--context", "dem0"], 1, no_both);
    verify(&hello, &["-m", "hello"], 1, no_both);

    // A half missing, or from the signature of another message.
    let (a, b) = (fs::read(&hello).unwrap(), fs::read(&other).unwrap());
    let ((a_mldsa, a_p384), (b_mldsa, b_p384)) = (a.split_at(SIG_LEN), b.split_at(SIG_LEN));
    let changed = t.file("changed.sig");
    for (sig, answer) in [
        (a_mldsa.to_vec(), no_p384),
        (a_p384.to_vec(), no_both),
        ([a_mldsa, b_p384].concat(), no_p384),
        ([b_mldsa, a_p384].concat(), no_mldsa),
    ] {
        fs::write(&changed, &sig).unwrap();
        verify(&changed, &MESSAGE, 1, answer);
    }

    // With --only, a half that nobody can judge leaves the answer open, right or wrong. One
    // implementation for each half is enough. `changed` still has another message's ML-DSA-87 half.
    let only = |ids| [&MESSAGE[..], &["--only", ids]].concat();
    let (p384_open, mldsa_open) = (
        "INCONCLUSIVE: no implementation could judge the P-384 half.",
        "INCONCLUSIVE: no implementation could judge the ML-DSA-87 half.",
    );
    verify(&hello, &only("lean"), 2, p384_open);
    verify(&hello, &only("aws-lc"), 2, mldsa_open);
    verify(&hello, &only("lean,aws-lc"), 0, valid);
    verify(&changed, &only("lean"), 1, no_mldsa);
    verify(&changed, &only("aws-lc"), 2, mldsa_open);

    // Base64 on standard output, verified from standard input, with the public key in every format.
    let msg = t.file("msg.bin");
    fs::write(&msg, b"from a file\n").unwrap();
    let sig = t.expect(0, &["sign", "bob", "--in", s(&msg), "--no-prompt"]).raw_stdout;
    for format in ["pem", "raw", "hex", "base64"] {
        let pk = t.file(&format!("bob.{format}"));
        t.expect(0, &["pubkey", "bob", "--format", format, "--out", s(&pk)]);
        let args = ["verify", "--pubkey", s(&pk), "--sig", "-", "--in", s(&msg), "--no-openssl"];
        let out = t.run_with(&args, Some(sig.clone()));
        assert!(out.code == 0 && out.stdout.contains(valid), "{format}: {}\n{}", out.stdout, out.stderr);
    }

    // Both halves sign a hash of the message, so it can be longer than an ML-DSA-87 key's.
    let big = t.file("big.bin");
    fs::write(&big, vec![0xa5; MAX_MESSAGE_LEN + 1]).unwrap();
    t.expect(0, &["sign", "bob", "--in", s(&big), "--no-prompt", "--out", s(&changed)]);
    verify(&changed, &["--in", s(&big), "--no-openssl"], 0, valid);

    let out = t.expect(0, &["stress", "bob", "-n", "3", "--max-len", "100"]);
    assert!(out.stdout.contains("all different in both halves, all valid"), "{}", out.stdout);
    let out = t.expect(2, &["stress", "bob", "-n", "1", "--only", "lean"]);
    assert!(out.stderr.contains("can judge the P-384 half"), "{}", out.stderr);
    // With dialogs forbidden, a key that needs authentication gives no signature. `sign` stops at
    // the first half that refuses; tests/touch_id.rs asks each of them.
    t.expect(0, &["keygen", "carol", "--composite", "--auth", "user-presence", "--protection", "after-first-unlock"]);
    let out = t.expect(1, &["sign", "carol", "-m", "hello", "--no-prompt"]);
    assert!(out.stderr.contains("LA -1004") && out.stdout.is_empty(), "{}", out.stderr);

    // An ML-DSA-87 key keeps the format it always had.
    t.expect(0, &["keygen", "plain", "--auth", "none", "--protection", "after-first-unlock"]);
    let (plain, bob) = (t.read_key("plain"), t.read_key("bob"));
    assert!(plain["version"] == 1 && plain.get("p384").is_none(), "{plain:#}");
    assert!(bob["version"] == 2 && bob["p384"]["se_blob"].is_string(), "{bob:#}");
    t.expect(0, &["delete", "bob", "--yes"]);
    assert!(!t.key_file("bob").exists());
}

/// What pqse notices when the halves in a key file are exchanged, and what it cannot notice. Every
/// blob is as the Secure Enclave returned it.
#[test]
fn exchanged_halves_in_a_composite_key_file() {
    if !common::se_ready("exchanged_halves_in_a_composite_key_file") {
        return;
    }
    let mut t = Cli::new();
    for (label, auth) in [("bob", "none"), ("dave", "none"), ("carol", "user-presence")] {
        t.expect(0, &["keygen", label, "--composite", "--auth", auth, "--protection", "after-first-unlock"]);
    }
    let pem = t.file("bob.pem");
    t.expect(0, &["pubkey", "bob", "--out", s(&pem)]);
    let bob = t.read_key("bob");
    let public_key = |key: &Value| B64.decode(key["public_key"].as_str().unwrap()).unwrap();
    // bob's file with the P-384 half of `label`, and the public key that goes with it.
    let with_half_of = |label: &str| {
        let (mut mixed, other) = (bob.clone(), t.read_key(label));
        mixed["p384"] = other["p384"].clone();
        mixed["public_key"] = B64.encode([&public_key(&bob)[..PK_LEN], &public_key(&other)[PK_LEN..]].concat()).into();
        mixed
    };
    let sign = |code| t.expect(code, &["sign", "bob", "-m", "hello", "--no-prompt", "--out", s(&t.file("hello.sig"))]);
    let verify = |answer: &str| {
        let out = t.expect(1, &["verify", "--pubkey", s(&pem), "-m", "hello", "--sig", s(&t.file("hello.sig"))]);
        assert!(out.stdout.contains(answer), "{answer:?} in\n{}", out.stdout);
    };

    // Noticed: the public key is still bob's, or the other half asks for another authentication.
    let mut mixed = with_half_of("dave");
    mixed["public_key"] = bob["public_key"].clone();
    t.write_key("bob", &mixed);
    assert!(sign(2).stderr.contains("the key file was modified"));
    let unlike = with_half_of("carol");
    t.write_key("bob", &unlike);
    assert!(sign(2).stderr.contains("key 'bob': its halves are not protected alike"));
    let out = t.expect(2, &["list"]).stdout;
    assert!(out.contains("not opened: its halves are not protected alike") && out.contains("(MISMATCH)"), "{out}");

    // Not noticed: another half with the same protection, or an ML-DSA-87 key made of the first
    // half. The file then holds another key, and nothing it signs is valid for the exported one.
    t.write_key("bob", &with_half_of("dave"));
    sign(0);
    verify("INVALID: rejected in the P-384 half");
    let mut first = bob.clone();
    first["version"] = 1.into();
    first["algorithm"] = "ML-DSA-87".into();
    first["public_key"] = B64.encode(&public_key(&bob)[..PK_LEN]).into();
    first.as_object_mut().unwrap().remove("p384");
    t.write_key("bob", &first);
    sign(0);
    verify("INVALID: rejected in both halves");

    // PQSE_UNCHECKED_BLOBS=1 is for unknown layouts. These two are known.
    t.write_key("bob", &unlike);
    t.env.push(("PQSE_UNCHECKED_BLOBS", "1"));
    let out = t.expect(2, &["sign", "bob", "-m", "hello", "--no-prompt"]);
    assert!(out.stderr.contains("key 'bob': its halves are not protected alike"), "{}", out.stderr);
}

#[test]
fn openssl_reads_what_pqse_writes() {
    if !common::se_ready("openssl_reads_what_pqse_writes") {
        return;
    }
    let Some(openssl) = pqse::adapters::OpenSslCli::find() else {
        eprintln!("SKIPPED: no OpenSSL 3.5 or later (brew install openssl@3, or set PQSE_OPENSSL)");
        return;
    };
    let t = Cli::new();
    t.expect(0, &["keygen", "bob", "--auth", "none", "--protection", "after-first-unlock"]);
    let pem = t.file("bob.pem");
    t.expect(0, &["pubkey", "bob", "--out", s(&pem)]);
    let msg = t.file("msg.bin");
    fs::write(&msg, b"verified by OpenSSL").unwrap();
    for ctx in [None, Some("0001fe")] {
        let sig = t.file("msg.sig");
        let mut args = vec!["sign", "bob", "--in", s(&msg), "--no-prompt", "--out", s(&sig)];
        if let Some(c) = ctx {
            args.extend(["--context-hex", c]);
        }
        t.expect(0, &args);
        let verify = |message: &PathBuf| {
            let mut cmd = Command::new(openssl.path());
            cmd.args([
                "pkeyutl",
                "-verify",
                "-pubin",
                "-inkey",
                s(&pem),
                "-rawin",
                "-in",
                s(message),
                "-sigfile",
                s(&sig),
            ]);
            if let Some(c) = ctx {
                cmd.arg("-pkeyopt").arg(format!("hexcontext-string:{c}"));
            }
            cmd.output().expect("run openssl")
        };
        let out = verify(&msg);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && stdout.contains("Signature Verified Successfully"),
            "context {ctx:?}: {stdout}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let other = t.file("other.bin");
        fs::write(&other, b"verified by OpenSSL?").unwrap();
        assert!(!verify(&other).status.success(), "OpenSSL accepted a different message");
    }
}

#[test]
fn list_delete_and_info() {
    if !common::se_ready("list_delete_and_info") {
        return;
    }
    let t = Cli::new();
    let out = t.expect(0, &["list"]);
    assert!(out.stdout.contains("No keys"), "{}", out.stdout);
    t.expect(0, &["keygen", "k1", "--auth", "none", "--protection", "after-first-unlock"]);
    t.expect(0, &["keygen", "k2", "--auth", "user-presence", "--protection", "after-first-unlock"]);
    let out = t.expect(0, &["list"]);
    assert!(out.stdout.contains("k1") && out.stdout.contains("k2"), "{}", out.stdout);
    // Standard input is not a terminal here: no confirmation possible without --yes.
    t.expect(2, &["delete", "k1"]);
    let out = t.expect(0, &["delete", "k1", "--yes"]);
    assert!(out.stdout.contains("still signs"), "{}", out.stdout);
    let out = t.expect(0, &["list"]);
    assert!(!out.stdout.contains("k1") && out.stdout.contains("k2"), "{}", out.stdout);
    t.expect(2, &["sign", "k1", "-m", "x", "--no-prompt"]);

    let out = t.expect(0, &["info"]);
    assert!(out.stdout.contains("ML-DSA-87 probe OK"), "{}", out.stdout);
    assert!(out.stdout.contains("implementations from"), "{}", out.stdout);
}
