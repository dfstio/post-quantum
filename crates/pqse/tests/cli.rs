//! The command line end to end, in a throwaway key directory: exit codes, files and formats,
//! a tampered signature or message, key files whose metadata lies, and OpenSSL reading what pqse
//! writes.
//!
//! No dialog can appear: keys use policy `none`, or are only used with `--no-prompt`. One test,
//! `key_file_and_input_checks`, needs no Secure Enclave and also runs with `PQSE_SKIP_SE=1`.

#![cfg(target_os = "macos")]

mod common;

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use pq_backends::{PK_LEN, SIG_LEN};
use pqse::apple::{AccessPolicy, MAX_MESSAGE_LEN, Protection};
use pqse::keystore::{self, KeyRecord};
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

    fn file(&self, name: &str) -> PathBuf {
        self.work.path().join(name)
    }

    fn key_file(&self, label: &str) -> PathBuf {
        self.keys.path().join(format!("{label}.json"))
    }
}

fn s(p: &std::path::Path) -> &str {
    p.to_str().expect("UTF-8 path")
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
    if !common::se_ready("key_file_metadata_is_not_trusted") {
        return;
    }
    let t = Cli::new();
    t.expect(0, &["keygen", "bob", "--auth", "none", "--protection", "after-first-unlock"]);
    t.expect(0, &["keygen", "carol", "--auth", "user-presence", "--protection", "after-first-unlock"]);
    t.expect(0, &["list"]);
    let read =
        |label: &str| -> serde_json::Value { serde_json::from_slice(&fs::read(t.key_file(label)).unwrap()).unwrap() };
    let write = |label: &str, v: &serde_json::Value| {
        fs::write(t.key_file(label), serde_json::to_vec_pretty(v).unwrap()).unwrap()
    };

    // The file claims carol needs no authentication: `list` flags it, the Secure Enclave
    // still enforces the key's own ACL.
    let original = read("carol");
    let mut lie = original.clone();
    lie["policy_declared"] = "none".into();
    write("carol", &lie);
    let out = t.expect(2, &["list"]);
    assert!(out.stdout.contains("MISMATCH"), "{}", out.stdout);
    let out = t.expect(1, &["sign", "carol", "-m", "hello", "--no-prompt"]);
    assert!(out.stderr.contains("LA -1004"), "{}", out.stderr);

    // Another key's public key in carol's file: refused.
    let mut swapped = original.clone();
    swapped["public_key"] = read("bob")["public_key"].clone();
    write("carol", &swapped);
    let out = t.expect(2, &["sign", "carol", "-m", "hello", "--no-prompt"]);
    assert!(out.stderr.contains("modified"), "{}", out.stderr);

    // A key file made on another Mac, or by another user: refused.
    assert!(original["host_uuid"].as_str().is_some_and(|u| u.len() == 36), "keygen records the Mac");
    let mut moved = original.clone();
    moved["host_uuid"] = "00000000-0000-0000-0000-000000000000".into();
    write("carol", &moved);
    let out = t.expect(2, &["sign", "carol", "-m", "hello", "--no-prompt"]);
    assert!(out.stderr.contains("another Mac"), "{}", out.stderr);
    let out = t.expect(2, &["list"]);
    assert!(out.stdout.contains("another Mac"), "{}", out.stdout);
    let mut other_user = original.clone();
    other_user["uid"] = (u32::MAX - 1).into();
    write("carol", &other_user);
    let out = t.expect(2, &["sign", "carol", "-m", "hello", "--no-prompt"]);
    assert!(out.stderr.contains("another user"), "{}", out.stderr);

    write("carol", &original);
    t.expect(0, &["list"]);
}

/// pqse's own checks of key files and inputs, run with PQSE_SKIP_SE=1. The key files hold bytes
/// that are not a key blob.
#[test]
fn key_file_and_input_checks() {
    let mut t = Cli::new();
    t.env.push(("PQSE_SKIP_SE", "1"));
    let blob = b"not a key blob".to_vec();
    let pk = [0u8; PK_LEN];
    let here = keystore::host_uuid().expect("this Mac's hardware UUID");
    let me = keystore::current_uid();
    let write = |label: &str, host: Option<&str>, uid: Option<u32>| {
        let rec = KeyRecord {
            version: keystore::FORMAT_VERSION,
            algorithm: keystore::ALGORITHM.to_owned(),
            label: label.to_owned(),
            created_at: "2026-01-01T00:00:00Z".to_owned(),
            policy_declared: AccessPolicy::None,
            ac_flags: AccessPolicy::None.swift_flags().to_owned(),
            protection: Protection::AfterFirstUnlock,
            public_key: B64.encode(pk),
            public_key_sha256: hex::encode(Sha256::digest(pk)),
            se_blob: B64.encode(&blob),
            se_blob_len: blob.len(),
            host_uuid: host.map(str::to_owned),
            uid,
        };
        fs::write(t.key_file(label), serde_json::to_vec_pretty(&rec).unwrap()).unwrap();
    };
    write("abroad", Some("00000000-0000-0000-0000-000000000000"), Some(me));
    write("stranger", Some(&here), Some(me.wrapping_add(1)));
    write("no-origin", None, None);
    write("unknown-layout", Some(&here), Some(me));
    // Exit 2 with pqse's own reason `why`, not the PQSE_SKIP_SE error.
    let refused = |args: &[&str], why: &str| {
        let out = t.expect(2, args);
        let all = format!("{}{}", out.stdout, out.stderr);
        assert!(all.contains(why), "pqse {}: expected {why:?} in\n{all}", args.join(" "));
        assert!(
            !all.contains("PQSE_SKIP_SE"),
            "pqse {}: expected pqse's own reason, got the PQSE_SKIP_SE error:\n{all}",
            args.join(" ")
        );
        out
    };

    // Inputs over the size limits are refused first, whatever the key file.
    let big = t.file("big.bin");
    fs::write(&big, vec![0u8; MAX_MESSAGE_LEN + 1]).unwrap();
    refused(&["sign", "abroad", "--in", s(&big), "--no-prompt"], "at most 1048576");
    refused(&["sign", "abroad", "-m", "hello", "--context", &"x".repeat(256), "--no-prompt"], "at most 255");
    refused(&["stress", "abroad", "-n", "1", "--max-len", "1048577"], "at most 1048576");

    // Every command that opens a key refuses a key file from another Mac or another user, one that
    // does not say which Mac and user made it, and one with a blob not in a layout pqse knows.
    let sig = t.file("zero.sig");
    fs::write(&sig, vec![0u8; SIG_LEN]).unwrap();
    for (label, why) in [
        ("abroad", "another Mac"),
        ("stranger", "another user"),
        ("no-origin", "does not say which Mac"),
        ("unknown-layout", "not in a layout pqse knows"),
    ] {
        for args in [
            &["sign", label, "-m", "hello", "--no-prompt"][..],
            &["pubkey", label],
            &["verify", "--key", label, "-m", "hello", "--sig", s(&sig)],
            &["stress", label, "-n", "1"],
            &["touchid-check", label],
        ] {
            refused(args, why);
        }
    }

    // `list` reports all four.
    let out = refused(&["list"], "another Mac");
    for why in [
        "another user",
        "does not say which Mac",
        "unknown blob layout",
        "not opened: its blob is not in a layout pqse knows",
    ] {
        assert!(out.stdout.contains(why), "{why:?} in\n{}", out.stdout);
    }

    // PQSE_UNCHECKED_BLOBS=1 turns the layout check off, and pqse warns about it. In an empty key
    // directory `list` succeeds, so the warning is the only difference.
    for (value, warned) in [("0", false), ("1", true)] {
        let mut empty = Cli::new();
        empty.env.extend([("PQSE_SKIP_SE", "1"), ("PQSE_UNCHECKED_BLOBS", value)]);
        let out = empty.expect(0, &["list"]);
        assert_eq!(
            out.stderr.contains("without pqse's layout check"),
            warned,
            "PQSE_UNCHECKED_BLOBS={value}: {}",
            out.stderr
        );
    }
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
