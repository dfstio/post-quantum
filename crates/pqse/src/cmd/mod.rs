//! The `pqse` command line: dispatch, exit codes, and input helpers shared by the commands.

use std::io::{IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail, ensure};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use clap::{Parser, Subcommand};
use sha2::{Digest, Sha256};

use pq_backends::mldsa87::Verifier;
use pq_backends::{CTX_MAX, PK_LEN, SPKI_PREFIX};
use pqse::adapters::all_verifiers;
use pqse::apple::{ErrorKind, SeError, blob};
use pqse::keystore::Keystore;

mod info;
mod keygen;
mod keys;
mod sign;
mod stress;
mod touchid_check;
mod verify;

/// Success: signed, all verifiers accepted, or (touchid-check) the key signed without Touch ID:
/// with no authentication, with a recent Touch ID screen unlock, or with the login password.
pub const EXIT_OK: u8 = 0;
/// A definite "no": `verify` or `stress` found a signature a verifier rejected (or, in `stress`,
/// signing that was not randomized), signing was refused or canceled, or `delete` was declined.
pub const EXIT_FAIL: u8 = 1;
/// Usage or environment error, or an inconclusive check; also a key file pqse refuses (modified,
/// from another Mac or user or not saying which, or with a blob in a layout pqse does not know),
/// `list` when any key
/// has a problem (such as a MISMATCH), `sign` when its own check rejects the signature, and every
/// `touchid-check` FAIL (a rejected signature, or no answer within 15 s with dialogs forbidden).
pub const EXIT_ERROR: u8 = 2;
/// `stress`: a signature after the first needed a new authentication (it expired, or the screen
/// was locked).
pub const EXIT_AUTH_EXPIRED: u8 = 3;
/// `touchid-check`: the key did not sign by any route the check tried without a touch.
pub const EXIT_BLOCKED: u8 = 10;

const AFTER_HELP: &str = "\
Exit codes: 0 success; 1 rejected (verify, stress) or not randomized (stress),
refused, canceled or declined; 2 error, inconclusive, a key with a problem (list),
or FAIL (sign's own check, touchid-check); 3 (stress) a new authentication was
needed mid-run; 10 (touchid-check) no signature without a touch.

Example:
  pqse keygen alice --auth touch-id
  pqse touchid-check alice
  pqse sign alice -m 'hello' --out hello.sig
  pqse verify --key alice -m 'hello' --sig hello.sig";

#[derive(Parser)]
#[command(
    name = "pqse",
    version,
    about = "ML-DSA-87 (FIPS 204, category 5) keys in the Apple Secure Enclave, with optional Touch ID",
    long_about = "ML-DSA-87 (FIPS 204, category 5) keys in the Apple Secure Enclave, with optional Touch ID.\n\n\
        The private key is created inside the Secure Enclave and never leaves it; pqse keeps the \
        Secure Enclave's wrapped key blob in a key file. Signatures are checked by Apple CryptoKit, \
        five Rust implementations and, when installed, the OpenSSL 3.5+ command line (stress uses \
        it only with --openssl; sign checks with CryptoKit and RustCrypto).",
    after_help = AFTER_HELP
)]
struct Cli {
    /// Key directory [default: ~/Library/Application Support/pqse/keys]
    #[arg(long, global = true, env = "PQSE_KEYSTORE", value_name = "DIR")]
    keystore: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Show the Secure Enclave, Touch ID and verifier status of this Mac.
    Info(info::Args),
    /// Create an ML-DSA-87 key in the Secure Enclave.
    Keygen(keygen::Args),
    /// List keys, with the policy each key's Secure Enclave ACL enforces.
    List(keys::ListArgs),
    /// Forget a key (delete its key file).
    Delete(keys::DeleteArgs),
    /// Export a public key (raw, hex, base64 or PEM SubjectPublicKeyInfo).
    Pubkey(keys::PubkeyArgs),
    /// Sign a message with a Secure Enclave key.
    Sign(sign::Args),
    /// Verify a signature with every implementation.
    Verify(verify::Args),
    /// One authentication, then many signatures, each verified by CryptoKit and the five Rust
    /// implementations (--openssl adds OpenSSL).
    Stress(stress::Args),
    /// Check whether a key can sign without Touch ID (silently, with a password, ...).
    TouchidCheck(touchid_check::Args),
}

/// Options shared by every command.
pub struct Global {
    keystore: Option<PathBuf>,
}

impl Global {
    pub fn keystore(&self) -> Result<Keystore> {
        Keystore::open(self.keystore.clone())
    }
}

pub fn main() -> ExitCode {
    let cli = Cli::parse();
    if blob::unchecked() {
        eprintln!("warning: PQSE_UNCHECKED_BLOBS=1: key blobs are used without pqse's layout check");
    }
    let g = Global { keystore: cli.keystore };
    let result = match cli.command {
        Command::Info(a) => info::run(&g, a),
        Command::Keygen(a) => keygen::run(&g, a),
        Command::List(a) => keys::list(&g, a),
        Command::Delete(a) => keys::delete(&g, a),
        Command::Pubkey(a) => keys::pubkey(&g, a),
        Command::Sign(a) => sign::run(&g, a),
        Command::Verify(a) => verify::run(&g, a),
        Command::Stress(a) => stress::run(&g, a),
        Command::TouchidCheck(a) => touchid_check::run(&g, a),
    };
    match result {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("error: {e:#}");
            if let Some(se) = e.downcast_ref::<SeError>() {
                print_se_error_detail(se);
            }
            ExitCode::from(EXIT_ERROR)
        }
    }
}

/// The raw error chain and a hint, for errors from the Secure Enclave.
pub fn print_se_error_detail(e: &SeError) {
    if !e.chain.is_empty() {
        let chain: Vec<String> = e.chain.iter().map(|(d, c)| format!("{} {c}", d.short())).collect();
        eprintln!("  error chain: {}", chain.join(" → "));
    }
    if let Some(hint) = hint(e.kind) {
        eprintln!("  hint: {hint}");
    }
}

pub fn hint(kind: ErrorKind) -> Option<&'static str> {
    Some(match kind {
        ErrorKind::Locked => "unlock the Mac, or use a key with --protection after-first-unlock",
        ErrorKind::Unavailable => {
            "the Secure Enclave token service is not reachable: run pqse from a logged-in GUI session \
             (not over SSH, in tmux started elsewhere, or inside a sandbox)"
        }
        ErrorKind::KeyInvalid => {
            "the key file was changed, comes from another Mac, or the key was invalidated (a touch-id \
             key stops working when enrolled fingers change)"
        }
        ErrorKind::SwitchedOff => "unset PQSE_SKIP_SE to let pqse use the Secure Enclave",
        ErrorKind::BiometryLockout => "Touch ID is locked: unlock the Mac with the password once",
        ErrorKind::BiometryUnavailable => {
            "Touch ID is not available now (lid closed, no sensor, or no finger enrolled), or the account \
             has no login password"
        }
        ErrorKind::InteractionNotAllowed => {
            "no dialog was allowed or possible: the key needs authentication and dialogs were forbidden, the \
             screen is locked, or there is no logged-in GUI session (SSH, tmux)"
        }
        _ => return None,
    })
}

/// The message to sign or verify.
#[derive(clap::Args, Debug)]
#[group(id = "message-input", multiple = false)]
pub struct MessageInput {
    /// Message as text (its UTF-8 bytes; no newline is added)
    #[arg(short, long, value_name = "TEXT")]
    message: Option<String>,

    /// Read the message from FILE ("-": standard input) [default: standard input]
    #[arg(short = 'i', long = "in", value_name = "FILE")]
    input: Option<PathBuf>,

    /// Message as hex
    #[arg(long, value_name = "HEX")]
    message_hex: Option<String>,
}

impl MessageInput {
    pub fn uses_stdin(&self) -> bool {
        self.message.is_none() && self.message_hex.is_none() && self.input.as_ref().is_none_or(|p| p.as_os_str() == "-")
    }

    pub fn read(&self) -> Result<Vec<u8>> {
        if let Some(m) = &self.message {
            return Ok(m.as_bytes().to_vec());
        }
        if let Some(h) = &self.message_hex {
            return hex::decode(strip_ws(h.as_bytes())).context("--message-hex is not hex");
        }
        match &self.input {
            Some(p) if p.as_os_str() != "-" => std::fs::read(p).with_context(|| format!("read {}", p.display())),
            _ => read_stdin("message"),
        }
    }
}

/// The FIPS 204 context string.
#[derive(clap::Args, Debug)]
#[group(id = "context-input", multiple = false)]
pub struct ContextInput {
    /// FIPS 204 context string as text, 0-255 bytes [default: none, which equals the empty
    /// context]
    #[arg(long, value_name = "TEXT")]
    context: Option<String>,

    /// Context string as hex
    #[arg(long, value_name = "HEX")]
    context_hex: Option<String>,
}

impl ContextInput {
    pub fn read(&self) -> Result<Option<Vec<u8>>> {
        let ctx = match (&self.context, &self.context_hex) {
            (Some(t), _) => Some(t.as_bytes().to_vec()),
            (None, Some(h)) => Some(hex::decode(strip_ws(h.as_bytes())).context("--context-hex is not hex")?),
            (None, None) => None,
        };
        if let Some(c) = &ctx {
            ensure!(c.len() <= CTX_MAX, "the context is {} bytes; FIPS 204 allows at most {CTX_MAX}", c.len());
        }
        Ok(ctx)
    }
}

fn read_stdin(what: &str) -> Result<Vec<u8>> {
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        eprintln!("(reading the {what} from standard input: end with Ctrl-D; or use --message / --in FILE)");
    }
    let mut buf = Vec::new();
    stdin.lock().read_to_end(&mut buf).with_context(|| format!("read the {what} from standard input"))?;
    Ok(buf)
}

fn strip_ws(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().copied().filter(|b| !b.is_ascii_whitespace()).collect()
}

/// Reads `len` bytes from a file holding them raw, as hex, as base64, or (public keys) as a PEM
/// SubjectPublicKeyInfo. A file of exactly `len` bytes is raw. Text that decodes is returned
/// whatever its length (a short or long signature is for the verifiers to reject); anything
/// else is returned as raw bytes.
pub fn read_encoded(path: &Path, len: usize, what: &str) -> Result<Vec<u8>> {
    let bytes = if path.as_os_str() == "-" {
        read_stdin(what)?
    } else {
        std::fs::read(path).with_context(|| format!("read the {what} from {}", path.display()))?
    };
    decode_encoded(&bytes, len).with_context(|| format!("{what} in {}", path.display()))
}

pub fn decode_encoded(bytes: &[u8], len: usize) -> Result<Vec<u8>> {
    if bytes.len() == len {
        return Ok(bytes.to_vec());
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return Ok(bytes.to_vec());
    };
    if let Some(start) = text.find("-----BEGIN PUBLIC KEY-----") {
        let body = &text[start + "-----BEGIN PUBLIC KEY-----".len()..];
        let end = body.find("-----END PUBLIC KEY-----").context("PEM without END line")?;
        let der = B64.decode(strip_ws(&body.as_bytes()[..end])).context("PEM body is not base64")?;
        let Some(raw) = der.strip_prefix(&SPKI_PREFIX[..]) else {
            bail!("the PEM key is not an ML-DSA-87 SubjectPublicKeyInfo");
        };
        ensure!(raw.len() == PK_LEN, "the PEM key holds {} bytes, expected {PK_LEN}", raw.len());
        return Ok(raw.to_vec());
    }
    let compact = strip_ws(bytes);
    if !compact.is_empty() && compact.len().is_multiple_of(2) && compact.iter().all(u8::is_ascii_hexdigit) {
        return Ok(hex::decode(&compact)?);
    }
    if let Ok(decoded) = B64.decode(&compact) {
        return Ok(decoded);
    }
    Ok(bytes.to_vec())
}

/// "SHA-256 1a2b3c4d…": a short digest for dialogs and logs.
pub fn short_digest(bytes: &[u8]) -> String {
    format!("SHA-256 {}…", hex::encode(&Sha256::digest(bytes)[..8]))
}

/// The verifiers selected with `--only` (comma-separated ids), or all of them.
pub fn select_verifiers(only: &[String], with_openssl: bool) -> Result<Vec<Box<dyn Verifier>>> {
    let all = all_verifiers(with_openssl);
    if only.is_empty() {
        return Ok(all);
    }
    let known: Vec<&str> = all.iter().map(|v| v.info().id).collect();
    for id in only {
        if !known.contains(&id.as_str()) {
            if id == "openssl" && with_openssl {
                bail!("--only openssl: no OpenSSL 3.5 or later found (set PQSE_OPENSSL or `brew install openssl@3`)");
            }
            bail!("unknown verifier {id:?}; known: {}", known.join(", "));
        }
    }
    Ok(all.into_iter().filter(|v| only.iter().any(|id| id == v.info().id)).collect())
}

/// A warning for numbers measured in an unoptimized build.
pub fn warn_if_debug_build() {
    if cfg!(debug_assertions) {
        eprintln!(
            "note: UNOPTIMIZED BUILD: timings are not representative (cargo run --release, or \
             cargo install --locked --path crates/pqse)"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pq_backends::SIG_LEN;

    #[test]
    fn encodings() {
        let sig: Vec<u8> = (0..SIG_LEN).map(|i| (i * 7) as u8).collect();
        assert_eq!(decode_encoded(&sig, SIG_LEN).unwrap(), sig);
        let hexed = format!("{}\n", hex::encode(&sig));
        assert_eq!(decode_encoded(hexed.as_bytes(), SIG_LEN).unwrap(), sig);
        let b64 = format!("{}\n", B64.encode(&sig));
        assert_eq!(decode_encoded(b64.as_bytes(), SIG_LEN).unwrap(), sig);
        // Not text, wrong length: passed through for the verifiers to reject.
        let short = vec![0xffu8; 10];
        assert_eq!(decode_encoded(&short, SIG_LEN).unwrap(), short);

        let pk: [u8; PK_LEN] = std::array::from_fn(|i| (i * 13) as u8);
        let pem = pqse::adapters::spki_pem(&pk);
        assert_eq!(decode_encoded(pem.as_bytes(), PK_LEN).unwrap(), pk.to_vec());
    }
}
