//! The `pqse` command line: dispatch, exit codes, and input helpers shared by the commands.

use std::io::{IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail, ensure};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use clap::{Parser, Subcommand};
use sha2::{Digest, Sha256};

use pq_backends::{CTX_MAX, SPKI_PREFIX, composite};
use pqse::adapters::Verifiers;
use pqse::apple::{ErrorKind, SeError, blob};
use pqse::key::KeyType;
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
/// `list` when any key has a problem (such as a MISMATCH), `sign` when its own check rejects the
/// signature, and every `touchid-check` FAIL (a rejected signature, no answer within 15 s with
/// dialogs forbidden, or only one half of a composite key signing without the authentication the
/// key asks for).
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

Example (add --composite to keygen for a key of ML-DSA-87 and P-384 together):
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
        it only with --openssl; sign checks with CryptoKit and RustCrypto).\n\n\
        A composite key (keygen --composite, RFC 10073) adds a P-384 key that is also in the Secure \
        Enclave: its signatures are valid only if the ML-DSA-87 half and the P-384 half both are.",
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
    /// Create an ML-DSA-87 key, or a composite ML-DSA-87 and P-384 key, in the Secure Enclave.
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

/// The context string: of FIPS 204, or for a composite key the one of RFC 10073.
#[derive(clap::Args, Debug)]
#[group(id = "context-input", multiple = false)]
pub struct ContextInput {
    /// Context string as text, 0-255 bytes: a signature is valid only with the one it was made
    /// with [default: none, which equals the empty context]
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
            ensure!(
                c.len() <= CTX_MAX,
                "the context is {} bytes; FIPS 204 and RFC 10073 allow at most {CTX_MAX}",
                c.len()
            );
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

/// Reads a public key of either type: its length tells which ([`KeyType::of_public_key`]).
pub fn read_public_key(path: &Path) -> Result<Vec<u8>> {
    read_encoded(path, "public key", |bytes| KeyType::of_public_key(bytes).is_some())
}

/// Reads a signature made by a key of type `kind`.
pub fn read_signature(path: &Path, kind: KeyType) -> Result<Vec<u8>> {
    read_encoded(path, "signature", |bytes| kind.signature_len().contains(&bytes.len()))
}

/// Reads bytes from a file holding them raw, as hex, as base64, or (public keys) as a PEM
/// SubjectPublicKeyInfo. A file whose bytes have the right length (`is_raw`) is raw. Text that
/// decodes is returned whatever its length (a short or long signature is for the verifiers to
/// reject); anything else is returned as raw bytes.
fn read_encoded(path: &Path, what: &str, is_raw: impl Fn(&[u8]) -> bool) -> Result<Vec<u8>> {
    let bytes = if path.as_os_str() == "-" {
        read_stdin(what)?
    } else {
        std::fs::read(path).with_context(|| format!("read the {what} from {}", path.display()))?
    };
    decode_encoded(&bytes, is_raw).with_context(|| format!("{what} in {}", path.display()))
}

fn decode_encoded(bytes: &[u8], is_raw: impl Fn(&[u8]) -> bool) -> Result<Vec<u8>> {
    if is_raw(bytes) {
        return Ok(bytes.to_vec());
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return Ok(bytes.to_vec());
    };
    if let Some(start) = text.find("-----BEGIN PUBLIC KEY-----") {
        let body = &text[start + "-----BEGIN PUBLIC KEY-----".len()..];
        let end = body.find("-----END PUBLIC KEY-----").context("PEM without END line")?;
        let der = B64.decode(strip_ws(&body.as_bytes()[..end])).context("PEM body is not base64")?;
        for (kind, prefix) in [(KeyType::MlDsa87, &SPKI_PREFIX[..]), (KeyType::Composite, &composite::SPKI_PREFIX[..])]
        {
            if let Some(raw) = der.strip_prefix(prefix) {
                let expected = kind.public_key_len();
                ensure!(raw.len() == expected, "the PEM key holds {} bytes, expected {expected}", raw.len());
                return Ok(raw.to_vec());
            }
        }
        bail!(
            "the PEM key is not an ML-DSA-87 SubjectPublicKeyInfo, nor one of a composite key ({})",
            composite::ALGORITHM
        );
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
pub fn select_verifiers(only: &[String], with_openssl: bool) -> Result<Verifiers> {
    let mut all = Verifiers::all(with_openssl);
    if only.is_empty() {
        return Ok(all);
    }
    // Every implementation of P-384 also has one of ML-DSA-87, under the same id.
    let known: Vec<&str> = all.mldsa.iter().map(|v| v.info().id).collect();
    for id in only {
        if !known.contains(&id.as_str()) {
            if id == "openssl" && with_openssl {
                bail!("--only openssl: no OpenSSL 3.5 or later found (set PQSE_OPENSSL or `brew install openssl@3`)");
            }
            bail!("unknown verifier {id:?}; known: {}", known.join(", "));
        }
    }
    all.mldsa.retain(|v| only.iter().any(|id| id == v.info().id));
    all.p384.retain(|v| only.iter().any(|id| id == v.info().id));
    Ok(all)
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
    use pqse::adapters::{composite_spki_pem, spki_pem};

    #[test]
    fn encodings() {
        let files = tempfile::tempdir().unwrap();
        let path = files.path().join("input");
        let bytes = |n: usize| -> Vec<u8> { (0..n).map(|i| (i * 7) as u8).collect() };
        // Raw, hex and base64, as `pqse sign` and `pqse pubkey` write them.
        let check = |content: &[u8], read: &dyn Fn(&Path) -> Result<Vec<u8>>| {
            for file in [
                content.to_vec(),
                format!("{}\n", hex::encode(content)).into(),
                format!("{}\n", B64.encode(content)).into(),
            ] {
                std::fs::write(&path, &file).unwrap();
                assert!(read(&path).unwrap() == content, "{} bytes in a file of {}", content.len(), file.len());
            }
        };
        for (kind, lengths) in [(KeyType::MlDsa87, vec![4627]), (KeyType::Composite, vec![4635, 4729, 4731])] {
            for n in lengths {
                check(&bytes(n), &|p| read_signature(p, kind));
            }
            check(&bytes(kind.public_key_len()), &read_public_key);
        }
        // Not text, wrong length: passed through for the verifiers to reject.
        std::fs::write(&path, [0xff; 10]).unwrap();
        assert_eq!(read_signature(&path, KeyType::Composite).unwrap(), [0xff; 10]);

        // PEM: the algorithm's identifier says which type of key it is.
        let (plain, joined) = (bytes(2592).try_into().unwrap(), bytes(2689).try_into().unwrap());
        for (pem, pk) in [(spki_pem(&plain), &plain[..]), (composite_spki_pem(&joined), &joined[..])] {
            std::fs::write(&path, pem).unwrap();
            assert!(read_public_key(&path).unwrap() == pk);
        }
        let p384 = "-----BEGIN PUBLIC KEY-----\nMHYwEAYHKoZIzj0CAQYFK4EEACI=\n-----END PUBLIC KEY-----\n";
        std::fs::write(&path, p384).unwrap();
        assert!(format!("{:#}", read_public_key(&path).unwrap_err()).contains("not an ML-DSA-87"));
    }
}
