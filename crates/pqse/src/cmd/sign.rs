//! `pqse sign`: sign with a Secure Enclave key, trying without a dialog first.

use std::io::Write;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;

use pq_backends::{mldsa87, p384};
use pqse::adapters::{CryptoKit, Verifiers};
use pqse::apple::{AccessPolicy, AuthContext, ErrorKind, MAX_MESSAGE_LEN, SeError};
use pqse::key::KeyType;

use super::{ContextInput, EXIT_FAIL, EXIT_OK, Global, MessageInput, print_se_error_detail, short_digest};
use crate::report::{format_duration, run_verifiers};

/// Watchdog for operations that must not show a dialog: if one appears anyway, it is canceled.
pub const SILENT_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(clap::Args)]
pub struct Args {
    /// Key label
    label: String,

    #[command(flatten)]
    message: MessageInput,

    #[command(flatten)]
    context: ContextInput,

    /// Write the raw signature (4627 bytes; composite: at most 4731) to FILE [default: base64 on
    /// standard output]
    #[arg(short, long, value_name = "FILE")]
    out: Option<PathBuf>,

    /// Never show an authentication dialog: if the key does not sign without one, exit 1
    #[arg(long)]
    no_prompt: bool,

    /// Dialog text, shown as "pqse is trying to REASON" [default: names the message size and
    /// digest, and the key]
    #[arg(long, value_name = "REASON")]
    reason: Option<String>,

    /// Seconds to wait for the dialog to be answered
    #[arg(long, default_value_t = 60, value_name = "SECS")]
    timeout: u64,
}

/// Errors that are a "no" from the user or the system rather than a malfunction: exit 1.
pub fn is_refusal(kind: ErrorKind) -> bool {
    matches!(
        kind,
        ErrorKind::InteractionNotAllowed
            | ErrorKind::UserCanceled
            | ErrorKind::AuthFailed
            | ErrorKind::PasswordFallbackChosen
            | ErrorKind::Timeout
    )
}

fn default_reason(msg: &[u8], kind: KeyType, label: &str) -> String {
    format!("sign {} bytes ({}) with {} key '{label}'", msg.len(), short_digest(msg), kind.name())
}

pub fn run(g: &Global, a: Args) -> Result<u8> {
    let ks = g.keystore()?;
    let rec = ks.load(&a.label)?;
    let kind = rec.key_type()?;
    // Read and check every input first, so that a bad one fails before any dialog.
    let msg = a.message.read()?;
    // The halves of a composite key sign a hash of the message: its length does not matter.
    ensure!(
        msg.len() <= MAX_MESSAGE_LEN || kind == KeyType::Composite,
        "the message is {} bytes; pqse signs at most {MAX_MESSAGE_LEN} (1 MiB, the longest message measured \
         with the Secure Enclave). To sign a larger file, sign its SHA-256 digest.",
        msg.len()
    );
    let ctx = a.context.read()?;
    let ctx = ctx.as_deref();
    let key = rec.open()?;

    // First without any dialog: a key that needs no authentication signs here, and a key that
    // needs it is refused at once (LA -1004) without showing anything.
    let start = Instant::now();
    let sig = match key.sign(&msg, ctx, &AuthContext::non_interactive(), Some(SILENT_TIMEOUT)) {
        Ok(sig) => {
            eprintln!(
                "Signed without authentication in {} (key '{}' needs none).",
                format_duration(start.elapsed()),
                a.label
            );
            sig
        }
        Err(e) if e.kind == ErrorKind::InteractionNotAllowed => {
            // A key without authentication is refused like this only where no dialog could help
            // (a locked screen, no GUI session): no dialog is requested for it.
            if matches!(key.layout().map(|l| l.sign.policy()), Ok(AccessPolicy::None)) {
                eprintln!("Not signed: {e}");
                eprintln!("  note: key '{}' needs no authentication, so a dialog would not help", a.label);
                print_se_error_detail(&e);
                return Ok(EXIT_FAIL);
            }
            if a.no_prompt {
                eprintln!("Not signed, no dialog allowed (--no-prompt): {e}");
                print_se_error_detail(&e);
                return Ok(EXIT_FAIL);
            }
            eprintln!("Secure Enclave refused silent signing ({}) → requesting authentication…", e.code());
            let reason = a.reason.clone().unwrap_or_else(|| default_reason(&msg, kind, &a.label));
            let auth = AuthContext::prompting(&reason);
            let start = Instant::now();
            match key.sign_prompting(&msg, ctx, &auth, &reason, Duration::from_secs(a.timeout)) {
                Ok((sig, dialogs)) => {
                    eprintln!("Authenticated and signed in {}.", format_duration(start.elapsed()));
                    if dialogs > 1 {
                        eprintln!("  note: the P-384 half needed a dialog of its own");
                    }
                    sig
                }
                Err(e) => return refused(&e),
            }
        }
        Err(e) => return refused(&e),
    };

    // The signature leaves pqse only if two unrelated implementations accept it: for a composite
    // key, two for each half.
    let checkers = Verifiers {
        mldsa: vec![Box::new(CryptoKit), Box::new(mldsa87::RustCrypto)],
        p384: vec![Box::new(CryptoKit), Box::new(p384::RustCrypto)],
    };
    let checks = run_verifiers(kind, &checkers, key.public_key(), &msg, ctx, &sig);
    for c in &checks {
        if !c.verdict.is_accept() {
            let what = match kind {
                KeyType::MlDsa87 => "signature".to_owned(),
                KeyType::Composite => format!("signature ({} half)", c.half),
            };
            bail!(
                "the Secure Enclave's {what} failed verification by {}: {} {}",
                c.version,
                c.verdict.label(),
                c.verdict.reason()
            );
        }
    }
    match &checks[..] {
        [apple, rust] => eprintln!(
            "Verified by {} and {}. ML-DSA-87 signing is randomized: signing again gives different bytes.",
            apple.id, rust.version
        ),
        [apple, rust, _, rust_p384] => eprintln!(
            "Both halves verified, by {} and by RustCrypto ({}, {}). Signing is randomized: signing again gives \
             different bytes.",
            apple.id, rust.version, rust_p384.version
        ),
        _ => bail!("the signature was checked by {} implementations, not by two for each half", checks.len()),
    }

    match &a.out {
        Some(path) => {
            std::fs::write(path, &sig).with_context(|| format!("write {}", path.display()))?;
            eprintln!("Wrote {} ({} bytes).", path.display(), sig.len());
        }
        None => writeln!(std::io::stdout(), "{}", B64.encode(&sig))?,
    }
    Ok(EXIT_OK)
}

/// Prints why signing did not happen; exit 1 for a refusal, error (exit 2) otherwise.
fn refused(e: &SeError) -> Result<u8> {
    if is_refusal(e.kind) {
        eprintln!("Not signed: {e}");
        print_se_error_detail(e);
        return Ok(EXIT_FAIL);
    }
    // main() prints the error chain and the hint.
    Err(anyhow::Error::new(e.clone()).context("not signed"))
}
