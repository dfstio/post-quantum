//! `pqse list`, `pqse delete`, `pqse pubkey`.

use std::io::{IsTerminal, Write};
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use comfy_table::{Cell, Color};

use pq_backends::composite::Half;
use pqse::apple::{ErrorKind, SeError, blob};
use pqse::key::{KeyType, LayoutError};
use pqse::keystore::fingerprint;

use super::{EXIT_ERROR, EXIT_FAIL, EXIT_OK, Global};
use crate::report::new_table;

#[derive(clap::Args)]
pub struct ListArgs {}

/// Lists keys. Each key file is checked as `KeyRecord::open` does, and a key that passes is
/// loaded through the Secure Enclave (no dialog) to check that the blob yields the stored public
/// key. Its enforced policy is read from the blob's ACL. A key file from another Mac or user, or
/// with a blob in a layout pqse does not know, is not opened. After an error that is not about one
/// key (the Secure Enclave unreachable, for example), the remaining keys are listed without being
/// opened: they would fail the same way. If the error came from the P-384 half of a composite key,
/// that goes for the composite keys only.
pub fn list(g: &Global, _a: ListArgs) -> Result<u8> {
    let ks = g.keystore()?;
    let entries = ks.list()?;
    if entries.is_empty() {
        println!("No keys in {}. Create one with: pqse keygen <label> --auth <policy>", ks.dir().display());
        return Ok(EXIT_OK);
    }
    let mut t = new_table(&[
        "label",
        "algorithm",
        "policy (declared)",
        "protection (declared)",
        "enforced by the Secure Enclave (key blob)",
        "created",
        "public key",
        "check",
    ]);
    let mut problems = 0;
    // The half that had an error the remaining keys with such a half would share.
    let mut stopped: Option<Half> = None;
    for entry in entries {
        let rec = match entry {
            Ok(r) => r,
            Err(e) => {
                problems += 1;
                t.add_row(vec![Cell::new("?"), Cell::new(format!("{e:#}")).fg(Color::Red)]);
                continue;
            }
        };
        let unknown_layout = (!blob::unchecked()).then_some("its blob is not in a layout pqse knows");
        let (enforced, mismatch, unusable) = match rec.blobs().map(|b| b.layout()) {
            Ok(Ok(l)) => (
                format!("{}; {}", l.sign.describe(), l.protection),
                l.sign.policy() != rec.policy_declared || l.protection != rec.protection,
                None,
            ),
            Ok(Err(LayoutError::HalvesDiffer(e))) => (e, true, Some("its halves are not protected alike")),
            Ok(Err(LayoutError::Unknown(e))) => (format!("unknown blob layout: {e}"), true, unknown_layout),
            Err(e) => (format!("{e:#}"), true, unknown_layout),
        };
        let check = match (stopped, rec.key_type()) {
            (Some(half), Ok(kind)) if kind.halves().contains(&half) => {
                Err("not opened: skipped after the error above".to_owned())
            }
            (_, Err(e)) => Err(format!("not opened: {e:#}")),
            (_, Ok(_)) => {
                if let Err(e) = rec.check_origin() {
                    Err(format!("not opened: {e:#}"))
                } else if let Some(why) = unusable {
                    Err(format!("not opened: {why}"))
                } else {
                    rec.open().map(|_| ()).map_err(|e| {
                        if let Some(se) = e.downcast_ref::<SeError>().filter(|se| !is_expected_refusal(se.kind)) {
                            stopped = Some(se.half.unwrap_or(Half::MlDsa87));
                        }
                        format!("{e:#}")
                    })
                }
            }
        };
        if mismatch || check.is_err() {
            problems += 1;
        }
        t.add_row(vec![
            Cell::new(&rec.label),
            Cell::new(match rec.key_type() {
                Ok(KeyType::Composite) => "ML-DSA-87 + P-384",
                _ => &rec.algorithm,
            }),
            Cell::new(rec.policy_declared),
            Cell::new(rec.protection),
            Cell::new(if mismatch { format!("{enforced} (MISMATCH)") } else { enforced }).fg(if mismatch {
                Color::Red
            } else {
                Color::Reset
            }),
            Cell::new(&rec.created_at),
            Cell::new(rec.stored_public_key().map(|pk| fingerprint(&pk)).unwrap_or_else(|e| format!("{e:#}"))),
            match check {
                Ok(()) => Cell::new("ok").fg(Color::Green),
                Err(e) => Cell::new(e).fg(Color::Red),
            },
        ]);
    }
    println!("{t}");
    println!("Keystore: {}", ks.dir().display());
    if problems > 0 {
        println!("{problems} key(s) with problems.");
        return Ok(EXIT_ERROR);
    }
    Ok(EXIT_OK)
}

/// Errors after which `list` goes on to the next key: a refusal of this key (by the Secure Enclave
/// or by pqse), or `Locked` or `InteractionNotAllowed`, kept in case a locked screen gives them.
/// With the screen locked, a `when-unlocked` key without authentication still opened (measured);
/// only signing failed. Any other error is taken as one the remaining keys would share.
fn is_expected_refusal(kind: ErrorKind) -> bool {
    matches!(kind, ErrorKind::KeyInvalid | ErrorKind::Locked | ErrorKind::InteractionNotAllowed)
}

#[derive(clap::Args)]
pub struct DeleteArgs {
    /// Key label
    label: String,

    /// Do not ask for confirmation
    #[arg(long)]
    yes: bool,
}

pub fn delete(g: &Global, a: DeleteArgs) -> Result<u8> {
    let ks = g.keystore()?;
    let rec = ks.load(&a.label)?;
    let fp = rec.stored_public_key().map(|pk| fingerprint(&pk)).unwrap_or_default();
    if !a.yes {
        if !std::io::stdin().is_terminal() {
            bail!("refusing to delete '{}' without --yes (standard input is not a terminal)", a.label);
        }
        eprint!("Delete key '{}' ({}, {fp})? [y/N] ", a.label, rec.policy_declared);
        std::io::stderr().flush()?;
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        if !matches!(answer.trim(), "y" | "Y" | "yes") {
            println!("Not deleted.");
            return Ok(EXIT_FAIL);
        }
    }
    let path = ks.delete(&a.label)?;
    println!("Deleted {}.", path.display());
    println!(
        "The Secure Enclave keeps no list of keys, so nothing was erased inside it: any copy of this \
         key file (a backup, Time Machine) still signs on this Mac."
    );
    Ok(EXIT_OK)
}

#[derive(Clone, Copy, clap::ValueEnum)]
pub enum Format {
    /// Raw bytes: 2592 (pkEncode), or 2689 of a composite key
    Raw,
    Hex,
    Base64,
    /// SubjectPublicKeyInfo. OpenSSL reads the one of an ML-DSA-87 key, not of a composite key
    Pem,
}

#[derive(clap::Args)]
pub struct PubkeyArgs {
    /// Key label
    label: String,

    #[arg(long, value_enum, default_value_t = Format::Pem)]
    format: Format,

    /// Write to FILE instead of standard output
    #[arg(short, long, value_name = "FILE")]
    out: Option<PathBuf>,
}

/// Exports the public key derived from the Secure Enclave blob (not the stored copy, though the
/// two are checked to be equal).
pub fn pubkey(g: &Global, a: PubkeyArgs) -> Result<u8> {
    let ks = g.keystore()?;
    let key = ks.load(&a.label)?.open()?;
    let pk = key.public_key();
    let bytes = match a.format {
        Format::Raw => pk.to_vec(),
        Format::Hex => format!("{}\n", hex::encode(pk)).into_bytes(),
        Format::Base64 => format!("{}\n", B64.encode(pk)).into_bytes(),
        Format::Pem => key.public_key_pem().into_bytes(),
    };
    match &a.out {
        Some(path) => {
            std::fs::write(path, &bytes).with_context(|| format!("write {}", path.display()))?;
            eprintln!("Wrote {} ({} bytes, {}).", path.display(), bytes.len(), fingerprint(pk));
        }
        None => {
            let mut out = std::io::stdout();
            if matches!(a.format, Format::Raw) && out.is_terminal() {
                bail!("raw binary output to a terminal: use --out FILE or another --format");
            }
            out.write_all(&bytes)?;
        }
    }
    Ok(EXIT_OK)
}
