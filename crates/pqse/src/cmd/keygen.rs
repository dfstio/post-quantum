//! `pqse keygen`: create a key in the Secure Enclave and record it.

use anyhow::{Result, bail, ensure};

use pqse::apple::{self, AccessPolicy, Protection, SeMlDsa87Key};
use pqse::keystore::{KeyRecord, check_label, fingerprint};

use super::{EXIT_OK, Global};

#[derive(clap::Args)]
pub struct Args {
    /// Key name: 1-64 letters, digits, '.', '_' or '-'
    label: String,

    /// What the Secure Enclave requires before it signs (required: there is no default)
    #[arg(long, value_enum)]
    auth: AccessPolicy,

    /// When the key can be used at all
    #[arg(long, value_enum, default_value_t = Protection::WhenUnlocked)]
    protection: Protection,
}

pub fn run(g: &Global, a: Args) -> Result<u8> {
    check_label(&a.label)?;
    let ks = g.keystore()?;
    ensure!(
        !ks.exists(&a.label)?,
        "key '{}' already exists ({}); delete it first or choose another label",
        a.label,
        ks.path(&a.label)?.display()
    );

    let key = SeMlDsa87Key::generate(a.auth, a.protection)?;

    // The policy recorded in the key file is informational; the one the Secure Enclave will
    // enforce is in the key blob's ACL. Check they agree before saving.
    let enforced = match key.layout() {
        Ok(l) if l.sign.policy() == a.auth && l.protection == a.protection => l.sign.describe(),
        Ok(l) => bail!(
            "asked for '{}' / {}, but the new key blob says \"{}\" / {}; not saving it",
            a.auth,
            a.protection,
            l.sign.describe(),
            l.protection
        ),
        Err(e) => format!("unknown: the blob is not in a layout pqse knows ({e})"),
    };

    let rec = KeyRecord::new(&a.label, a.auth, a.protection, &key)?;
    let path = ks.save(&rec)?;

    println!("Created ML-DSA-87 key '{}' in the Secure Enclave", a.label);
    println!("  policy       {} {}", a.auth, a.auth.swift_flags());
    println!("  enforced     {enforced} (read from the key blob's ACL)");
    println!("  protection   {} (also read from the key blob)", a.protection);
    println!("  public key   {} bytes, {}", key.public_key().len(), fingerprint(key.public_key()));
    println!("  key blob     {} bytes, wrapped by this Mac's Secure Enclave", key.blob().len());
    println!("  file         {}", path.display());

    match a.auth {
        AccessPolicy::None => {
            let when = match a.protection {
                Protection::WhenUnlocked => "while the Mac is unlocked",
                Protection::AfterFirstUnlock => "at any time after you log in",
            };
            println!(
                "\nwarning: '{}' signs without any authentication: any process running as you can sign \
                 with it {when}. The key file is a bearer token on this Mac.",
                a.label
            );
        }
        AccessPolicy::TouchId => {
            println!("\nnote: adding or removing a fingerprint disables this key (.biometryCurrentSet).")
        }
        AccessPolicy::TouchIdAny => println!(
            "\nnote: any finger enrolled later can sign too, and enrolling a finger needs only the login password."
        ),
        AccessPolicy::UserPresence => {
            println!(
                "\nnote: the login password, or an Apple Watch paired with this Mac, is accepted instead of \
                 Touch ID (.userPresence)."
            )
        }
    }
    if a.auth.needs_biometry() {
        let b = apple::biometry();
        if !b.usable {
            println!("warning: {}: this key cannot sign until Touch ID is available.", b.describe());
        }
    }
    println!("\nNext: pqse touchid-check {}   (can it sign without you?)", a.label);
    Ok(EXIT_OK)
}
