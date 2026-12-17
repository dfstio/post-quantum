//! `pqse keygen`: create a key in the Secure Enclave and record it.

use anyhow::{Result, bail, ensure};

use pqse::apple::{self, AccessPolicy, Protection, blob};
use pqse::key::{KeyLayout, KeyType, LayoutError, SeKey};
use pqse::keystore::{KeyRecord, check_label, fingerprint};

use super::{EXIT_OK, Global};

#[derive(clap::Args)]
pub struct Args {
    /// Key name: 1-64 letters, digits, '.', '_' or '-'
    label: String,

    /// What the Secure Enclave requires before it signs (required: there is no default)
    #[arg(long, value_enum)]
    auth: AccessPolicy,

    /// Make a composite key of RFC 10073 (id-MLDSA87-ECDSA-P384-SHA512): ML-DSA-87 and P-384, both
    /// in the Secure Enclave, whose signatures are valid only if both halves are
    #[arg(long)]
    composite: bool,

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

    let kind = if a.composite { KeyType::Composite } else { KeyType::MlDsa87 };
    let key = SeKey::generate(kind, a.auth, a.protection)?;

    // The policy recorded in the key file is informational; the one the Secure Enclave will
    // enforce is in the key blob's ACL. Check they agree before saving.
    let enforced = enforced(key.layout(), a.auth, a.protection, blob::unchecked())?;

    let rec = KeyRecord::new(&a.label, a.auth, a.protection, &key)?;
    let path = ks.save(&rec)?;

    println!("Created {} key '{}' in the Secure Enclave", kind.name(), a.label);
    if kind == KeyType::Composite {
        println!("  algorithm    {} (RFC 10073): ML-DSA-87 and P-384", kind.algorithm());
    }
    println!("  policy       {} {}", a.auth, a.auth.swift_flags());
    println!("  enforced     {enforced} (read from the key blob's ACL)");
    println!("  protection   {} (also read from the key blob)", a.protection);
    println!("  public key   {} bytes, {}", key.public_key().len(), fingerprint(key.public_key()));
    let blobs = key.blobs();
    match &blobs.p384 {
        None => println!("  key blob     {} bytes, wrapped by this Mac's Secure Enclave", blobs.mldsa.len()),
        Some(p384) => println!(
            "  key blobs    {} and {} bytes, wrapped by this Mac's Secure Enclave",
            blobs.mldsa.len(),
            p384.len()
        ),
    }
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

/// What the Secure Enclave will require of the new key, as its blobs say (`layout`). An error if
/// that is not what was asked for, or if the halves of a composite key differ. With `unchecked`
/// ([`blob::unchecked`]), a blob in an unknown layout is no error.
fn enforced(
    layout: Result<KeyLayout, LayoutError>,
    auth: AccessPolicy,
    protection: Protection,
    unchecked: bool,
) -> Result<String> {
    match layout {
        Ok(l) if l.sign.policy() == auth && l.protection == protection => Ok(l.sign.describe()),
        Ok(l) => bail!(
            "asked for '{auth}' / {protection}, but the new key blob says \"{}\" / {}; not saving it",
            l.sign.describe(),
            l.protection
        ),
        Err(LayoutError::Unknown(e)) if unchecked => {
            Ok(format!("unknown: the blob is not in a layout pqse knows ({e})"))
        }
        Err(e) => bail!("asked for '{auth}' / {protection}, but the new key is not that: {e}; not saving it"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqse::apple::SignConstraint;

    #[test]
    fn a_key_is_saved_only_as_asked_for() {
        let (auth, protection) = (AccessPolicy::UserPresence, Protection::WhenUnlocked);
        let says = |sign, protection| Ok(KeyLayout { sign, protection, public_key: Vec::new() });
        let asked = SignConstraint::DeviceOwnerAuthentication;
        let unknown = Err(LayoutError::Unknown("its tag is 0x6e, expected 0x04".to_owned()));

        for unchecked in [false, true] {
            let enforced = |layout| enforced(layout, auth, protection, unchecked).map_err(|e| e.to_string());
            assert_eq!(enforced(says(asked, protection)), Ok(asked.describe()));
            for layout in [
                says(SignConstraint::Always, protection),
                says(asked, Protection::AfterFirstUnlock),
                Err(LayoutError::HalvesDiffer("its halves are not protected alike".to_owned())),
            ] {
                let e = enforced(layout).expect_err("not what was asked for");
                assert!(e.starts_with("asked for 'user-presence' / when-unlocked"), "{e}");
                assert!(e.ends_with("; not saving it"), "{e}");
            }
            // PQSE_UNCHECKED_BLOBS=1 is only for blobs pqse cannot read.
            match enforced(unknown.clone()) {
                Ok(text) => assert!(unchecked && text.starts_with("unknown: "), "{text}"),
                Err(e) => assert!(!unchecked && e.ends_with("; not saving it"), "{e}"),
            }
        }
    }
}
