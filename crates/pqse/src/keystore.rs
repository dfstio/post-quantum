//! Key files: one JSON per key in `~/Library/Application Support/pqse/keys/` (directory 0700,
//! files 0600), or `--keystore` / `$PQSE_KEYSTORE`.
//!
//! A file holds the Secure Enclave key blob plus metadata. Opening a key checks that the file was
//! made on this Mac by this user, that the blob is in a layout pqse knows
//! ([`crate::apple::blob`]), and that the public key inside the blob is the stored one.
//! Then macOS derives the public key from the blob, which must match too. The policy that
//! will actually be enforced is read from the blob's ACL, not from the metadata.
//!
//! Version 1 files hold ML-DSA-87 keys. Version 2 files hold composite keys: `public_key` is the
//! whole composite public key, and `p384` has the blob of the second half. Both blobs are checked
//! as above, and both halves must be protected alike.
//!
//! Deleting a file forgets the key; copies of the file (backups) keep working on this Mac.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::apple::{AccessPolicy, Protection, blob};
use crate::key::{Blobs, KeyType, LayoutError, SeKey};

/// The version of the key files for a type of key.
fn format_version(kind: KeyType) -> u32 {
    match kind {
        KeyType::MlDsa87 => 1,
        KeyType::Composite => 2,
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KeyRecord {
    pub version: u32,
    /// [`KeyType::algorithm`].
    pub algorithm: String,
    pub label: String,
    /// RFC 3339, UTC.
    pub created_at: String,
    /// The policy requested at creation. Informational: see [`crate::apple::blob`] for the one
    /// the Secure Enclave enforces.
    pub policy_declared: AccessPolicy,
    pub ac_flags: String,
    pub protection: Protection,
    /// Raw public key (pkEncode; for a composite key followed by the P-384 point), base64.
    pub public_key: String,
    pub public_key_sha256: String,
    /// `SecureEnclave.MLDSA87.PrivateKey.dataRepresentation`, base64.
    pub se_blob: String,
    pub se_blob_len: usize,
    /// The P-384 half of a composite key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p384: Option<P384Record>,
    /// The hardware UUID of the Mac that made the key (`gethostuuid`). A key file without it is
    /// refused (`check_origin`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_uuid: Option<String>,
    /// The user that made the key. A key file without it is refused (`check_origin`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct P384Record {
    /// The key blob as the Security framework returns it (`kSecAttrTokenOID`), base64.
    pub se_blob: String,
    pub se_blob_len: usize,
}

impl KeyRecord {
    pub fn new(label: &str, policy: AccessPolicy, protection: Protection, key: &SeKey) -> Result<Self> {
        let blobs = key.blobs();
        Ok(KeyRecord {
            version: format_version(key.key_type()),
            algorithm: key.key_type().algorithm().to_owned(),
            label: label.to_owned(),
            created_at: rfc3339_now(),
            policy_declared: policy,
            ac_flags: policy.swift_flags().to_owned(),
            protection,
            public_key: B64.encode(key.public_key()),
            public_key_sha256: hex::encode(Sha256::digest(key.public_key())),
            se_blob: B64.encode(&blobs.mldsa),
            se_blob_len: blobs.mldsa.len(),
            p384: blobs.p384.map(|b| P384Record { se_blob: B64.encode(&b), se_blob_len: b.len() }),
            host_uuid: Some(host_uuid()?),
            uid: Some(current_uid()),
        })
    }

    /// The type of the key. The file's version, its algorithm and whether it has a P-384 half must
    /// agree on it.
    pub fn key_type(&self) -> Result<KeyType> {
        let kind = self.type_by_halves();
        ensure!(
            self.version == format_version(kind) && self.algorithm == kind.algorithm(),
            "key '{}': its file contradicts itself (format version {}, algorithm {}, {} P-384 half)",
            self.label,
            self.version,
            self.algorithm,
            if self.p384.is_some() { "with a" } else { "no" }
        );
        Ok(kind)
    }

    fn type_by_halves(&self) -> KeyType {
        if self.p384.is_some() { KeyType::Composite } else { KeyType::MlDsa87 }
    }

    pub fn blobs(&self) -> Result<Blobs> {
        let decode = |blob: &str, len: usize, what: &str| {
            let blob = B64.decode(blob).with_context(|| format!("{what} is not base64"))?;
            ensure!(blob.len() == len, "{what} is {} bytes, {what}_len says {len}", blob.len());
            Ok(blob)
        };
        Ok(Blobs {
            mldsa: decode(&self.se_blob, self.se_blob_len, "se_blob")?,
            p384: self.p384.as_ref().map(|p| decode(&p.se_blob, p.se_blob_len, "p384.se_blob")).transpose()?,
        })
    }

    /// The public key as stored (not yet checked against the blob).
    pub fn stored_public_key(&self) -> Result<Vec<u8>> {
        let pk = B64.decode(&self.public_key).context("public_key is not base64")?;
        let expected = self.type_by_halves().public_key_len();
        ensure!(pk.len() == expected, "public_key is {} bytes, expected {expected}", pk.len());
        Ok(pk)
    }

    /// Checks the file (see the module documentation), then loads the key into the Secure Enclave
    /// (no dialog), which must give the stored public key.
    pub fn open(&self) -> Result<SeKey> {
        self.key_type()?;
        self.check_origin()?;
        let blobs = self.blobs()?;
        let stored = self.stored_public_key()?;
        match blobs.layout() {
            Ok(layout) => ensure!(
                layout.public_key == stored,
                "key '{}': the blob holds public key {}, the file says {}; the key file was modified",
                self.label,
                fingerprint(&layout.public_key),
                fingerprint(&stored)
            ),
            Err(LayoutError::HalvesDiffer(e)) => bail!("key '{}': {e}", self.label),
            Err(LayoutError::Unknown(_)) if blob::unchecked() => {}
            Err(LayoutError::Unknown(e)) => {
                bail!("key '{}': its key blob is not in a layout pqse knows: {e}", self.label)
            }
        }
        SeKey::load(blobs, &stored).with_context(|| format!("the Secure Enclave cannot load key '{}'", self.label))
    }

    /// Refuses a key file made on another Mac or by another user (its blob was wrapped for
    /// another Secure Enclave or user), and one that does not say which Mac and user made it.
    pub fn check_origin(&self) -> Result<()> {
        let theirs = self
            .host_uuid
            .as_deref()
            .ok_or_else(|| anyhow!("key '{}': its file does not say which Mac made it", self.label))?;
        let ours = host_uuid()?;
        ensure!(
            theirs.eq_ignore_ascii_case(&ours),
            "key '{}' was made on another Mac; it cannot sign here (key files are tied to the Mac that made them)",
            self.label
        );
        let theirs =
            self.uid.ok_or_else(|| anyhow!("key '{}': its file does not say which user made it", self.label))?;
        let ours = current_uid();
        ensure!(
            theirs == ours,
            "key '{}' was made by another user (uid {theirs}; you are uid {ours}); key files are tied to \
             the user that made them",
            self.label
        );
        Ok(())
    }
}

/// This Mac's hardware UUID (`gethostuuid`), as text.
pub fn host_uuid() -> Result<String> {
    #[repr(C)]
    struct Timespec {
        tv_sec: i64,
        tv_nsec: i64,
    }
    unsafe extern "C" {
        fn gethostuuid(id: *mut u8, wait: *const Timespec) -> i32;
    }
    let mut id = [0u8; 16];
    let wait = Timespec { tv_sec: 5, tv_nsec: 0 };
    // SAFETY: `id` has the 16 bytes of a uuid_t, and `wait` is a valid timespec.
    let rc = unsafe { gethostuuid(id.as_mut_ptr(), &wait) };
    ensure!(rc == 0, "cannot read this Mac's hardware UUID: {}", std::io::Error::last_os_error());
    let h = hex::encode_upper(id);
    Ok(format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..]))
}

/// The user running pqse.
pub fn current_uid() -> u32 {
    unsafe extern "C" {
        fn getuid() -> u32;
    }
    // SAFETY: getuid takes nothing and cannot fail.
    unsafe { getuid() }
}

/// "SHA256:ab12cd34…" over the raw public key (of a composite key: both halves): first 16 bytes,
/// grouped.
pub fn fingerprint(pk: &[u8]) -> String {
    let h = hex::encode(&Sha256::digest(pk)[..16]);
    let groups: Vec<&str> = (0..h.len()).step_by(8).map(|i| &h[i..i + 8]).collect();
    format!("SHA256:{}", groups.join(":"))
}

pub struct Keystore {
    dir: PathBuf,
}

impl Keystore {
    /// The key directory, created (0700) if missing.
    pub fn open(dir: Option<PathBuf>) -> Result<Self> {
        let dir = match dir {
            Some(d) => d,
            None => {
                let home = std::env::var_os("HOME").context("HOME is not set")?;
                PathBuf::from(home).join("Library/Application Support/pqse/keys")
            }
        };
        if !dir.exists() {
            fs::create_dir_all(&dir).with_context(|| format!("create {}", dir.display()))?;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        }
        ensure!(dir.is_dir(), "{} is not a directory", dir.display());
        Ok(Keystore { dir })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn path(&self, label: &str) -> Result<PathBuf> {
        check_label(label)?;
        Ok(self.dir.join(format!("{label}.json")))
    }

    pub fn exists(&self, label: &str) -> Result<bool> {
        Ok(self.path(label)?.exists())
    }

    /// Writes a new key file (0600); refuses to overwrite.
    pub fn save(&self, rec: &KeyRecord) -> Result<PathBuf> {
        let path = self.path(&rec.label)?;
        let json = serde_json::to_vec_pretty(rec)?;
        let mut f =
            OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path).with_context(|| {
                match path.exists() {
                    true => format!("key '{}' already exists ({})", rec.label, path.display()),
                    false => format!("create {}", path.display()),
                }
            })?;
        f.write_all(&json)?;
        f.write_all(b"\n")?;
        f.sync_all()?;
        Ok(path)
    }

    pub fn load(&self, label: &str) -> Result<KeyRecord> {
        let path = self.path(label)?;
        let bytes = fs::read(&path).with_context(|| match path.exists() {
            false => format!("no key '{label}' in {} (see `pqse list`)", self.dir.display()),
            true => format!("read {}", path.display()),
        })?;
        let rec: KeyRecord = serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))?;
        ensure!((1..=2).contains(&rec.version), "{}: unknown format version {}", path.display(), rec.version);
        ensure!(rec.label == label, "{}: file is for label '{}'", path.display(), rec.label);
        Ok(rec)
    }

    /// All keys, sorted by label. Unreadable files are reported, not skipped silently.
    pub fn list(&self) -> Result<Vec<Result<KeyRecord>>> {
        let mut labels: Vec<String> = fs::read_dir(&self.dir)?
            .filter_map(|e| e.ok())
            .filter_map(|e| e.file_name().to_str().and_then(|n| n.strip_suffix(".json")).map(str::to_owned))
            .collect();
        labels.sort();
        Ok(labels.iter().map(|l| self.load(l)).collect())
    }

    pub fn delete(&self, label: &str) -> Result<PathBuf> {
        let path = self.path(label)?;
        fs::remove_file(&path).with_context(|| format!("delete {}", path.display()))?;
        Ok(path)
    }
}

/// Labels become file names: letters, digits, `.`, `_`, `-`; 1 to 64 characters; no leading dot.
pub fn check_label(label: &str) -> Result<()> {
    let ok = !label.is_empty()
        && label.len() <= 64
        && !label.starts_with('.')
        && label.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    ensure!(ok, "invalid label {label:?}: use 1-64 letters, digits, '.', '_' or '-', not starting with '.'");
    Ok(())
}

fn rfc3339_now() -> String {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels() {
        for ok in ["alice", "a", "key-1", "k.v_2", &"x".repeat(64)] {
            assert!(check_label(ok).is_ok(), "{ok}");
        }
        for bad in ["", ".hidden", "a/b", "../x", "a b", "é", &"x".repeat(65)] {
            assert!(check_label(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn timestamp_shape() {
        let t = rfc3339_now();
        assert_eq!(t.len(), 20, "{t}");
        assert!(t.starts_with("20") && t.ends_with('Z'), "{t}");
    }

    #[test]
    fn host_uuid_shape() {
        let u = host_uuid().expect("gethostuuid");
        assert_eq!(u.len(), 36, "{u}");
        assert_eq!(u.matches('-').count(), 4, "{u}");
        assert_eq!(host_uuid().unwrap(), u, "stable");
    }

    #[test]
    fn fingerprint_shape() {
        let f = fingerprint(&[0u8; 2592]);
        assert!(f.starts_with("SHA256:") && f.matches(':').count() == 4, "{f}");
    }
}
