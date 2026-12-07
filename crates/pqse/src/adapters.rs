//! Apple CryptoKit and the OpenSSL command line as [`Verifier`]s (and CryptoKit as a
//! [`SeedSigner`]), so they join every run of the `pq-backends` implementations.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use base64::Engine;
use pq_backends::mldsa87::{
    CtxSupport, Info, Rnd, SeedSigner, SignError, SignerCaps, Verdict, Verifier, reject_reason, verifiers,
};
use pq_backends::{CTX_MAX, PK_LEN, SIG_LEN};

use crate::apple::{ErrorKind, cryptokit};

/// Apple CryptoKit `MLDSA87` (corecrypto), through the Swift bridge.
pub struct CryptoKit;

static CRYPTOKIT: Info = Info {
    id: "cryptokit",
    name: "Apple CryptoKit",
    version: "CryptoKit (macOS system framework)",
    language: "Swift API over corecrypto (C)",
    lineage: "Apple corecrypto",
    assurance: "closed source; Apple's own implementation",
};

impl Verifier for CryptoKit {
    fn info(&self) -> &'static Info {
        &CRYPTOKIT
    }

    fn ctx_support(&self) -> CtxSupport {
        CtxSupport::Full
    }

    fn verify(&self, pk: &[u8], msg: &[u8], ctx: Option<&[u8]>, sig: &[u8]) -> Verdict {
        if pk.len() != PK_LEN || sig.len() != SIG_LEN {
            // Wrong lengths are rejected here, with the same reason text as the other verifiers.
            return Verdict::Reject(reject_reason(pk, ctx, sig));
        }
        match cryptokit::verify(pk, msg, ctx, sig) {
            Ok(true) => Verdict::Accept,
            Ok(false) => Verdict::Reject(reject_reason(pk, ctx, sig)),
            Err(e) if e.kind == ErrorKind::InvalidArgument => Verdict::Reject(e.text),
            Err(e) => Verdict::Reject(format!("CryptoKit refused the input: {e}")),
        }
    }
}

impl SeedSigner for CryptoKit {
    fn info(&self) -> &'static Info {
        &CRYPTOKIT
    }

    fn caps(&self) -> SignerCaps {
        SignerCaps { deterministic: false, explicit_rnd: false, ctx: CtxSupport::Full }
    }

    fn public_key(&self, seed: &[u8; 32]) -> Result<Box<[u8; PK_LEN]>, SignError> {
        cryptokit::public_key_from_seed(seed).map_err(|e| SignError::Failed(e.to_string()))
    }

    fn sign(&self, seed: &[u8; 32], msg: &[u8], ctx: Option<&[u8]>, rnd: Rnd) -> Result<Box<[u8; SIG_LEN]>, SignError> {
        if rnd != Rnd::Hedged {
            return Err(SignError::Unsupported("CryptoKit signs hedged only".to_owned()));
        }
        cryptokit::sign(seed, msg, ctx).map_err(|e| SignError::Failed(e.to_string()))
    }
}

/// `openssl pkeyutl -verify` from OpenSSL 3.5 or later (Homebrew's `openssl@3`; the system's
/// `/usr/bin/openssl` is LibreSSL, without ML-DSA). One process per verification: slow, used
/// for single checks and samples.
pub struct OpenSslCli {
    path: PathBuf,
    info: &'static Info,
}

impl OpenSslCli {
    /// Finds OpenSSL ≥ 3.5: `$PQSE_OPENSSL`, then Homebrew's usual paths, then `openssl` on
    /// the PATH.
    pub fn find() -> Option<Self> {
        static FOUND: OnceLock<Option<(PathBuf, String)>> = OnceLock::new();
        let (path, version) = FOUND
            .get_or_init(|| {
                let mut candidates: Vec<PathBuf> = Vec::new();
                if let Some(p) = std::env::var_os("PQSE_OPENSSL") {
                    candidates.push(p.into());
                }
                candidates.push("/opt/homebrew/opt/openssl@3/bin/openssl".into());
                candidates.push("/usr/local/opt/openssl@3/bin/openssl".into());
                candidates.push("openssl".into());
                candidates.into_iter().find_map(|p| usable_version(&p).map(|v| (p, v)))
            })
            .clone()?;
        static INFO: OnceLock<&'static Info> = OnceLock::new();
        let info = *INFO.get_or_init(|| {
            Box::leak(Box::new(Info {
                id: "openssl",
                name: "OpenSSL CLI",
                version: Box::leak(version.into_boxed_str()),
                language: "C",
                lineage: "OpenSSL",
                assurance: "upstream: OpenSSL's own ML-DSA (3.5+); run as `openssl pkeyutl -verify`",
            }))
        });
        Some(OpenSslCli { path, info })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

fn usable_version(path: &Path) -> Option<String> {
    let out = Command::new(path).arg("version").output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    let rest = text.strip_prefix("OpenSSL ")?;
    let mut nums = rest.split(|c: char| !c.is_ascii_digit()).filter(|s| !s.is_empty());
    let (major, minor): (u32, u32) = (nums.next()?.parse().ok()?, nums.next()?.parse().ok()?);
    ((major, minor) >= (3, 5)).then(|| format!("OpenSSL {}", rest.split_whitespace().next().unwrap_or("?")))
}

/// PEM SubjectPublicKeyInfo, as `openssl pkey -pubout` writes it.
pub fn spki_pem(pk: &[u8; PK_LEN]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(pq_backends::spki_der(pk));
    let mut pem = String::from("-----BEGIN PUBLIC KEY-----\n");
    for line in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
        pem.push('\n');
    }
    pem.push_str("-----END PUBLIC KEY-----\n");
    pem
}

impl Verifier for OpenSslCli {
    fn info(&self) -> &'static Info {
        self.info
    }

    fn ctx_support(&self) -> CtxSupport {
        CtxSupport::Full
    }

    fn verify(&self, pk: &[u8], msg: &[u8], ctx: Option<&[u8]>, sig: &[u8]) -> Verdict {
        let Ok(pk_arr) = <&[u8; PK_LEN]>::try_from(pk) else {
            return Verdict::Reject(reject_reason(pk, ctx, sig));
        };
        let dir = match tempfile::tempdir() {
            Ok(d) => d,
            Err(e) => return Verdict::Unsupported(format!("temporary directory: {e}")),
        };
        let files = [("pub.pem", spki_pem(pk_arr).into_bytes()), ("msg.bin", msg.to_vec()), ("sig.bin", sig.to_vec())];
        for (name, bytes) in &files {
            if let Err(e) = std::fs::write(dir.path().join(name), bytes) {
                return Verdict::Unsupported(format!("write {name}: {e}"));
            }
        }
        let mut cmd = Command::new(&self.path);
        cmd.current_dir(dir.path())
            .args(["pkeyutl", "-verify", "-pubin", "-inkey", "pub.pem", "-rawin", "-in", "msg.bin"])
            .args(["-sigfile", "sig.bin"]);
        if let Some(c) = ctx.filter(|c| !c.is_empty()) {
            cmd.arg("-pkeyopt").arg(format!("hexcontext-string:{}", hex::encode(c)));
        }
        let out = match cmd.output() {
            Ok(o) => o,
            Err(e) => return Verdict::Unsupported(format!("run {}: {e}", self.path.display())),
        };
        let stdout = String::from_utf8_lossy(&out.stdout);
        if out.status.success() && stdout.contains("Signature Verified Successfully") {
            Verdict::Accept
        } else if ctx.is_some_and(|c| c.len() > CTX_MAX) {
            Verdict::Reject(format!("context is {} bytes, more than {CTX_MAX}", ctx.map_or(0, <[u8]>::len)))
        } else {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let detail = stdout.lines().chain(stderr.lines()).map(str::trim).find(|l| !l.is_empty()).unwrap_or("");
            Verdict::Reject(format!("openssl: {detail}"))
        }
    }
}

/// Every verifier in display order: CryptoKit, the five Rust implementations, and the OpenSSL
/// CLI when an OpenSSL 3.5+ is installed (and `with_openssl`).
pub fn all_verifiers(with_openssl: bool) -> Vec<Box<dyn Verifier>> {
    let mut v: Vec<Box<dyn Verifier>> = vec![Box::new(CryptoKit)];
    v.extend(verifiers());
    if with_openssl && let Some(o) = OpenSslCli::find() {
        v.push(Box::new(o));
    }
    v
}
