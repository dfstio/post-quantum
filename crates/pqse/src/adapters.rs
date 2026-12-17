//! Apple CryptoKit and the OpenSSL command line as verifiers of both algorithms, ML-DSA-87 and
//! P-384 (and CryptoKit as a signer), so they join every run of the `pq-backends` implementations.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use base64::Engine;
use pq_backends::mldsa87::{
    CtxSupport, Info, Rnd, SeedSigner, SignError, SignerCaps, Verdict, Verifier, reject_reason, verifiers,
};
use pq_backends::{CTX_MAX, PK_LEN, SIG_LEN, composite, p384};

use crate::apple::{self, ErrorKind, SeError, cryptokit};

/// Apple CryptoKit `MLDSA87` and `P384` (corecrypto), through the Swift bridge.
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
        cryptokit_verdict(cryptokit::verify(pk, msg, ctx, sig), || reject_reason(pk, ctx, sig))
    }
}

/// CryptoKit's answer as a verdict; `reason` explains a plain "invalid".
fn cryptokit_verdict(valid: Result<bool, SeError>, reason: impl Fn() -> String) -> Verdict {
    match valid {
        Ok(true) => Verdict::Accept,
        Ok(false) => Verdict::Reject(reason()),
        // What the bridge says is wrong with the input, without the name it puts in front.
        Err(e) if e.kind == ErrorKind::InvalidArgument => {
            Verdict::Reject(e.text.strip_prefix("pqse-bridge (2): ").unwrap_or(&e.text).to_owned())
        }
        Err(e) => Verdict::Reject(format!("CryptoKit refused the input: {e}")),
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

impl p384::Verifier for CryptoKit {
    fn info(&self) -> &'static Info {
        &CRYPTOKIT
    }

    fn verify(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> Verdict {
        match p384::check_public_key(pk) {
            Ok(pk) => cryptokit_verdict(apple::p384::cryptokit::verify(pk, msg, sig), || p384::reject_reason(sig)),
            Err(why) => Verdict::Reject(why),
        }
    }
}

impl p384::Signer for CryptoKit {
    fn info(&self) -> &'static Info {
        &CRYPTOKIT
    }

    fn public_key(&self, sk: &[u8; p384::SK_LEN]) -> Result<[u8; p384::PK_LEN], SignError> {
        apple::p384::cryptokit::public_key(sk).map_err(|e| SignError::Failed(e.to_string()))
    }

    fn sign(&self, sk: &[u8; p384::SK_LEN], msg: &[u8]) -> Result<Vec<u8>, SignError> {
        apple::p384::cryptokit::sign(sk, msg).map_err(|e| SignError::Failed(e.to_string()))
    }
}

/// `openssl pkeyutl -verify` from OpenSSL 3.5 or later (Homebrew's `openssl@3`; the system's
/// `/usr/bin/openssl` is LibreSSL, without ML-DSA). One process per verification: slow, used
/// for single checks and samples.
pub struct OpenSslCli {
    path: PathBuf,
    mldsa_info: &'static Info,
    p384_info: &'static Info,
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
        static INFO: OnceLock<[Info; 2]> = OnceLock::new();
        let [mldsa_info, p384_info] = INFO.get_or_init(|| {
            let version: &'static str = Box::leak(version.into_boxed_str());
            let info = |assurance| Info {
                id: "openssl",
                name: "OpenSSL CLI",
                version,
                language: "C",
                lineage: "OpenSSL",
                assurance,
            };
            [
                info("upstream: OpenSSL's own ML-DSA (3.5+); run as `openssl pkeyutl -verify`"),
                info("upstream: OpenSSL's own ECDSA; run as `openssl pkeyutl -verify`"),
            ]
        });
        Some(OpenSslCli { path, mldsa_info, p384_info })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// `openssl pkeyutl -verify` of `sig` over `msg`, with `options` added.
    fn pkeyutl(&self, key: String, msg: &[u8], sig: &[u8], options: &[String]) -> Verdict {
        let dir = match tempfile::tempdir() {
            Ok(d) => d,
            Err(e) => return Verdict::Unsupported(format!("temporary directory: {e}")),
        };
        for (name, bytes) in [("pub.pem", key.as_bytes()), ("msg.bin", msg), ("sig.bin", sig)] {
            if let Err(e) = std::fs::write(dir.path().join(name), bytes) {
                return Verdict::Unsupported(format!("write {name}: {e}"));
            }
        }
        let mut cmd = Command::new(&self.path);
        cmd.current_dir(dir.path())
            .args(["pkeyutl", "-verify", "-pubin", "-inkey", "pub.pem", "-rawin", "-in", "msg.bin"])
            .args(["-sigfile", "sig.bin"])
            .args(options);
        let out = match cmd.output() {
            Ok(o) => o,
            Err(e) => return Verdict::Unsupported(format!("run {}: {e}", self.path.display())),
        };
        let stdout = String::from_utf8_lossy(&out.stdout);
        if out.status.success() && stdout.contains("Signature Verified Successfully") {
            return Verdict::Accept;
        }
        let stderr = String::from_utf8_lossy(&out.stderr);
        let detail = stdout.lines().chain(stderr.lines()).map(str::trim).find(|l| !l.is_empty()).unwrap_or("");
        Verdict::Reject(format!("openssl: {detail}"))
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

/// PEM SubjectPublicKeyInfo of an ML-DSA-87 public key, as `openssl pkey -pubout` writes it.
pub fn spki_pem(pk: &[u8; PK_LEN]) -> String {
    pem(&pq_backends::spki_der(pk))
}

/// PEM SubjectPublicKeyInfo of a composite public key. OpenSSL does not read it.
pub fn composite_spki_pem(pk: &[u8; composite::PK_LEN]) -> String {
    pem(&composite::spki_der(pk))
}

fn pem(spki: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(spki);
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
        self.mldsa_info
    }

    fn ctx_support(&self) -> CtxSupport {
        CtxSupport::Full
    }

    fn verify(&self, pk: &[u8], msg: &[u8], ctx: Option<&[u8]>, sig: &[u8]) -> Verdict {
        let Ok(pk_arr) = <&[u8; PK_LEN]>::try_from(pk) else {
            return Verdict::Reject(reject_reason(pk, ctx, sig));
        };
        let options = match ctx.filter(|c| !c.is_empty()) {
            Some(c) => vec!["-pkeyopt".to_owned(), format!("hexcontext-string:{}", hex::encode(c))],
            None => Vec::new(),
        };
        match self.pkeyutl(spki_pem(pk_arr), msg, sig, &options) {
            Verdict::Reject(_) if ctx.is_some_and(|c| c.len() > CTX_MAX) => {
                Verdict::Reject(format!("context is {} bytes, more than {CTX_MAX}", ctx.map_or(0, <[u8]>::len)))
            }
            verdict => verdict,
        }
    }
}

impl p384::Verifier for OpenSslCli {
    fn info(&self) -> &'static Info {
        self.p384_info
    }

    fn verify(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> Verdict {
        // OpenSSL also reads the hybrid form of a point, which is as long.
        match p384::check_public_key(pk) {
            Ok(pk) => self.pkeyutl(pem(&p384::spki_der(pk)), msg, sig, &["-digest".to_owned(), "sha384".to_owned()]),
            Err(why) => Verdict::Reject(why),
        }
    }
}

/// Every ML-DSA-87 verifier in display order: CryptoKit, the five Rust implementations, and the
/// OpenSSL CLI when an OpenSSL 3.5+ is installed (and `with_openssl`).
pub fn all_verifiers(with_openssl: bool) -> Vec<Box<dyn Verifier>> {
    let mut v: Vec<Box<dyn Verifier>> = vec![Box::new(CryptoKit)];
    v.extend(verifiers());
    if with_openssl && let Some(o) = OpenSslCli::find() {
        v.push(Box::new(o));
    }
    v
}

/// Every P-384 verifier in display order: CryptoKit, two Rust libraries, and the OpenSSL CLI as in
/// [`all_verifiers`].
pub fn all_p384_verifiers(with_openssl: bool) -> Vec<Box<dyn p384::Verifier>> {
    let mut v: Vec<Box<dyn p384::Verifier>> = vec![Box::new(CryptoKit)];
    v.extend(p384::verifiers());
    if with_openssl && let Some(o) = OpenSslCli::find() {
        v.push(Box::new(o));
    }
    v
}

/// The implementations that check a signature: `p384` the second half of composite ones.
pub struct Verifiers {
    pub mldsa: Vec<Box<dyn Verifier>>,
    pub p384: Vec<Box<dyn p384::Verifier>>,
}

impl Verifiers {
    pub fn all(with_openssl: bool) -> Self {
        Verifiers { mldsa: all_verifiers(with_openssl), p384: all_p384_verifiers(with_openssl) }
    }
}
