//! RustCrypto `p384`. Inside this crate the library is `::p384`: the module has the same name.

use ::p384::ecdsa::signature::{Signer as _, Verifier as _};
use ::p384::ecdsa::{DerSignature, SigningKey, VerifyingKey};

use super::{Info, PK_LEN, SK_LEN, SignError, Signer, Verdict, Verifier, check_public_key, reject_reason};

pub struct RustCrypto;

static INFO: Info = Info {
    id: "rustcrypto",
    name: "RustCrypto p384",
    version: "p384 0.14.0",
    language: "Rust",
    lineage: "RustCrypto",
    assurance: "upstream: tested against NIST and Wycheproof vectors; README: never independently audited",
};

impl Verifier for RustCrypto {
    fn info(&self) -> &'static Info {
        &INFO
    }

    fn verify(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> Verdict {
        let point = match check_public_key(pk) {
            Ok(p) => p,
            Err(why) => return Verdict::Reject(why),
        };
        let Ok(key) = VerifyingKey::from_sec1_bytes(point) else {
            return Verdict::Reject("P-384 public key is not a point on the curve".to_owned());
        };
        let Ok(signature) = DerSignature::from_bytes(sig) else {
            return Verdict::Reject(match reject_reason(sig) {
                r if r.starts_with("P-384") => r,
                _ => "signature is not DER of two 48-byte integers".to_owned(),
            });
        };
        match key.verify(msg, &signature) {
            Ok(()) => Verdict::Accept,
            Err(_) => Verdict::Reject(reject_reason(sig)),
        }
    }
}

impl Signer for RustCrypto {
    fn info(&self) -> &'static Info {
        &INFO
    }

    fn public_key(&self, sk: &[u8; SK_LEN]) -> Result<[u8; PK_LEN], SignError> {
        let point = key(sk)?.verifying_key().to_sec1_point(false);
        let bytes = point.as_bytes();
        bytes.try_into().map_err(|_| SignError::Failed(format!("public key of {} bytes", bytes.len())))
    }

    /// Deterministic (RFC 6979).
    fn sign(&self, sk: &[u8; SK_LEN], msg: &[u8]) -> Result<Vec<u8>, SignError> {
        let sig: DerSignature = key(sk)?.try_sign(msg).map_err(|e| SignError::Failed(format!("try_sign: {e}")))?;
        Ok(sig.as_bytes().to_vec())
    }
}

fn key(sk: &[u8; SK_LEN]) -> Result<SigningKey, SignError> {
    SigningKey::from_slice(sk).map_err(|_| SignError::Failed("not a P-384 private key (0 or too large)".to_owned()))
}
