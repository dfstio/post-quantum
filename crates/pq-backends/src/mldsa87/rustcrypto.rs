//! RustCrypto `ml-dsa`.

use ml_dsa::{B32, EncodedVerifyingKey, ExpandedSigningKey, MlDsa87, Seed, Signature, VerifyingKey};

use super::{CtxSupport, Info, Rnd, SeedSigner, SignError, SignerCaps, Verdict, Verifier, boxed, rnd_bytes};
use crate::{CTX_MAX, PK_LEN, SIG_LEN};

pub struct RustCrypto;

static INFO: Info = Info {
    id: "rustcrypto",
    name: "RustCrypto ml-dsa",
    version: "ml-dsa 0.1.2",
    language: "Rust",
    lineage: "RustCrypto",
    assurance: "upstream: tested against NIST vectors; README: never independently audited",
};

impl Verifier for RustCrypto {
    fn info(&self) -> &'static Info {
        &INFO
    }

    fn ctx_support(&self) -> CtxSupport {
        CtxSupport::Full
    }

    fn verify(&self, pk: &[u8], msg: &[u8], ctx: Option<&[u8]>, sig: &[u8]) -> Verdict {
        let Ok(enc) = EncodedVerifyingKey::<MlDsa87>::try_from(pk) else {
            return Verdict::Reject(format!("public key is {} bytes, expected {PK_LEN}", pk.len()));
        };
        let vk = VerifyingKey::<MlDsa87>::decode(&enc);
        let Ok(sig) = Signature::<MlDsa87>::try_from(sig) else {
            return Verdict::Reject(if sig.len() == SIG_LEN {
                "signature does not decode (hint encoding or ‖z‖∞ bound)".to_owned()
            } else {
                format!("signature is {} bytes, expected {SIG_LEN}", sig.len())
            });
        };
        let ctx = ctx.unwrap_or(&[]);
        if vk.verify_with_context(msg, ctx, &sig) {
            Verdict::Accept
        } else if ctx.len() > CTX_MAX {
            Verdict::Reject(format!("context is {} bytes, more than {CTX_MAX}", ctx.len()))
        } else {
            Verdict::Reject("signature does not verify".to_owned())
        }
    }
}

impl SeedSigner for RustCrypto {
    fn info(&self) -> &'static Info {
        &INFO
    }

    fn caps(&self) -> SignerCaps {
        SignerCaps { deterministic: true, explicit_rnd: true, ctx: CtxSupport::Full }
    }

    fn public_key(&self, seed: &[u8; 32]) -> Result<Box<[u8; PK_LEN]>, SignError> {
        let sk = Box::new(ExpandedSigningKey::<MlDsa87>::from_seed(&Seed::from(*seed)));
        boxed(sk.verifying_key().encode().as_slice())
    }

    fn sign(&self, seed: &[u8; 32], msg: &[u8], ctx: Option<&[u8]>, rnd: Rnd) -> Result<Box<[u8; SIG_LEN]>, SignError> {
        let ctx = ctx.unwrap_or(&[]);
        if ctx.len() > CTX_MAX {
            return Err(SignError::Failed(format!("context is {} bytes, more than {CTX_MAX}", ctx.len())));
        }
        let sk = Box::new(ExpandedSigningKey::<MlDsa87>::from_seed(&Seed::from(*seed)));
        let sig = match rnd {
            Rnd::Deterministic => {
                sk.sign_deterministic(msg, ctx).map_err(|e| SignError::Failed(format!("sign_deterministic: {e}")))?
            }
            // ML-DSA.Sign (Algorithm 2) is Sign_internal over M' = 0 || |ctx| || ctx || M.
            Rnd::Explicit(_) | Rnd::Hedged => {
                let r = rnd_bytes(rnd)?;
                let header = [0u8, ctx.len() as u8];
                sk.sign_internal(&[&header, ctx, msg], &B32::from(r))
            }
        };
        boxed(sig.encode().as_slice())
    }
}
