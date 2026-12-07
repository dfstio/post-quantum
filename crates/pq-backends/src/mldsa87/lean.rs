//! `ml-dsa-lean`: safe Rust whose translation to Lean 4 (Charon/Aeneas) is proved never to
//! panic and to compute exactly FIPS 204.
//!
//! The one-shot functions use up to ~200 KiB of stack (signing) and ~130 KiB (verification),
//! measured upstream: call them from the main thread or a `std` thread (2 MiB default), not
//! from small-stack callbacks.

use ml_dsa_lean::api::{keygen_87, sign_87, verify_87};

use super::{CtxSupport, Info, Rnd, SeedSigner, SignError, SignerCaps, Verdict, Verifier, reject_reason, rnd_bytes};
use crate::{CTX_MAX, PK_LEN, SIG_LEN};

pub struct Lean;

static INFO: Info = Info {
    id: "lean",
    name: "ml-dsa-lean",
    version: "ml-dsa-lean 0.3.0",
    language: "Rust (proved in Lean 4)",
    lineage: "RustCrypto-derived structure, rewritten for proof",
    assurance: "upstream: Lean proofs of no panics and functional equality with FIPS 204; forbid(unsafe_code)",
};

impl Verifier for Lean {
    fn info(&self) -> &'static Info {
        &INFO
    }

    fn ctx_support(&self) -> CtxSupport {
        CtxSupport::Full
    }

    fn verify(&self, pk: &[u8], msg: &[u8], ctx: Option<&[u8]>, sig: &[u8]) -> Verdict {
        let (Ok(pk_arr), Ok(sig_arr)) = (<&[u8; PK_LEN]>::try_from(pk), <&[u8; SIG_LEN]>::try_from(sig)) else {
            return Verdict::Reject(reject_reason(pk, ctx, sig));
        };
        if verify_87(pk_arr, msg, ctx.unwrap_or(&[]), sig_arr) {
            Verdict::Accept
        } else {
            Verdict::Reject(reject_reason(pk, ctx, sig))
        }
    }
}

impl SeedSigner for Lean {
    fn info(&self) -> &'static Info {
        &INFO
    }

    fn caps(&self) -> SignerCaps {
        SignerCaps { deterministic: true, explicit_rnd: true, ctx: CtxSupport::Full }
    }

    fn public_key(&self, seed: &[u8; 32]) -> Result<Box<[u8; PK_LEN]>, SignError> {
        let (pk, _sk) = keygen_87(seed);
        Ok(Box::new(pk))
    }

    fn sign(&self, seed: &[u8; 32], msg: &[u8], ctx: Option<&[u8]>, rnd: Rnd) -> Result<Box<[u8; SIG_LEN]>, SignError> {
        let ctx = ctx.unwrap_or(&[]);
        if ctx.len() > CTX_MAX {
            return Err(SignError::Failed(format!("context is {} bytes, more than {CTX_MAX}", ctx.len())));
        }
        let r = rnd_bytes(rnd)?;
        let (_pk, sk) = keygen_87(seed);
        sign_87(&sk, msg, ctx, &r)
            .map(Box::new)
            .ok_or_else(|| SignError::Failed("sign_87 returned None (κ budget exhausted)".to_owned()))
    }
}
