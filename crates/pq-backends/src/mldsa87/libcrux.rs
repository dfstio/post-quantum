//! Cryspen `libcrux-ml-dsa` (portable build).

use libcrux_ml_dsa::VerificationError;
use libcrux_ml_dsa::ml_dsa_87::{MLDSA87Signature, MLDSA87VerificationKey, generate_key_pair, sign, verify};

use super::{CtxSupport, Info, Rnd, SeedSigner, SignError, SignerCaps, Verdict, Verifier, reject_reason, rnd_bytes};
use crate::{PK_LEN, SIG_LEN};

pub struct Libcrux;

static INFO: Info = Info {
    id: "libcrux",
    name: "libcrux-ml-dsa",
    version: "libcrux-ml-dsa 0.0.12",
    language: "Rust",
    lineage: "Cryspen libcrux",
    assurance: "upstream: field arithmetic, NTT and serialization verified with hax/F*",
};

impl Verifier for Libcrux {
    fn info(&self) -> &'static Info {
        &INFO
    }

    fn ctx_support(&self) -> CtxSupport {
        CtxSupport::Full
    }

    fn verify(&self, pk: &[u8], msg: &[u8], ctx: Option<&[u8]>, sig: &[u8]) -> Verdict {
        let (Ok(pk_arr), Ok(sig_arr)) = (<[u8; PK_LEN]>::try_from(pk), <[u8; SIG_LEN]>::try_from(sig)) else {
            return Verdict::Reject(reject_reason(pk, ctx, sig));
        };
        let vk = MLDSA87VerificationKey::new(pk_arr);
        let s = MLDSA87Signature::new(sig_arr);
        match verify(&vk, msg, ctx.unwrap_or(&[]), &s) {
            Ok(()) => Verdict::Accept,
            Err(e) => Verdict::Reject(
                match e {
                    VerificationError::MalformedHintError => "malformed hint",
                    VerificationError::SignerResponseExceedsBoundError => "‖z‖∞ exceeds the bound",
                    VerificationError::CommitmentHashesDontMatchError => "commitment hash mismatch",
                    VerificationError::VerificationContextTooLongError => "context longer than 255 bytes",
                }
                .to_owned(),
            ),
        }
    }
}

impl SeedSigner for Libcrux {
    fn info(&self) -> &'static Info {
        &INFO
    }

    fn caps(&self) -> SignerCaps {
        SignerCaps { deterministic: true, explicit_rnd: true, ctx: CtxSupport::Full }
    }

    fn public_key(&self, seed: &[u8; 32]) -> Result<Box<[u8; PK_LEN]>, SignError> {
        let kp = generate_key_pair(*seed);
        Ok(Box::new(*kp.verification_key.as_ref()))
    }

    fn sign(&self, seed: &[u8; 32], msg: &[u8], ctx: Option<&[u8]>, rnd: Rnd) -> Result<Box<[u8; SIG_LEN]>, SignError> {
        let r = rnd_bytes(rnd)?;
        let kp = generate_key_pair(*seed);
        let sig = sign(&kp.signing_key, msg, ctx.unwrap_or(&[]), r).map_err(|e| SignError::Failed(format!("{e:?}")))?;
        Ok(Box::new(*sig.as_ref()))
    }
}
