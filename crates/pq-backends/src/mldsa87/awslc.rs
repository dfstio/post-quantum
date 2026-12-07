//! `aws-lc-rs` (AWS-LC, whose ML-DSA is mldsa-native from the PQ Code Package).
//!
//! Its safe API has no context parameter and signs only hedged: contexts other than the empty
//! one are reported as [`Verdict::Unsupported`], never as a rejection.

use aws_lc_rs::signature::{KeyPair, ML_DSA_87, ML_DSA_87_SIGNING, PqdsaKeyPair, UnparsedPublicKey};

use super::{CtxSupport, Info, Rnd, SeedSigner, SignError, SignerCaps, Verdict, Verifier, reject_reason};
use crate::{PK_LEN, SIG_LEN};

pub struct AwsLc;

static INFO: Info = Info {
    id: "aws-lc",
    name: "aws-lc-rs",
    version: "aws-lc-rs 1.19.0",
    language: "C (AWS-LC) via Rust",
    lineage: "mldsa-native (PQ Code Package) in AWS-LC",
    assurance: "upstream: mldsa-native C proved memory-safe with CBMC; empty context only in this API",
};

const NO_CTX: &str = "aws-lc-rs has no context parameter (empty context only)";

impl Verifier for AwsLc {
    fn info(&self) -> &'static Info {
        &INFO
    }

    fn ctx_support(&self) -> CtxSupport {
        CtxSupport::EmptyOnly
    }

    fn verify(&self, pk: &[u8], msg: &[u8], ctx: Option<&[u8]>, sig: &[u8]) -> Verdict {
        if !CtxSupport::EmptyOnly.allows(ctx) {
            return Verdict::Unsupported(NO_CTX.to_owned());
        }
        // aws-lc-rs also accepts an SPKI-encoded key; this interface is about raw keys.
        if pk.len() != PK_LEN {
            return Verdict::Reject(reject_reason(pk, ctx, sig));
        }
        match UnparsedPublicKey::new(&ML_DSA_87, pk).verify(msg, sig) {
            Ok(()) => Verdict::Accept,
            Err(_) => Verdict::Reject(reject_reason(pk, ctx, sig)),
        }
    }
}

impl SeedSigner for AwsLc {
    fn info(&self) -> &'static Info {
        &INFO
    }

    fn caps(&self) -> SignerCaps {
        SignerCaps { deterministic: false, explicit_rnd: false, ctx: CtxSupport::EmptyOnly }
    }

    fn public_key(&self, seed: &[u8; 32]) -> Result<Box<[u8; PK_LEN]>, SignError> {
        let kp = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, seed)
            .map_err(|e| SignError::Failed(format!("from_seed: {e}")))?;
        super::boxed(kp.public_key().as_ref())
    }

    fn sign(&self, seed: &[u8; 32], msg: &[u8], ctx: Option<&[u8]>, rnd: Rnd) -> Result<Box<[u8; SIG_LEN]>, SignError> {
        if rnd != Rnd::Hedged {
            return Err(SignError::Unsupported("aws-lc-rs signs hedged only".to_owned()));
        }
        if !CtxSupport::EmptyOnly.allows(ctx) {
            return Err(SignError::Unsupported(NO_CTX.to_owned()));
        }
        let kp = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, seed)
            .map_err(|e| SignError::Failed(format!("from_seed: {e}")))?;
        let mut sig = Box::new([0u8; SIG_LEN]);
        let n = kp.sign(msg, &mut sig[..]).map_err(|_| SignError::Failed("sign failed".to_owned()))?;
        if n != SIG_LEN {
            return Err(SignError::Failed(format!("sign wrote {n} bytes, expected {SIG_LEN}")));
        }
        Ok(sig)
    }
}
