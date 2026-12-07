//! IntegrityChain `fips204`.

use fips204::ml_dsa_87;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier as _};

use super::{CtxSupport, Info, Rnd, SeedSigner, SignError, SignerCaps, Verdict, Verifier, reject_reason, rnd_bytes};
use crate::{PK_LEN, SIG_LEN};

pub struct Fips204;

static INFO: Info = Info {
    id: "fips204",
    name: "fips204",
    version: "fips204 0.5.0",
    language: "Rust",
    lineage: "IntegrityChain fips204",
    assurance: "upstream: no unsafe; constant-time per signing attempt; fuzzed",
};

impl Verifier for Fips204 {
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
        let key = match ml_dsa_87::PublicKey::try_from_bytes(pk_arr) {
            Ok(k) => k,
            Err(e) => return Verdict::Reject(format!("public key rejected: {e}")),
        };
        if key.verify(msg, &sig_arr, ctx.unwrap_or(&[])) {
            Verdict::Accept
        } else {
            Verdict::Reject(reject_reason(pk, ctx, sig))
        }
    }
}

impl SeedSigner for Fips204 {
    fn info(&self) -> &'static Info {
        &INFO
    }

    fn caps(&self) -> SignerCaps {
        SignerCaps { deterministic: true, explicit_rnd: true, ctx: CtxSupport::Full }
    }

    fn public_key(&self, seed: &[u8; 32]) -> Result<Box<[u8; PK_LEN]>, SignError> {
        let (pk, _sk) = ml_dsa_87::KG::keygen_from_seed(seed);
        Ok(Box::new(pk.into_bytes()))
    }

    fn sign(&self, seed: &[u8; 32], msg: &[u8], ctx: Option<&[u8]>, rnd: Rnd) -> Result<Box<[u8; SIG_LEN]>, SignError> {
        let r = rnd_bytes(rnd)?;
        let (_pk, sk) = ml_dsa_87::KG::keygen_from_seed(seed);
        // `try_sign_with_seed` takes rnd (despite the name, not the key seed).
        sk.try_sign_with_seed(&r, msg, ctx.unwrap_or(&[])).map(Box::new).map_err(|e| SignError::Failed(e.to_owned()))
    }
}
