//! `aws-lc-rs` (AWS-LC). Its ECDSA code descends from OpenSSL's, through BoringSSL; the P-384 field
//! arithmetic is its own.

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P384_SHA384_ASN1, ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair, KeyPair, UnparsedPublicKey,
};

use super::{Info, PK_LEN, SK_LEN, SignError, Signer, Verdict, Verifier, check_public_key, reject_reason};

pub struct AwsLc;

static INFO: Info = Info {
    id: "aws-lc",
    name: "aws-lc-rs",
    version: "aws-lc-rs 1.19.0",
    language: "C and assembly (AWS-LC) via Rust",
    lineage: "OpenSSL through BoringSSL; own field arithmetic",
    assurance: "upstream: the field arithmetic (s2n-bignum, or fiat-crypto where that is missing) is formally verified",
};

impl Verifier for AwsLc {
    fn info(&self) -> &'static Info {
        &INFO
    }

    fn verify(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> Verdict {
        let point = match check_public_key(pk) {
            Ok(p) => p,
            Err(why) => return Verdict::Reject(why),
        };
        match UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, point).verify(msg, sig) {
            Ok(()) => Verdict::Accept,
            Err(_) => Verdict::Reject(reject_reason(sig)),
        }
    }
}

impl Signer for AwsLc {
    fn info(&self) -> &'static Info {
        &INFO
    }

    fn public_key(&self, sk: &[u8; SK_LEN]) -> Result<[u8; PK_LEN], SignError> {
        let pair = key(sk)?;
        let bytes = pair.public_key().as_ref();
        bytes.try_into().map_err(|_| SignError::Failed(format!("public key of {} bytes", bytes.len())))
    }

    /// Randomized.
    fn sign(&self, sk: &[u8; SK_LEN], msg: &[u8]) -> Result<Vec<u8>, SignError> {
        let sig = key(sk)?.sign(&SystemRandom::new(), msg).map_err(|_| SignError::Failed("sign failed".to_owned()))?;
        Ok(sig.as_ref().to_vec())
    }
}

fn key(sk: &[u8; SK_LEN]) -> Result<EcdsaKeyPair, SignError> {
    let der = crate::composite::ec_private_key(sk);
    EcdsaKeyPair::from_private_key_der(&ECDSA_P384_SHA384_ASN1_SIGNING, &der)
        .map_err(|e| SignError::Failed(format!("not a P-384 private key: {e}")))
}
