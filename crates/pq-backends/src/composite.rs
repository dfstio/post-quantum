//! Composite signatures of RFC 10073, algorithm `id-MLDSA87-ECDSA-P384-SHA512`: one key and one
//! signature made of an ML-DSA-87 half and a P-384 half. A signature is valid only if both
//! halves are.
//!
//! Both halves sign the same derived value, the *message representative*
//!
//! ```text
//! M' = "CompositeAlgorithmSignatures2025" ‖ Label ‖ len(ctx) ‖ ctx ‖ SHA-512(M)
//! ```
//!
//! ML-DSA-87 with the [`LABEL`] as its context string, ECDSA as it is (it hashes M' with
//! SHA-384). So a half taken out of a composite signature is not an ML-DSA-87 or ECDSA signature
//! of M. `ctx` is the caller's context string, the one plain ML-DSA-87 would take.
//!
//! Keys and signatures are plain concatenations, ML-DSA-87 first:
//!
//! | | ML-DSA-87 | P-384 | together |
//! |---|---|---|---|
//! | public key | 2592 bytes | uncompressed point, 97 bytes | [`PK_LEN`] = 2689 |
//! | signature | 4627 bytes | DER, at most 104 bytes | at most [`SIG_MAX`] = 4731 |
//! | private key | seed ξ, 32 bytes | `ECPrivateKey` DER, 64 bytes | [`SK_LEN`] = 96 |
//!
//! The module does no cryptography of its own besides SHA-512: every half is signed and verified
//! by one of the implementations in [`mldsa87`] and [`p384`].
//!
//! What a composite signature is not: strongly unforgeable (RFC 10073, section 9.2.2). Whoever
//! has a valid signature can make another valid one for the same message, through ECDSA's second
//! form (r, n − s) or by mixing the halves of two signatures. Signature bytes identify nothing.

use sha2::{Digest, Sha512};

use crate::common::{SignError, Verdict};
use crate::{CTX_MAX, SEED_LEN, mldsa87, p384};

/// The algorithm's name in RFC 10073.
pub const ALGORITHM: &str = "id-MLDSA87-ECDSA-P384-SHA512";
/// The fixed start of every message representative.
pub const PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";
/// The algorithm's label: part of the message representative, and the context string of the
/// ML-DSA-87 half.
pub const LABEL: &[u8; 33] = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512";

/// Composite public key size, bytes.
pub const PK_LEN: usize = crate::PK_LEN + p384::PK_LEN;
/// The longest composite signature, bytes. The P-384 half is DER, so most are a little shorter.
pub const SIG_MAX: usize = crate::SIG_LEN + p384::SIG_MAX;
/// Composite private key size (software keys), bytes.
pub const SK_LEN: usize = SEED_LEN + EC_PRIVATE_KEY_LEN;

/// DER prefix of the composite SubjectPublicKeyInfo: SEQUENCE { SEQUENCE { OID
/// 1.3.6.1.5.5.7.6.49 }, BIT STRING { 0 unused bits, key } }. Checked against the certificate in
/// RFC 10073's test vectors.
pub const SPKI_PREFIX: [u8; 21] = [
    0x30, 0x82, 0x0a, 0x92, 0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x31, 0x03, 0x82, 0x0a,
    0x82, 0x00,
];

/// The SubjectPublicKeyInfo DER of a composite public key.
pub fn spki_der(pk: &[u8; PK_LEN]) -> Vec<u8> {
    [&SPKI_PREFIX[..], &pk[..]].concat()
}

/// Joins the two halves of a public key.
pub fn join_public_key(mldsa: &[u8; crate::PK_LEN], p384: &[u8; p384::PK_LEN]) -> Box<[u8; PK_LEN]> {
    let mut pk = Box::new([0u8; PK_LEN]);
    let (a, b) = pk.split_at_mut(crate::PK_LEN);
    a.copy_from_slice(mldsa);
    b.copy_from_slice(p384);
    pk
}

/// Joins the two halves of a signature.
pub fn join_signature(mldsa: &[u8; crate::SIG_LEN], p384: &[u8]) -> Vec<u8> {
    [&mldsa[..], p384].concat()
}

/// M', what both halves sign for message `msg` and context `ctx` (no context is the empty one).
/// An error for a context over 255 bytes, whose length does not fit in M'.
pub fn message_representative(msg: &[u8], ctx: Option<&[u8]>) -> Result<Vec<u8>, String> {
    let ctx = ctx.unwrap_or(&[]);
    let len = u8::try_from(ctx.len()).map_err(|_| format!("context is {} bytes, more than {CTX_MAX}", ctx.len()))?;
    Ok([&PREFIX[..], &LABEL[..], &[len], ctx, &Sha512::digest(msg)[..]].concat())
}

/// One half of a composite key or signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Half {
    MlDsa87,
    P384,
}

impl Half {
    pub const BOTH: [Half; 2] = [Half::MlDsa87, Half::P384];

    pub fn name(self) -> &'static str {
        match self {
            Half::MlDsa87 => "ML-DSA-87",
            Half::P384 => "P-384",
        }
    }
}

impl std::fmt::Display for Half {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// A public key, message, context and signature, taken apart for the verifiers of each half.
///
/// Key and signature are cut at the fixed length of the ML-DSA-87 half. If one is too short or
/// too long, a half has the wrong length, and the verifiers of that half reject it.
pub struct Parts<'a> {
    mldsa_pk: &'a [u8],
    p384_pk: &'a [u8],
    mldsa_sig: &'a [u8],
    p384_sig: &'a [u8],
    /// M', or why there is none.
    representative: Result<Vec<u8>, String>,
}

impl<'a> Parts<'a> {
    pub fn new(pk: &'a [u8], msg: &[u8], ctx: Option<&[u8]>, sig: &'a [u8]) -> Self {
        let (mldsa_pk, p384_pk) = pk.split_at(pk.len().min(crate::PK_LEN));
        let (mldsa_sig, p384_sig) = sig.split_at(sig.len().min(crate::SIG_LEN));
        Parts { mldsa_pk, p384_pk, mldsa_sig, p384_sig, representative: message_representative(msg, ctx) }
    }

    /// The ML-DSA-87 half's verdict. `Unsupported` from an implementation that takes no context
    /// string: the half always has one, the label.
    pub fn verify_mldsa(&self, v: &dyn mldsa87::Verifier) -> Verdict {
        match &self.representative {
            Ok(m) => mldsa87::verify_caught(v, self.mldsa_pk, m, Some(&LABEL[..]), self.mldsa_sig),
            Err(why) => Verdict::Reject(why.clone()),
        }
    }

    /// The P-384 half's verdict.
    pub fn verify_p384(&self, v: &dyn p384::Verifier) -> Verdict {
        match &self.representative {
            Ok(m) => p384::verify_caught(v, self.p384_pk, m, self.p384_sig),
            Err(why) => Verdict::Reject(why.clone()),
        }
    }
}

/// The verdict on a composite signature from the verdicts on its halves: accepted only if both
/// halves are. A panic counts first (it is always a failure), then a rejection, then a half that
/// could not be judged. The reason names the half.
pub fn combine(mldsa: Verdict, p384: Verdict) -> Verdict {
    let reasons = |wanted: fn(&Verdict) -> bool| {
        let named: Vec<String> = [(Half::MlDsa87, &mldsa), (Half::P384, &p384)]
            .into_iter()
            .filter(|(_, v)| wanted(v))
            .map(|(half, v)| format!("{half} half: {}", v.reason()))
            .collect();
        (!named.is_empty()).then(|| named.join("; "))
    };
    if let Some(why) = reasons(|v| matches!(v, Verdict::Panic(_))) {
        Verdict::Panic(why)
    } else if let Some(why) = reasons(Verdict::is_reject) {
        Verdict::Reject(why)
    } else if let Some(why) = reasons(|v| matches!(v, Verdict::Unsupported(_))) {
        Verdict::Unsupported(why)
    } else {
        Verdict::Accept
    }
}

/// Verifies a composite signature with one implementation per half. Both halves are always
/// checked, and both must be accepted ([`combine`]).
pub fn verify(
    mldsa: &dyn mldsa87::Verifier,
    p384: &dyn p384::Verifier,
    pk: &[u8],
    msg: &[u8],
    ctx: Option<&[u8]>,
    sig: &[u8],
) -> Verdict {
    let parts = Parts::new(pk, msg, ctx, sig);
    combine(parts.verify_mldsa(mldsa), parts.verify_p384(p384))
}

/// A composite private key held in software (the Secure Enclave has its own, in `pqse`).
#[derive(Clone, PartialEq, Eq)]
pub struct SecretKey {
    /// The FIPS 204 seed ξ.
    pub mldsa_seed: [u8; SEED_LEN],
    /// The P-384 scalar, big-endian.
    pub p384: [u8; p384::SK_LEN],
}

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretKey(..)")
    }
}

/// What comes before and after the scalar in an `ECPrivateKey` (RFC 5915) for P-384 without the
/// optional public key, the one form RFC 10073 allows:
/// `SEQUENCE { INTEGER 1, OCTET STRING { 48 bytes }, [0] { OID 1.3.132.0.34 } }`.
const EC_PRIVATE_KEY: ([u8; 7], [u8; 9]) =
    ([0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30], [0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22]);
const EC_PRIVATE_KEY_LEN: usize = 7 + p384::SK_LEN + 9;

/// The `ECPrivateKey` DER of a P-384 private key, without the optional public key.
pub(crate) fn ec_private_key(sk: &[u8; p384::SK_LEN]) -> Vec<u8> {
    [&EC_PRIVATE_KEY.0[..], &sk[..], &EC_PRIVATE_KEY.1[..]].concat()
}

impl SecretKey {
    /// The RFC's serialization: ξ ‖ `ECPrivateKey`, 96 bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        [&self.mldsa_seed[..], &ec_private_key(&self.p384)].concat()
    }

    /// Reads the RFC's serialization. `ECPrivateKey` must have the one form the RFC allows.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        let (seed, ec) = bytes
            .split_first_chunk::<SEED_LEN>()
            .filter(|_| bytes.len() == SK_LEN)
            .ok_or_else(|| format!("composite private key is {} bytes, expected {SK_LEN}", bytes.len()))?;
        let scalar = ec
            .strip_prefix(&EC_PRIVATE_KEY.0)
            .and_then(|rest| rest.strip_suffix(&EC_PRIVATE_KEY.1))
            .and_then(|scalar| scalar.try_into().ok())
            .ok_or("the P-384 half is not an ECPrivateKey for secp384r1 without a public key")?;
        Ok(SecretKey { mldsa_seed: *seed, p384: scalar })
    }

    /// The public key, derived with one implementation per half.
    pub fn public_key(
        &self,
        mldsa: &dyn mldsa87::SeedSigner,
        p384: &dyn p384::Signer,
    ) -> Result<Box<[u8; PK_LEN]>, SignError> {
        let a = mldsa87::public_key_caught(mldsa, &self.mldsa_seed)?;
        let b = p384::public_key_caught(p384, &self.p384)?;
        Ok(join_public_key(&a, &b))
    }

    /// Signs `msg` with one implementation per half (ML-DSA-87 hedged). Fails as a whole if
    /// either half fails.
    pub fn sign(
        &self,
        mldsa: &dyn mldsa87::SeedSigner,
        p384: &dyn p384::Signer,
        msg: &[u8],
        ctx: Option<&[u8]>,
    ) -> Result<Vec<u8>, SignError> {
        let m = message_representative(msg, ctx).map_err(SignError::Failed)?;
        let a = mldsa87::sign_caught(mldsa, &self.mldsa_seed, &m, Some(&LABEL[..]), mldsa87::Rnd::Hedged)?;
        let b = p384::sign_caught(p384, &self.p384, &m)?;
        Ok(join_signature(&a, &b))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::Info;

    /// A library with a bug: every call panics.
    struct Broken;

    impl mldsa87::Verifier for Broken {
        fn info(&self) -> &'static Info {
            panic!("bug")
        }
        fn ctx_support(&self) -> mldsa87::CtxSupport {
            panic!("bug")
        }
        fn verify(&self, _: &[u8], _: &[u8], _: Option<&[u8]>, _: &[u8]) -> Verdict {
            panic!("bug")
        }
    }

    impl mldsa87::SeedSigner for Broken {
        fn info(&self) -> &'static Info {
            panic!("bug")
        }
        fn caps(&self) -> mldsa87::SignerCaps {
            panic!("bug")
        }
        fn public_key(&self, _: &[u8; SEED_LEN]) -> Result<Box<[u8; crate::PK_LEN]>, SignError> {
            panic!("bug")
        }
        fn sign(
            &self,
            _: &[u8; SEED_LEN],
            _: &[u8],
            _: Option<&[u8]>,
            _: mldsa87::Rnd,
        ) -> Result<Box<[u8; crate::SIG_LEN]>, SignError> {
            panic!("bug")
        }
    }

    impl p384::Verifier for Broken {
        fn info(&self) -> &'static Info {
            panic!("bug")
        }
        fn verify(&self, _: &[u8], _: &[u8], _: &[u8]) -> Verdict {
            panic!("bug")
        }
    }

    impl p384::Signer for Broken {
        fn info(&self) -> &'static Info {
            panic!("bug")
        }
        fn public_key(&self, _: &[u8; p384::SK_LEN]) -> Result<[u8; p384::PK_LEN], SignError> {
            panic!("bug")
        }
        fn sign(&self, _: &[u8; p384::SK_LEN], _: &[u8]) -> Result<Vec<u8>, SignError> {
            panic!("bug")
        }
    }

    /// The implementations of the tests below: any pair that takes a context string would do.
    const A: mldsa87::RustCrypto = mldsa87::RustCrypto;
    const B: p384::RustCrypto = p384::RustCrypto;

    /// A private key, its public key, and its signature of `b"msg"` without a context.
    fn signed() -> (SecretKey, Box<[u8; PK_LEN]>, Vec<u8>) {
        let sk = SecretKey { mldsa_seed: [1; SEED_LEN], p384: [2; p384::SK_LEN] };
        let pk = sk.public_key(&A, &B).expect("public key");
        let sig = sk.sign(&A, &B, b"msg", None).expect("signature");
        (sk, pk, sig)
    }

    #[test]
    fn sizes() {
        assert_eq!((PK_LEN, SIG_MAX, SK_LEN), (2689, 4731, 96));
        // The two lengths inside the SubjectPublicKeyInfo prefix.
        let total = SPKI_PREFIX.len() + PK_LEN;
        assert_eq!(usize::from(u16::from_be_bytes([SPKI_PREFIX[2], SPKI_PREFIX[3]])), total - 4);
        assert_eq!(usize::from(u16::from_be_bytes([SPKI_PREFIX[18], SPKI_PREFIX[19]])), PK_LEN + 1);
    }

    #[test]
    fn message_representative_layout() {
        let m = message_representative(b"msg", Some(b"ctx")).unwrap();
        assert_eq!(&m[..32], PREFIX);
        assert_eq!(&m[32..65], LABEL);
        assert_eq!(&m[65..69], b"\x03ctx");
        assert_eq!(&m[69..], &Sha512::digest(b"msg")[..]);
        // No context is the empty one, and 255 bytes is the most whose length fits.
        assert_eq!(message_representative(b"msg", None), message_representative(b"msg", Some(b"")));
        assert_eq!(message_representative(b"msg", Some(&[7; 255])).unwrap()[65], 255);
        assert!(message_representative(b"msg", Some(&[7; 256])).unwrap_err().contains("256 bytes"));
    }

    #[test]
    fn both_halves_must_accept() {
        let reject = || Verdict::Reject("no".to_owned());
        let unsupported = || Verdict::Unsupported("cannot".to_owned());
        let panic = || Verdict::Panic("bug".to_owned());
        assert_eq!(combine(Verdict::Accept, Verdict::Accept), Verdict::Accept);
        assert_eq!(combine(Verdict::Accept, reject()), Verdict::Reject("P-384 half: no".to_owned()));
        assert_eq!(combine(reject(), Verdict::Accept), Verdict::Reject("ML-DSA-87 half: no".to_owned()));
        assert_eq!(combine(reject(), reject()), Verdict::Reject("ML-DSA-87 half: no; P-384 half: no".to_owned()));
        // One half not judged: the whole is not judged, unless the other half is rejected.
        assert_eq!(combine(unsupported(), Verdict::Accept), Verdict::Unsupported("ML-DSA-87 half: cannot".to_owned()));
        assert_eq!(combine(unsupported(), reject()), Verdict::Reject("P-384 half: no".to_owned()));
        assert_eq!(combine(panic(), reject()), Verdict::Panic("ML-DSA-87 half: bug".to_owned()));
        assert_eq!(combine(Verdict::Accept, panic()), Verdict::Panic("P-384 half: bug".to_owned()));
    }

    #[test]
    fn a_panic_is_neither_an_accepted_half_nor_a_signature() {
        let (sk, pk, sig) = signed();
        let panicked = |half: Half| Verdict::Panic(format!("{half} half: bug"));
        assert_eq!(verify(&Broken, &B, &pk[..], b"msg", None, &sig), panicked(Half::MlDsa87));
        assert_eq!(verify(&A, &Broken, &pk[..], b"msg", None, &sig), panicked(Half::P384));
        let panicked = SignError::Panic("bug".to_owned());
        assert_eq!(sk.sign(&Broken, &B, b"msg", None).as_ref(), Err(&panicked));
        assert_eq!(sk.sign(&A, &Broken, b"msg", None).as_ref(), Err(&panicked));
        assert_eq!(sk.public_key(&Broken, &B).as_ref(), Err(&panicked));
        assert_eq!(sk.public_key(&A, &Broken).as_ref(), Err(&panicked));
    }

    /// RFC 10073, section 3.2: if one half cannot sign, there is no signature.
    #[test]
    fn no_signature_unless_both_halves_sign() {
        let (sk, _, _) = signed();
        // aws-lc-rs takes no context string, so it cannot make the ML-DSA-87 half.
        let e = sk.sign(&mldsa87::AwsLc, &B, b"msg", None);
        assert!(matches!(e, Err(SignError::Unsupported(_))), "{e:?}");
        // 0 is no P-384 private key.
        let e = SecretKey { p384: [0; p384::SK_LEN], ..sk }.sign(&A, &B, b"msg", None);
        assert!(matches!(e, Err(SignError::Failed(_))), "{e:?}");
    }

    #[test]
    fn secret_key_serialization() {
        let sk = SecretKey { mldsa_seed: [1; 32], p384: [2; 48] };
        let bytes = sk.to_bytes();
        assert_eq!(bytes.len(), SK_LEN);
        assert_eq!(SecretKey::from_bytes(&bytes).unwrap(), sk);
        assert!(SecretKey::from_bytes(&bytes[..95]).is_err());
        assert!(SecretKey::from_bytes(&[&bytes[..], &[0]].concat()).is_err());
        // Any other byte of the ECPrivateKey frame is another structure.
        for i in (32..39).chain(87..96) {
            let mut other = bytes.clone();
            other[i] ^= 1;
            assert!(SecretKey::from_bytes(&other).is_err(), "byte {i}");
        }
    }
}
