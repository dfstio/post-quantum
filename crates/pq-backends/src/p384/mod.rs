//! ECDSA on P-384 with SHA-384, the classical half of a [`composite`](crate::composite) key: the
//! common interface, and the two Rust-callable implementations.
//!
//! The encodings are the ones RFC 10073 prescribes. A public key is the uncompressed point
//! (0x04 ‖ X ‖ Y, 97 bytes). A signature is DER (`Ecdsa-Sig-Value`, RFC 3279): its length varies,
//! up to [`SIG_MAX`] bytes.

use crate::common::{Info, SignError, Verdict, catch_sign, catch_verdict};

mod awslc;
mod rustcrypto;

pub use awslc::AwsLc;
pub use rustcrypto::RustCrypto;

/// Public key size (uncompressed point), bytes.
pub const PK_LEN: usize = 97;
/// Private key size (big-endian scalar), bytes.
pub const SK_LEN: usize = 48;
/// The longest DER signature, bytes: a SEQUENCE of two INTEGERs of up to 49 bytes each.
pub const SIG_MAX: usize = 104;

/// DER prefix of a P-384 SubjectPublicKeyInfo (RFC 5480): SEQUENCE { SEQUENCE { OID
/// 1.2.840.10045.2.1, OID 1.3.132.0.34 }, BIT STRING { 0 unused bits, key } }. Checked against
/// the `publicKeyDer` fields of the Wycheproof vectors.
pub const SPKI_PREFIX: [u8; 23] = [
    0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00,
    0x22, 0x03, 0x62, 0x00,
];

/// The SubjectPublicKeyInfo DER of a raw P-384 public key.
pub fn spki_der(pk: &[u8; PK_LEN]) -> Vec<u8> {
    [&SPKI_PREFIX[..], &pk[..]].concat()
}

/// A P-384 ECDSA verifier. SHA-384 of `msg` is computed by the implementation.
pub trait Verifier: Send + Sync {
    fn info(&self) -> &'static Info;
    /// `pk` must be the uncompressed point and `sig` DER; anything else is rejected.
    fn verify(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> Verdict;
}

/// A P-384 ECDSA signer with a software key, given as its big-endian scalar.
pub trait Signer: Send + Sync {
    fn info(&self) -> &'static Info;
    fn public_key(&self, sk: &[u8; SK_LEN]) -> Result<[u8; PK_LEN], SignError>;
    /// The DER signature of `msg` (hashed with SHA-384).
    fn sign(&self, sk: &[u8; SK_LEN], msg: &[u8]) -> Result<Vec<u8>, SignError>;
}

/// The two Rust verifiers, in display order.
pub fn verifiers() -> Vec<Box<dyn Verifier>> {
    vec![Box::new(RustCrypto), Box::new(AwsLc)]
}

/// The two Rust signers, in display order.
pub fn signers() -> Vec<Box<dyn Signer>> {
    vec![Box::new(RustCrypto), Box::new(AwsLc)]
}

/// [`Verifier::verify`] with panics turned into [`Verdict::Panic`].
pub fn verify_caught(v: &dyn Verifier, pk: &[u8], msg: &[u8], sig: &[u8]) -> Verdict {
    catch_verdict(|| v.verify(pk, msg, sig))
}

/// [`Signer::sign`] with panics turned into [`SignError::Panic`].
pub fn sign_caught(s: &dyn Signer, sk: &[u8; SK_LEN], msg: &[u8]) -> Result<Vec<u8>, SignError> {
    catch_sign(|| s.sign(sk, msg))
}

/// [`Signer::public_key`] with panics turned into [`SignError::Panic`].
pub fn public_key_caught(s: &dyn Signer, sk: &[u8; SK_LEN]) -> Result<[u8; PK_LEN], SignError> {
    catch_sign(|| s.public_key(sk))
}

/// Refuses every public key that is not 97 bytes starting with 0x04. Each adapter calls this
/// first: some libraries also take other SEC 1 encodings of the same point (compressed, or the
/// 97-byte hybrid form that starts with 0x06 or 0x07), which RFC 10073 does not allow.
pub fn check_public_key(pk: &[u8]) -> Result<&[u8; PK_LEN], String> {
    let point: &[u8; PK_LEN] =
        pk.try_into().map_err(|_| format!("P-384 public key is {} bytes, expected {PK_LEN}", pk.len()))?;
    match point[0] {
        0x04 => Ok(point),
        other => Err(format!("P-384 public key starts with {other:#04x}, not 0x04 (uncompressed point)")),
    }
}

/// Reason text for a rejection by a library that only says "no".
pub fn reject_reason(sig: &[u8]) -> String {
    match sig.len() {
        0 => "P-384 signature is empty".to_owned(),
        n if n > SIG_MAX => format!("P-384 signature is {n} bytes, more than {SIG_MAX}"),
        _ => "signature does not verify".to_owned(),
    }
}
