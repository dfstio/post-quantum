//! ML-DSA-87 (FIPS 204, security category 5) from five Rust-callable implementations, behind
//! one small interface. They come from four lineages: ml-dsa-lean derives from RustCrypto's
//! structure. The interface:
//!
//! - [`mldsa87::Verifier`]: verify (public key, message, context, signature) and say why not;
//! - [`mldsa87::SeedSigner`]: derive the key pair from the 32-byte FIPS 204 seed ξ and sign,
//!   deterministically, with caller-chosen randomness, or hedged.
//!
//! [`p384`] has the same for ECDSA on P-384, from two implementations, and [`composite`] joins
//! both algorithms into the composite keys and signatures of RFC 10073.
//!
//! The `pqse` crate adds Apple CryptoKit (and the Secure Enclave as a signer) to the same
//! interfaces, so that every signature can be checked by every implementation.
//!
//! With the `testkit` feature the crate also carries the shared test material: Wycheproof
//! vectors, the C2SP accumulated test, RFC 10073's vector, the cross-verification matrices and
//! signature mutators.

pub mod common;
pub mod composite;
pub mod mldsa87;
pub mod p384;

#[cfg(feature = "testkit")]
pub mod testkit;

/// ML-DSA-87 public key size (pkEncode), bytes.
pub const PK_LEN: usize = 2592;
/// ML-DSA-87 signature size (sigEncode), bytes.
pub const SIG_LEN: usize = 4627;
/// FIPS 204 key generation seed ξ, bytes.
pub const SEED_LEN: usize = 32;
/// Longest context string FIPS 204 allows, bytes.
pub const CTX_MAX: usize = 255;

/// DER prefix of an ML-DSA-87 SubjectPublicKeyInfo (RFC 9881): SEQUENCE { SEQUENCE { OID
/// 2.16.840.1.101.3.4.3.19 }, BIT STRING { 0 unused bits, key } }. Checked against the
/// `publicKeyDer` fields of the Wycheproof vectors.
pub const SPKI_PREFIX: [u8; 22] = [
    0x30, 0x82, 0x0a, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13, 0x03, 0x82,
    0x0a, 0x21, 0x00,
];

/// The SubjectPublicKeyInfo DER of a raw ML-DSA-87 public key.
pub fn spki_der(pk: &[u8; PK_LEN]) -> Vec<u8> {
    [&SPKI_PREFIX[..], &pk[..]].concat()
}
