//! `pqse`: ML-DSA-87 (FIPS 204, category 5) keys created and used inside the Apple Secure
//! Enclave, alone or joined with P-384 into composite keys (RFC 10073), with optional Touch ID,
//! and signatures checked by every implementation in [`pq_backends`] plus Apple CryptoKit and the
//! OpenSSL command line.
//!
//! - [`apple`]: the Swift bridge (Secure Enclave keys, LocalAuthentication contexts, CryptoKit);
//! - [`key`]: a key, plain or composite, and how it signs;
//! - [`adapters`]: CryptoKit and OpenSSL as [`pq_backends`] verifiers;
//! - [`keystore`]: key files.
//!
//! Needs macOS 26 or later; on other systems the crate is empty.

#[cfg(target_os = "macos")]
pub mod adapters;
#[cfg(target_os = "macos")]
pub mod apple;
#[cfg(target_os = "macos")]
pub mod key;
#[cfg(target_os = "macos")]
pub mod keystore;
