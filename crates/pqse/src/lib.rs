//! `pqse`: ML-DSA-87 (FIPS 204, category 5) keys created and used inside the Apple Secure
//! Enclave through CryptoKit, with optional Touch ID, and signatures checked by every
//! implementation in [`pq_backends`] plus Apple CryptoKit and the OpenSSL command line.
//!
//! - [`apple`]: the Swift bridge (Secure Enclave keys, LocalAuthentication contexts, CryptoKit);
//! - [`adapters`]: CryptoKit and OpenSSL as [`pq_backends::mldsa87::Verifier`]s;
//! - [`keystore`]: key files.
//!
//! Needs macOS 26 or later; on other systems the crate is empty.

#[cfg(target_os = "macos")]
pub mod adapters;
#[cfg(target_os = "macos")]
pub mod apple;
#[cfg(target_os = "macos")]
pub mod keystore;
