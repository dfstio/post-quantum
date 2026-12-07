//! C2SP/CCTV accumulated ML-DSA test (github.com/C2SP/CCTV, ML-DSA/accumulated):
//!
//! ```text
//! s = SHAKE128(); a = SHAKE128()
//! for i in range(N):
//!     seed = read(s, 32)
//!     public_key = keygen(seed);                               write(a, public_key)
//!     signature = sign_deterministic(seed, message="", context=""); write(a, signature)
//!     if not verify(public_key, signature): error
//! result = read(a, 32)
//! ```
//!
//! One 32-byte answer stands for N key generations and N signatures, so large N are cheap to
//! check. Here every (public key, signature) pair is also checked by every verifier.

use shake::{ExtendableOutput, Shake128, Update, XofReader};

use super::Failures;
use crate::mldsa87::{Rnd, SeedSigner, Verifier, public_key_caught, sign_caught, verify_caught};

/// Published ML-DSA-87 answers (CCTV README).
pub const EXPECTED: &[(usize, &str)] = &[
    (100, "8c3ad714777622b8f21ce31bb35f71394f23bc0fcf3c78ace5d608990f3b061b"),
    (10_000, "80a8cf39317f7d0be0e24972c51ac152bd2a3e09bc0c32ce29dd82c4e7385e60"),
    (60_000_000, "011166e9d5032c9bdc5c9bbb5dbb6c86df1c3d9bf3570b65ebae942dd9830057"),
];

pub fn expected(iterations: usize) -> Option<&'static str> {
    EXPECTED.iter().find(|(n, _)| *n == iterations).map(|(_, h)| *h)
}

/// Runs the accumulated test with `signer` and returns the hex result. Signing failures and
/// any verifier not accepting a pair are recorded in `f`.
pub fn run(signer: &dyn SeedSigner, verifiers: &[&dyn Verifier], iterations: usize, f: &mut Failures) -> String {
    let mut source = Shake128::default().finalize_xof();
    let mut acc = Shake128::default();
    let id = signer.info().id;
    for i in 0..iterations {
        let mut seed = [0u8; 32];
        source.read(&mut seed);
        let pk = match public_key_caught(signer, &seed) {
            Ok(pk) => pk,
            Err(e) => {
                f.push(format!("{id} iteration {i}: keygen failed: {e}"));
                return String::new();
            }
        };
        acc.update(pk.as_slice());
        let sig = match sign_caught(signer, &seed, b"", Some(b""), Rnd::Deterministic) {
            Ok(sig) => sig,
            Err(e) => {
                f.push(format!("{id} iteration {i}: signing failed: {e}"));
                return String::new();
            }
        };
        acc.update(sig.as_slice());
        for v in verifiers {
            let verdict = verify_caught(*v, pk.as_slice(), b"", Some(b""), sig.as_slice());
            if !verdict.is_accept() {
                f.push(format!("{id} iteration {i}: {} {} {}", v.info().id, verdict.label(), verdict.reason()));
            }
        }
    }
    let mut out = [0u8; 32];
    acc.finalize_xof().read(&mut out);
    hex::encode(out)
}
