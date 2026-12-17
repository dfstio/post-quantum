//! ECDSA P-384, the classical half of a composite key, through both Rust-callable libraries:
//! Wycheproof, the same public key from the same private key, and every signer against every
//! verifier.

use pq_backends::p384::{self, PK_LEN, Signer, signers, verifiers};
use pq_backends::testkit::{self, random_array, random_bytes, random_len, refs, wycheproof};

/// (verifier, tcId) pairs allowed to reject a *valid* vector, with the reason.
const ALLOW: &[wycheproof::Allow] = &[];

#[test]
fn verify_vectors() {
    let vs = verifiers();
    let report = wycheproof::run_verify_p384(&refs(&vs), ALLOW);
    eprint!("{}", report.summary());
    report.failures.assert_none("Wycheproof ECDSA P-384");
    for (id, t) in &report.per_verifier {
        assert_eq!((t.accepted_valid, t.rejected_invalid), (194, 310), "{id}");
    }
}

#[test]
fn spki_encoding_matches_wycheproof() {
    for case in wycheproof::p384_cases() {
        let pk: &[u8; PK_LEN] = case.pk.as_slice().try_into().expect("uncompressed point");
        assert_eq!(p384::spki_der(pk), case.pk_der, "tc {}", case.tc_id);
    }
}

#[test]
fn every_signature_verifies_everywhere() {
    let (signers, verifiers) = (signers(), verifiers());
    let mut rng = testkit::rng("p384_matrix", 31);
    let n = testkit::count("PQ_SIGS", 100, 1000);
    for i in 0..n {
        let sk: [u8; p384::SK_LEN] = random_array(&mut rng);
        let len = if i == 0 { 0 } else { random_len(&mut rng, 16 * 1024) };
        let msg = random_bytes(&mut rng, len);
        let pk = signers[0].public_key(&sk).expect("public key");
        for s in &signers {
            let sid = s.info().id;
            assert_eq!(s.public_key(&sk).expect("public key"), pk, "case {i}: {sid}'s public key");
            let sig = s.sign(&sk, &msg).expect("sign");
            assert!(sig.len() <= p384::SIG_MAX, "{} bytes", sig.len());
            for v in &verifiers {
                let vid = v.info().id;
                let verdict = p384::verify_caught(v.as_ref(), &pk, &msg, &sig);
                assert!(verdict.is_accept(), "case {i}: {sid} signed, {vid}: {verdict:?}");
                let other = [&msg[..], b"!"].concat();
                let verdict = p384::verify_caught(v.as_ref(), &pk, &other, &sig);
                assert!(verdict.is_reject(), "case {i}: {sid} signed, {vid} on another message: {verdict:?}");
            }
        }
    }
}

/// RFC 10073 allows one encoding of the public key. Some libraries also take the others, so the
/// adapters must refuse them.
#[test]
fn only_the_uncompressed_point_is_accepted() {
    let sk = [0x42; p384::SK_LEN];
    let pk = p384::RustCrypto.public_key(&sk).expect("public key");
    let sig = p384::RustCrypto.sign(&sk, b"message").expect("sign");
    let odd = pk[96] & 1;
    let refused: [(&str, Vec<u8>); 6] = [
        ("compressed", [&[2 + odd], &pk[1..49]].concat()),
        ("hybrid", [&[6 + odd], &pk[1..]].concat()),
        ("hybrid, wrong parity", [&[7 - odd], &pk[1..]].concat()),
        ("no prefix", pk[1..].to_vec()),
        ("SubjectPublicKeyInfo", p384::spki_der(&pk)),
        ("point at infinity", vec![0]),
    ];
    for v in verifiers() {
        let id = v.info().id;
        assert!(v.verify(&pk, b"message", &sig).is_accept(), "{id}");
        for (what, key) in &refused {
            let verdict = p384::verify_caught(v.as_ref(), key, b"message", &sig);
            assert!(verdict.is_reject(), "{id}, {what}: {verdict:?}");
        }
    }
}

/// 0 and everything from the group order up is no private key: an error, not a signature.
#[test]
fn private_keys_out_of_range_are_refused() {
    for s in signers() {
        for sk in [[0; p384::SK_LEN], [0xff; p384::SK_LEN]] {
            assert!(p384::sign_caught(s.as_ref(), &sk, b"message").is_err(), "{}", s.info().id);
            assert!(p384::public_key_caught(s.as_ref(), &sk).is_err(), "{}", s.info().id);
        }
    }
}
