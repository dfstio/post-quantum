//! C2SP/CCTV accumulated test, once per deterministic signer. `PQ_ACCUMULATED=10000` runs the
//! CI-sized variant (default 100). Each signer runs in its own test, so they run in parallel.

use pq_backends::mldsa87::{Fips204, Lean, Libcrux, RustCrypto, SeedSigner, verifiers};
use pq_backends::testkit::{self, Failures, accumulated, refs};

fn check(signer: &dyn SeedSigner) {
    let n = testkit::count("PQ_ACCUMULATED", 100, 100);
    let vs = verifiers();
    let mut f = Failures::default();
    let got = accumulated::run(signer, &refs(&vs), n, &mut f);
    f.assert_none("accumulated");
    eprintln!("{} × {n}: {got}", signer.info().id);
    match accumulated::expected(n) {
        Some(want) => assert_eq!(got, want, "{} accumulated result for {n} iterations", signer.info().id),
        None => eprintln!("no published answer for {n} iterations (known: 100, 10000, 60000000)"),
    }
}

#[test]
fn rustcrypto() {
    check(&RustCrypto);
}

#[test]
fn lean() {
    check(&Lean);
}

#[test]
fn libcrux() {
    check(&Libcrux);
}

#[test]
fn fips204() {
    check(&Fips204);
}
