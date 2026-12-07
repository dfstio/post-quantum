//! Mutated signatures, messages, contexts and keys: every verifier must reject every one, and
//! "no context" must equal "empty context".

use pq_backends::mldsa87::{Rnd, SeedSigner, seed_signers, verifiers};
use pq_backends::testkit::{self, Failures, context_for, mutate, random_array, random_bytes, random_len, refs};

#[test]
fn mutations_are_rejected_everywhere() {
    let signers = seed_signers();
    let vs = verifiers();
    let mut rng = testkit::rng("negative", 4);
    let cases = testkit::count("PQ_NEGATIVE", 20, 100);
    let mut report = mutate::NegativeReport::default();
    let mut f = Failures::default();
    for i in 0..cases {
        let signer: &dyn SeedSigner = signers[i % signers.len()].as_ref();
        let ctx = if signer.caps().ctx.allows(Some(b"x")) { context_for(i, &mut rng) } else { None };
        let seed: [u8; 32] = random_array(&mut rng);
        let other: [u8; 32] = random_array(&mut rng);
        let len = random_len(&mut rng, 4096);
        let msg = random_bytes(&mut rng, len);
        let rnd = if signer.caps().deterministic { Rnd::Deterministic } else { Rnd::Hedged };
        let pk = signer.public_key(&seed).expect("keygen");
        let other_pk = signer.public_key(&other).expect("keygen");
        let sig = signer.sign(&seed, &msg, ctx.as_deref(), rnd).expect("sign");
        mutate::check_absent_equals_empty(&refs(&vs), pk.as_slice(), &msg, ctx.as_deref(), sig.as_slice(), &mut f);
        let muts =
            mutate::mutations(pk.as_slice(), &msg, ctx.as_deref(), sig.as_slice(), other_pk.as_slice(), 8, &mut rng);
        mutate::check_rejected(&refs(&vs), &muts, &mut report);
    }
    eprint!("{}", report.summary());
    f.assert_none("absent vs empty context");
    report.failures.assert_none("negative");
}
