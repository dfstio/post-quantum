//! `pqse verify`: one signature, every implementation, a table of verdicts.

use std::path::PathBuf;

use anyhow::{Result, ensure};

use pq_backends::composite::Half;
use pqse::key::KeyType;
use pqse::keystore::fingerprint;

use super::{
    ContextInput, EXIT_ERROR, EXIT_FAIL, EXIT_OK, Global, MessageInput, read_public_key, read_signature,
    select_verifiers,
};
use crate::report::{Tally, print_verify_table, run_verifiers};

#[derive(clap::Args)]
#[command(group(clap::ArgGroup::new("public-key").required(true).args(["key", "pubkey"])))]
pub struct Args {
    /// Public key of a stored key (derived from its Secure Enclave blob, no dialog)
    #[arg(long, value_name = "LABEL")]
    key: Option<String>,

    /// Public key file: raw (2592 bytes; composite: 2689), hex, base64, or PEM SubjectPublicKeyInfo
    #[arg(long, value_name = "FILE")]
    pubkey: Option<PathBuf>,

    /// Signature file: raw (4627 bytes; composite: at most 4731), hex or base64 ("-": standard
    /// input)
    #[arg(long, value_name = "FILE")]
    sig: PathBuf,

    #[command(flatten)]
    message: MessageInput,

    #[command(flatten)]
    context: ContextInput,

    /// Only these verifiers, comma-separated (ids as in `pqse info`)
    #[arg(long, value_delimiter = ',', value_name = "IDS")]
    only: Vec<String>,

    /// Leave out the OpenSSL command line
    #[arg(long)]
    no_openssl: bool,
}

pub fn run(g: &Global, a: Args) -> Result<u8> {
    let verifiers = select_verifiers(&a.only, !a.no_openssl)?;
    let pk: Vec<u8> = match (&a.key, &a.pubkey) {
        (Some(label), _) => g.keystore()?.load(label)?.open()?.public_key().to_vec(),
        (None, Some(path)) => read_public_key(path)?,
        (None, None) => unreachable!("clap requires --key or --pubkey"),
    };
    ensure!(
        !(a.sig.as_os_str() == "-" && a.message.uses_stdin()),
        "the signature and the message cannot both come from standard input"
    );
    // A key of neither type's size is taken as an ML-DSA-87 key, which every verifier rejects.
    let known = KeyType::of_public_key(&pk);
    let kind = known.unwrap_or(KeyType::MlDsa87);
    let sig = read_signature(&a.sig, kind)?;
    let msg = a.message.read()?;
    let ctx = a.context.read()?;

    let key_desc = match known {
        Some(KeyType::MlDsa87) => fingerprint(&pk),
        Some(KeyType::Composite) => format!("{} (composite: ML-DSA-87 and P-384)", fingerprint(&pk)),
        None => format!("{} bytes (not the size of an ML-DSA-87 or composite public key)", pk.len()),
    };
    println!(
        "public key {key_desc}; message {} bytes; context {}; signature {} bytes",
        msg.len(),
        match &ctx {
            None => "none".to_owned(),
            Some(c) => format!("{} bytes", c.len()),
        },
        sig.len()
    );

    let rows = run_verifiers(kind, &verifiers, &pk, &msg, ctx.as_deref(), &sig);
    print_verify_table(kind, &rows);
    let (code, answer) = match &Tally::by_half(kind, &rows)[..] {
        [(_, t)] => answer(t),
        halves => composite_answer(halves),
    };
    println!("{answer}");
    Ok(code)
}

/// What the verdicts on one signature, or on one half of it, come to.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Finding {
    Accepted,
    Rejected,
    Disagreement,
    NotJudged,
}

fn finding(t: &Tally) -> Finding {
    match t.judged() {
        0 => Finding::NotJudged,
        n if n == t.accepted => Finding::Accepted,
        n if n == t.rejected => Finding::Rejected,
        _ => Finding::Disagreement,
    }
}

fn unsupported(t: &Tally) -> String {
    match t.unsupported {
        0 => String::new(),
        n => format!(" ({n} could not take this input)"),
    }
}

/// What all `t.judged()` implementations said of one half of a composite signature.
fn accepted_by_all(t: &Tally) -> String {
    let who = match t.judged() {
        1 => "the one implementation".to_owned(),
        n => format!("all {n} implementations"),
    };
    format!("accepted by {who} that could judge it{}", unsupported(t))
}

fn rejected_by_all(t: &Tally) -> String {
    let who = match t.judged() {
        1 => "the one implementation that could judge it".to_owned(),
        n => format!("all {n} implementations"),
    };
    format!("rejected by {who}{}", unsupported(t))
}

/// The answer for an ML-DSA-87 signature, with the exit code.
fn answer(t: &Tally) -> (u8, String) {
    let unsupported = unsupported(t);
    match finding(t) {
        Finding::NotJudged => {
            (EXIT_ERROR, format!("INCONCLUSIVE: no implementation could judge this input{unsupported}."))
        }
        Finding::Accepted => (
            EXIT_OK,
            format!("VALID: accepted by all {} implementations that could judge it{unsupported}.", t.accepted),
        ),
        Finding::Rejected => {
            (EXIT_FAIL, format!("INVALID: rejected by all {} implementations{unsupported}.", t.rejected))
        }
        Finding::Disagreement => (
            EXIT_FAIL,
            format!(
                "DISAGREEMENT: {} accepted, {} rejected, {} panicked{unsupported}. At least one implementation is \
                 wrong.",
                t.accepted, t.rejected, t.panicked
            ),
        ),
    }
}

/// The answer for a composite signature, with the exit code. It is valid only if both halves are:
/// one rejected half makes it invalid, and one half that nobody could judge leaves the answer open.
fn composite_answer(halves: &[(Half, Tally)]) -> (u8, String) {
    let details: Vec<String> = halves
        .iter()
        .map(|(half, t)| {
            let unsupported = unsupported(t);
            match finding(t) {
                Finding::NotJudged => format!("{half}: not judged{unsupported}"),
                Finding::Accepted => format!("{half}: {}", accepted_by_all(t)),
                Finding::Rejected => format!("{half}: {}", rejected_by_all(t)),
                Finding::Disagreement => format!(
                    "{half}: {} accepted, {} rejected, {} panicked{unsupported}",
                    t.accepted, t.rejected, t.panicked
                ),
            }
        })
        .collect();
    // The half with this finding, or `both`.
    let half_with = |wanted: Finding, both: &str| -> Option<String> {
        let mut names = halves.iter().filter(|(_, t)| finding(t) == wanted).map(|(half, _)| half);
        let first = names.next()?;
        Some(if names.next().is_some() { both.to_owned() } else { format!("the {first} half") })
    };
    let (code, answer) = if let Some(which) = half_with(Finding::Disagreement, "both halves") {
        (EXIT_FAIL, format!("DISAGREEMENT on {which}: at least one implementation is wrong"))
    } else if let Some(which) = half_with(Finding::Rejected, "both halves") {
        (EXIT_FAIL, format!("INVALID: rejected in {which}; a composite signature needs two valid halves"))
    } else if let Some(which) = half_with(Finding::NotJudged, "either half") {
        (EXIT_ERROR, format!("INCONCLUSIVE: no implementation could judge {which}"))
    } else {
        (EXIT_OK, "VALID: accepted in both halves".to_owned())
    };
    (code, format!("{answer}. {}.", details.join("; ")))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACCEPTED: Tally = Tally { accepted: 4, rejected: 0, unsupported: 1, panicked: 0 };
    const REJECTED: Tally = Tally { accepted: 0, rejected: 4, unsupported: 0, panicked: 0 };
    const SPLIT: Tally = Tally { accepted: 3, rejected: 1, unsupported: 0, panicked: 0 };
    const PANICKED: Tally = Tally { accepted: 4, rejected: 0, unsupported: 0, panicked: 1 };
    const UNJUDGED: Tally = Tally { accepted: 0, rejected: 0, unsupported: 2, panicked: 0 };
    const ONE_YES: Tally = Tally { accepted: 1, rejected: 0, unsupported: 0, panicked: 0 };
    const ONE_NO: Tally = Tally { accepted: 0, rejected: 1, unsupported: 0, panicked: 0 };

    #[test]
    fn a_composite_signature_needs_both_halves() {
        for (mldsa, p384, code, starts) in [
            (ACCEPTED, ACCEPTED, EXIT_OK, "VALID: accepted in both halves."),
            (ACCEPTED, REJECTED, EXIT_FAIL, "INVALID: rejected in the P-384 half;"),
            (REJECTED, ACCEPTED, EXIT_FAIL, "INVALID: rejected in the ML-DSA-87 half;"),
            (REJECTED, REJECTED, EXIT_FAIL, "INVALID: rejected in both halves;"),
            (ACCEPTED, UNJUDGED, EXIT_ERROR, "INCONCLUSIVE: no implementation could judge the P-384 half."),
            (UNJUDGED, ACCEPTED, EXIT_ERROR, "INCONCLUSIVE: no implementation could judge the ML-DSA-87 half."),
            (UNJUDGED, UNJUDGED, EXIT_ERROR, "INCONCLUSIVE: no implementation could judge either half."),
            // A rejected half decides, whether or not the other was judged.
            (UNJUDGED, REJECTED, EXIT_FAIL, "INVALID: rejected in the P-384 half;"),
            (ACCEPTED, SPLIT, EXIT_FAIL, "DISAGREEMENT on the P-384 half:"),
            (PANICKED, REJECTED, EXIT_FAIL, "DISAGREEMENT on the ML-DSA-87 half:"),
        ] {
            let (c, text) = composite_answer(&[(Half::MlDsa87, mldsa), (Half::P384, p384)]);
            assert!(c == code && text.starts_with(starts), "{mldsa:?} {p384:?}: exit {c}, {text}");
            assert!(text.contains("ML-DSA-87: ") && text.contains("P-384: "), "{text}");
        }
        let (_, text) = composite_answer(&[(Half::MlDsa87, ONE_YES), (Half::P384, ONE_NO)]);
        assert!(
            text.ends_with(
                "ML-DSA-87: accepted by the one implementation that could judge it; \
                 P-384: rejected by the one implementation that could judge it."
            ),
            "{text}"
        );
    }

    #[test]
    fn an_ml_dsa_87_signature() {
        for (t, code, starts) in [
            (ACCEPTED, EXIT_OK, "VALID: accepted by all 4 implementations that could judge it (1 could not"),
            (REJECTED, EXIT_FAIL, "INVALID: rejected by all 4 implementations."),
            (SPLIT, EXIT_FAIL, "DISAGREEMENT: 3 accepted, 1 rejected, 0 panicked."),
            (PANICKED, EXIT_FAIL, "DISAGREEMENT: 4 accepted, 0 rejected, 1 panicked."),
            (UNJUDGED, EXIT_ERROR, "INCONCLUSIVE: no implementation could judge this input (2 could not"),
        ] {
            let (c, text) = answer(&t);
            assert!(c == code && text.starts_with(starts), "{t:?}: exit {c}, {text}");
        }
    }
}
