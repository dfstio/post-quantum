//! `pqse verify`: one signature, every implementation, a table of verdicts.

use std::path::PathBuf;

use anyhow::{Result, ensure};

use pq_backends::{PK_LEN, SIG_LEN};
use pqse::keystore::fingerprint;

use super::{ContextInput, EXIT_ERROR, EXIT_FAIL, EXIT_OK, Global, MessageInput, read_encoded, select_verifiers};
use crate::report::{Tally, print_verify_table, run_verifiers};

#[derive(clap::Args)]
#[command(group(clap::ArgGroup::new("public-key").required(true).args(["key", "pubkey"])))]
pub struct Args {
    /// Public key of a stored key (derived from its Secure Enclave blob, no dialog)
    #[arg(long, value_name = "LABEL")]
    key: Option<String>,

    /// Public key file: raw 2592 bytes, hex, base64, or PEM SubjectPublicKeyInfo
    #[arg(long, value_name = "FILE")]
    pubkey: Option<PathBuf>,

    /// Signature file: raw 4627 bytes, hex or base64 ("-": standard input)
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
        (None, Some(path)) => read_encoded(path, PK_LEN, "public key")?,
        (None, None) => unreachable!("clap requires --key or --pubkey"),
    };
    ensure!(
        !(a.sig.as_os_str() == "-" && a.message.uses_stdin()),
        "the signature and the message cannot both come from standard input"
    );
    let sig = read_encoded(&a.sig, SIG_LEN, "signature")?;
    let msg = a.message.read()?;
    let ctx = a.context.read()?;

    let key_desc = match <&[u8; PK_LEN]>::try_from(pk.as_slice()) {
        Ok(pk) => fingerprint(pk),
        Err(_) => format!("{} bytes (not an ML-DSA-87 public key size)", pk.len()),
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

    let rows = run_verifiers(&verifiers, &pk, &msg, ctx.as_deref(), &sig);
    print_verify_table(&rows);
    let t = Tally::of(&rows);
    let judged = t.accepted + t.rejected + t.panicked;
    let unsupported = match t.unsupported {
        0 => String::new(),
        n => format!(" ({n} could not take this input)"),
    };
    if judged == 0 {
        println!("INCONCLUSIVE: no implementation could judge this input{unsupported}.");
        return Ok(EXIT_ERROR);
    }
    if t.all_accept() {
        println!("VALID: accepted by all {judged} implementations that could judge it{unsupported}.");
        return Ok(EXIT_OK);
    }
    if t.accepted == 0 && t.panicked == 0 {
        println!("INVALID: rejected by all {judged} implementations{unsupported}.");
    } else {
        println!(
            "DISAGREEMENT: {} accepted, {} rejected, {} panicked{unsupported}. At least one implementation is wrong.",
            t.accepted, t.rejected, t.panicked
        );
    }
    Ok(EXIT_FAIL)
}
