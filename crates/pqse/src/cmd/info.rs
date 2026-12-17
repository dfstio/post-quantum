//! `pqse info`: what this Mac offers, and which implementations check signatures.

use std::collections::BTreeSet;
use std::process::Command;
use std::time::Duration;

use anyhow::Result;
use comfy_table::Cell;

use pq_backends::common::Info;
use pq_backends::mldsa87::CtxSupport;
use pqse::adapters::Verifiers;
use pqse::apple::{self, Protection, SeError};
use pqse::key::composite_usable;

use super::{EXIT_ERROR, EXIT_OK, Global, print_se_error_detail};
use crate::report::{format_duration, new_table};

#[derive(clap::Args)]
pub struct Args {
    /// Skip the functional Secure Enclave probes (they create, use and drop throwaway keys)
    #[arg(long)]
    no_probe: bool,
}

pub fn run(g: &Global, a: Args) -> Result<u8> {
    let mut code = EXIT_OK;

    println!("System");
    println!(
        "  macOS           {} ({})",
        sys("/usr/bin/sw_vers", &["-productVersion"]),
        sys("/usr/bin/sw_vers", &["-buildVersion"])
    );
    println!("  processor       {}", sys("/usr/sbin/sysctl", &["-n", "machdep.cpu.brand_string"]));
    println!(
        "  pqse            {} ({} build)",
        env!("CARGO_PKG_VERSION"),
        if cfg!(debug_assertions) { "unoptimized" } else { "release" }
    );

    println!("\nSecure Enclave");
    println!("  isAvailable     {}", apple::se_available());
    if a.no_probe {
        println!("  probes          skipped (--no-probe)");
    } else {
        type Probe = fn(Protection) -> Result<Duration, SeError>;
        let probes: [(&str, Probe); 2] = [("ML-DSA-87", apple::se_usable), ("composite", composite_usable)];
        for (name, probe) in probes {
            match probe(Protection::WhenUnlocked) {
                Ok(d) => println!(
                    "  {name} probe OK: throwaway key created, signed without a dialog and verified in {}",
                    format_duration(d)
                ),
                Err(e) => {
                    println!("  {name} probe FAILED: {e}");
                    print_se_error_detail(&e);
                    code = EXIT_ERROR;
                }
            }
        }
    }
    println!("  biometry        {}", apple::biometry().describe());

    println!("\nVerifiers (assurance as claimed upstream, not checked by pqse)");
    let verifiers = Verifiers::all(true);
    let mut t = new_table(&["id", "implementation", "language", "lineage", "context", "assurance"]);
    for v in &verifiers.mldsa {
        let i = v.info();
        let ctx = match v.ctx_support() {
            CtxSupport::Full => "0-255 bytes",
            CtxSupport::EmptyOnly => "empty only",
        };
        t.add_row(vec![
            Cell::new(i.id),
            Cell::new(i.version),
            Cell::new(i.language),
            Cell::new(i.lineage),
            Cell::new(ctx),
            Cell::new(i.assurance),
        ]);
    }
    println!("{t}");
    println!("{}", count(verifiers.mldsa.iter().map(|v| v.info())));

    println!("\nVerifiers of the P-384 half of composite keys");
    let mut t = new_table(&["id", "implementation", "language", "lineage", "assurance"]);
    for v in &verifiers.p384 {
        let i = v.info();
        t.add_row([i.id, i.version, i.language, i.lineage, i.assurance]);
    }
    println!("{t}");
    println!("{}", count(verifiers.p384.iter().map(|v| v.info())));
    if !verifiers.mldsa.iter().any(|v| v.info().id == "openssl") {
        println!("OpenSSL CLI: not found (needs OpenSSL 3.5 or later: `brew install openssl@3`, or set PQSE_OPENSSL).");
    }

    let ks = g.keystore()?;
    let n = ks.list()?.len();
    println!("\nKeystore: {} ({n} key{})", ks.dir().display(), if n == 1 { "" } else { "s" });
    Ok(code)
}

/// "N implementations from M lineages." Two that go back to the same code are one lineage:
/// ml-dsa-lean was written from RustCrypto's structure, and AWS-LC is a fork of OpenSSL.
fn count<'a>(infos: impl Iterator<Item = &'a Info>) -> String {
    let lineages: Vec<&str> = infos
        .map(|i| i.lineage)
        .map(|l| ["RustCrypto", "OpenSSL"].into_iter().find(|root| l.starts_with(root)).unwrap_or(l))
        .collect();
    let distinct: BTreeSet<&str> = lineages.iter().copied().collect();
    format!("{} implementations from {} lineages.", lineages.len(), distinct.len())
}

fn sys(cmd: &str, args: &[&str]) -> String {
    Command::new(cmd)
        .args(args)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .unwrap_or_else(|| "?".to_owned())
}
