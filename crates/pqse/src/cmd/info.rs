//! `pqse info`: what this Mac offers, and which implementations check signatures.

use std::collections::BTreeSet;
use std::process::Command;

use anyhow::Result;
use comfy_table::Cell;

use pq_backends::mldsa87::CtxSupport;
use pqse::adapters::all_verifiers;
use pqse::apple::{self, Protection};

use super::{EXIT_ERROR, EXIT_OK, Global, print_se_error_detail};
use crate::report::{format_duration, new_table};

#[derive(clap::Args)]
pub struct Args {
    /// Skip the functional Secure Enclave probe (it creates, uses and drops a throwaway key)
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
        println!("  ML-DSA-87 probe skipped (--no-probe)");
    } else {
        match apple::se_usable(Protection::WhenUnlocked) {
            Ok(d) => println!(
                "  ML-DSA-87 probe OK: throwaway key created, signed without a dialog and verified in {}",
                format_duration(d)
            ),
            Err(e) => {
                println!("  ML-DSA-87 probe FAILED: {e}");
                print_se_error_detail(&e);
                code = EXIT_ERROR;
            }
        }
    }
    println!("  biometry        {}", apple::biometry().describe());

    println!("\nVerifiers (assurance as claimed upstream, not checked by pqse)");
    let verifiers = all_verifiers(true);
    let mut t = new_table(&["id", "implementation", "language", "lineage", "context", "assurance"]);
    for v in &verifiers {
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
    // ml-dsa-lean was written from RustCrypto's structure: one lineage, not two.
    let lineages: BTreeSet<&str> = verifiers
        .iter()
        .map(|v| v.info().lineage)
        .map(|l| if l.starts_with("RustCrypto") { "RustCrypto" } else { l })
        .collect();
    println!("{} implementations from {} lineages.", verifiers.len(), lineages.len());
    if !verifiers.iter().any(|v| v.info().id == "openssl") {
        println!("OpenSSL CLI: not found (needs OpenSSL 3.5 or later: `brew install openssl@3`, or set PQSE_OPENSSL).");
    }

    let ks = g.keystore()?;
    let n = ks.list()?.len();
    println!("\nKeystore: {} ({n} key{})", ks.dir().display(), if n == 1 { "" } else { "s" });
    Ok(code)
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
