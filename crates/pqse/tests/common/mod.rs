//! Shared by the pqse integration tests.

#![allow(dead_code)]

use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;

use pqse::apple::{self, Protection};

fn flag(name: &str) -> bool {
    std::env::var(name).is_ok_and(|v| !v.is_empty() && v != "0")
}

/// Whether this process can use the Secure Enclave, by trying it: a throwaway key without
/// authentication must sign silently. `PQSE_SKIP_SE=1` skips every Secure Enclave test (and
/// makes the library refuse every Secure Enclave call, see `apple::se_switched_off`);
/// `PQSE_REQUIRE_SE=1` turns "cannot use it here" into a failure instead of a skip.
pub fn se_ready(test: &str) -> bool {
    static PROBE: OnceLock<Result<Duration, String>> = OnceLock::new();
    if flag("PQSE_SKIP_SE") {
        eprintln!("SKIPPED {test}: PQSE_SKIP_SE is set");
        return false;
    }
    match PROBE.get_or_init(|| apple::se_usable(Protection::AfterFirstUnlock).map_err(|e| e.to_string())) {
        Ok(_) => true,
        Err(e) if flag("PQSE_REQUIRE_SE") => {
            panic!("PQSE_REQUIRE_SE is set, but the Secure Enclave cannot sign here: {e}")
        }
        Err(e) => {
            eprintln!(
                "SKIPPED {test}: the Secure Enclave cannot sign here ({e}). Run from a logged-in GUI \
                 session; set PQSE_REQUIRE_SE=1 to fail instead of skipping."
            );
            false
        }
    }
}

/// Touch ID present, enrolled and usable now.
pub fn biometry_ready(test: &str) -> bool {
    let b = apple::biometry();
    if !b.usable {
        eprintln!("SKIPPED {test} (biometric part): {}", b.describe());
    }
    b.usable
}

/// The `pqse` binary with a key directory of its own and a deadline. It does not inherit
/// PQSE_OPENSSL or PQSE_UNCHECKED_BLOBS: the tests check pqse's defaults unless they set them.
pub fn pqse(keystore: &Path) -> assert_cmd::Command {
    let mut c = assert_cmd::Command::new(env!("CARGO_BIN_EXE_pqse"));
    c.env("PQSE_KEYSTORE", keystore)
        .env_remove("PQSE_OPENSSL")
        .env_remove("PQSE_UNCHECKED_BLOBS")
        .timeout(Duration::from_secs(60));
    c
}
