//! `pqse`: ML-DSA-87 keys in the Apple Secure Enclave. See `pqse --help` and README.md.

#[cfg(target_os = "macos")]
mod cmd;
#[cfg(target_os = "macos")]
mod report;

#[cfg(target_os = "macos")]
fn main() -> std::process::ExitCode {
    cmd::main()
}

#[cfg(not(target_os = "macos"))]
fn main() -> std::process::ExitCode {
    eprintln!("pqse needs macOS 26 or later (Secure Enclave ML-DSA keys through CryptoKit)");
    std::process::ExitCode::from(2)
}
