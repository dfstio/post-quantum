//! Compiles `swift/PqseBridge.swift` into a static library and links it, together with the
//! Swift runtime and the Apple frameworks it uses, into every target of this package.
//!
//! No SwiftPM, no swift-rs: one `swiftc` call. The deployment target must be at least 26.0
//! (CryptoKit's ML-DSA and Secure Enclave ML-DSA keys), on the Swift side (`-target`) and on the
//! Rust side (`MACOSX_DEPLOYMENT_TARGET` for rustc's link step). After changing it, run
//! `cargo clean -p pqse`: rustc does not notice on its own.

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

const MIN_MACOS: (u32, u32) = (26, 0);
/// `@c` (SE-0495) needs Swift 6.3.
const MIN_SWIFT: (u32, u32) = (6, 3);
const SWIFT_SOURCES: &[&str] = &["swift/PqseBridge.swift"];
const FRAMEWORKS: &[&str] = &["CryptoKit", "LocalAuthentication", "Security", "CryptoTokenKit", "Foundation"];

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=swift");
    for var in ["MACOSX_DEPLOYMENT_TARGET", "DEVELOPER_DIR", "SDKROOT", "TOOLCHAINS"] {
        println!("cargo:rerun-if-env-changed={var}");
    }
    if env::var_os("DOCS_RS").is_some() {
        return;
    }
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        // Nothing to build: the crate compiles to a stub that explains it needs macOS.
        return;
    }

    let arch = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("aarch64") => "arm64",
        Ok("x86_64") => "x86_64",
        Ok(other) => fail(&format!("unsupported macOS architecture `{other}`")),
        Err(_) => fail("CARGO_CFG_TARGET_ARCH is not set"),
    };
    let target = deployment_target();
    let sdk = xcrun(&["--sdk", "macosx", "--show-sdk-path"]);
    let swiftc = xcrun(&["--sdk", "macosx", "--find", "swiftc"]);
    check_swift_version(&swiftc);
    println!("cargo:rerun-if-changed={sdk}/SDKSettings.json");

    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let tmp = out.join("swift-tmp");
    std::fs::create_dir_all(&tmp).unwrap_or_else(|e| fail(&format!("create {tmp:?}: {e}")));
    let lib = out.join("libpqse_swift.a");

    let optimization = match env::var("OPT_LEVEL").as_deref() {
        Ok("0") => "-Onone",
        Ok("s") | Ok("z") => "-Osize",
        _ => "-O",
    };
    let mut cmd = Command::new(&swiftc);
    cmd.args([
        "-parse-as-library",
        "-emit-library",
        "-static",
        "-wmo",
        "-swift-version",
        "6",
        "-module-name",
        "PqseBridge",
        optimization,
    ])
    .arg("-target")
    .arg(format!("{arch}-apple-macosx{target}"))
    .arg("-sdk")
    .arg(&sdk)
    .arg("-module-cache-path")
    .arg(out.join("swift-module-cache"))
    .arg("-o")
    .arg(&lib)
    .env("TMPDIR", &tmp);
    if env::var("DEBUG").as_deref() == Ok("true") {
        cmd.arg("-g");
    }
    for source in SWIFT_SOURCES {
        cmd.arg(manifest.join(source));
    }
    let output = cmd.output().unwrap_or_else(|e| fail(&format!("cannot run {swiftc}: {e}")));
    if !output.status.success() {
        fail(&format!(
            "swiftc failed ({}):\n{}{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ));
    }

    // The bridge itself.
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=pqse_swift");
    // The Swift objects carry autolink entries (-lswiftCore, -lswiftFoundation, ...). They resolve
    // to the SDK's .tbd stubs, whose install names point into /usr/lib/swift (the OS copy).
    println!("cargo:rustc-link-search=native={sdk}/usr/lib/swift");
    // Static helper libraries some Swift objects reference (for example
    // libswiftSwiftDirectRuntime.a) live next to the compiler.
    let toolchain_lib = Path::new(&swiftc)
        .parent()
        .and_then(Path::parent)
        .map(|usr| usr.join("lib/swift/macosx"))
        .unwrap_or_else(|| fail("cannot locate the Swift toolchain's lib directory"));
    println!("cargo:rustc-link-search=native={}", toolchain_lib.display());
    for framework in FRAMEWORKS {
        println!("cargo:rustc-link-lib=framework={framework}");
    }
    // Safety net for any runtime library referenced through @rpath.
    println!("cargo:rustc-link-arg=-Wl,-rpath,/usr/lib/swift");
    // rustc links this package's binaries and tests for the same minimum macOS as the Swift code.
    println!("cargo:rustc-env=MACOSX_DEPLOYMENT_TARGET={target}");
}

/// `max($MACOSX_DEPLOYMENT_TARGET, 26.0)`, with a warning when it raises the value.
fn deployment_target() -> String {
    let requested = env::var("MACOSX_DEPLOYMENT_TARGET").ok();
    let parsed = requested.as_deref().and_then(parse_version);
    match parsed {
        Some(v) if v >= MIN_MACOS => requested.unwrap_or_default(),
        Some(_) => {
            println!(
                "cargo:warning=MACOSX_DEPLOYMENT_TARGET={} is below {}.{}, which CryptoKit's ML-DSA needs; using {}.{}",
                requested.unwrap_or_default(),
                MIN_MACOS.0,
                MIN_MACOS.1,
                MIN_MACOS.0,
                MIN_MACOS.1
            );
            format!("{}.{}", MIN_MACOS.0, MIN_MACOS.1)
        }
        None => format!("{}.{}", MIN_MACOS.0, MIN_MACOS.1),
    }
}

fn check_swift_version(swiftc: &str) {
    let out = Command::new(swiftc)
        .arg("--version")
        .output()
        .unwrap_or_else(|e| fail(&format!("cannot run {swiftc} --version: {e}")));
    let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    let version =
        text.split("Swift version ").nth(1).and_then(|rest| rest.split_whitespace().next()).and_then(parse_version);
    match version {
        Some(v) if v >= MIN_SWIFT => {}
        Some(v) => fail(&format!(
            "Swift {}.{} found; the bridge needs Swift {}.{}+ for `@c` exports (install a newer Xcode)",
            v.0, v.1, MIN_SWIFT.0, MIN_SWIFT.1
        )),
        None => fail(&format!("cannot parse the Swift version from: {text}")),
    }
}

fn parse_version(s: &str) -> Option<(u32, u32)> {
    let mut parts = s.trim().split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = match parts.next() {
        Some(m) => m.parse().ok()?,
        None => 0,
    };
    Some((major, minor))
}

fn xcrun(args: &[&str]) -> String {
    let out = Command::new("xcrun")
        .args(args)
        .output()
        .unwrap_or_else(|e| fail(&format!("cannot run xcrun (install Xcode): {e}")));
    if !out.status.success() {
        fail(&format!("xcrun {} failed: {}", args.join(" "), String::from_utf8_lossy(&out.stderr)));
    }
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn fail(message: &str) -> ! {
    eprintln!("pqse build.rs: {message}");
    panic!("pqse build.rs: {message}");
}
