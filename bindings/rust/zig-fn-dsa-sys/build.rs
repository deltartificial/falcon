//! Builds `libfn_dsa.a` with Zig into `OUT_DIR` and links it statically.
//!
//! - `FALCON_LIB_DIR`: link the `libfn_dsa.a` of this directory instead of building it.
//! - `FALCON_ZIG`: the zig binary (default `zig`).
//! - `FALCON_ZIG_JOBS`: passed to zig as `-j<N>`, the most concurrent jobs.
//! - `FALCON_ZIG_TARGET`: the Zig `-Dtarget` (default: mapped from the cargo target).
//!
//! The Zig sources are those of the repository (`../../..`), or of `zig/` in a packaged crate.
//!
//! The library is built for the target's baseline CPU, or for the host CPU when the rustflags
//! carry `-C target-cpu=native`.

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    for name in ["FALCON_LIB_DIR", "FALCON_ZIG", "FALCON_ZIG_JOBS", "FALCON_ZIG_TARGET"] {
        println!("cargo:rerun-if-env-changed={name}");
    }
    let library_directory = match env::var_os("FALCON_LIB_DIR") {
        Some(directory) => PathBuf::from(directory),
        None => build_with_zig(),
    };
    println!(
        "cargo:rustc-link-search=native={}",
        library_directory.display()
    );
    println!("cargo:rustc-link-lib=static=fn_dsa");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux") {
        // The library calls libm (`floor`).
        println!("cargo:rustc-link-lib=m");
    }
}

fn build_with_zig() -> PathBuf {
    let root = zig_sources();
    for path in ["build.zig", "build.zig.zon", "src", "include"] {
        println!("cargo:rerun-if-changed={}", root.join(path).display());
    }
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let zig = env::var("FALCON_ZIG").unwrap_or_else(|_| "zig".to_string());
    let target = env::var("TARGET").unwrap();
    let zig_target = env::var("FALCON_ZIG_TARGET")
        .ok()
        .or_else(|| zig_target(&target).map(str::to_string))
        .unwrap_or_else(|| panic!("no Zig target for {target}: set FALCON_ZIG_TARGET"));
    let mut command = Command::new(&zig);
    command
        .current_dir(&root)
        .arg("build")
        .arg("-Doptimize=ReleaseFast")
        .arg(format!("-Dtarget={zig_target}"))
        .arg("--prefix")
        .arg(out.join("zig-out"))
        .arg("--cache-dir")
        .arg(out.join("zig-cache"));
    if native_cpu() {
        command.arg("-Dcpu=native");
    }
    if let Some(jobs) = env::var("FALCON_ZIG_JOBS").ok().filter(|jobs| !jobs.is_empty()) {
        command.arg(format!("-j{jobs}"));
    }
    let status = command
        .status()
        .unwrap_or_else(|error| panic!("cannot run {zig} (set FALCON_ZIG): {error}"));
    assert!(status.success(), "zig build failed: {status}");
    let library_directory = out.join("zig-out").join("lib");
    assert!(
        Path::new(&library_directory.join("libfn_dsa.a")).exists(),
        "zig build did not install libfn_dsa.a"
    );
    library_directory
}

/// `zig/` of a packaged crate, else the root of the repository.
fn zig_sources() -> PathBuf {
    let manifest = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let packaged = manifest.join("zig");
    let root = if packaged.join("build.zig").exists() {
        packaged
    } else {
        manifest.join("../../..")
    };
    root.canonicalize().unwrap()
}

/// Zig target for a cargo target triple.
fn zig_target(target: &str) -> Option<&'static str> {
    Some(match target {
        "aarch64-apple-darwin" => "aarch64-macos",
        "x86_64-apple-darwin" => "x86_64-macos",
        "aarch64-unknown-linux-gnu" => "aarch64-linux-gnu",
        "x86_64-unknown-linux-gnu" => "x86_64-linux-gnu",
        "aarch64-unknown-linux-musl" => "aarch64-linux-musl",
        "x86_64-unknown-linux-musl" => "x86_64-linux-musl",
        _ => return None,
    })
}

fn native_cpu() -> bool {
    let flags = env::var("CARGO_ENCODED_RUSTFLAGS").unwrap_or_default();
    let flags: Vec<&str> = flags.split('\x1f').collect();
    flags
        .windows(2)
        .any(|pair| pair == ["-C", "target-cpu=native"])
        || flags.contains(&"-Ctarget-cpu=native")
}
