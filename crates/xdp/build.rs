//! Compiles the XDP program with clang, on Linux. Without clang the crate is
//! built without it, and the proxy keeps its bans in nftables.

use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo::rustc-check-cfg=cfg(xdp)");
    println!("cargo::rerun-if-changed=bpf/drop.c");
    println!("cargo::rerun-if-env-changed=CLANG");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux") {
        return;
    }
    let out = PathBuf::from(env::var("OUT_DIR").expect("set by cargo")).join("drop.o");
    let clang = env::var("CLANG").unwrap_or_else(|_| "clang".into());
    // the kernel headers include <asm/types.h>, which Debian and Ubuntu keep per architecture
    let arch = env::var("CARGO_CFG_TARGET_ARCH").expect("set by cargo");
    let built = Command::new(&clang)
        .args(["-O2", "-g", "-target", "bpfel", "-Wall", "-Werror"])
        .arg(format!("-I/usr/include/{arch}-linux-gnu"))
        .args(["-c", "bpf/drop.c", "-o"])
        .arg(&out)
        .output();
    match built {
        Ok(output) if output.status.success() => println!("cargo::rustc-cfg=xdp"),
        Ok(output) => println!("cargo::warning=XDP not built: {}", String::from_utf8_lossy(&output.stderr).lines().next().unwrap_or("clang failed")),
        Err(e) => println!("cargo::warning=XDP not built: {clang}: {e}"),
    }
}
