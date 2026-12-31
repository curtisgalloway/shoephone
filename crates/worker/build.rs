// SPDX-FileCopyrightText: 2026 Curtis Galloway
// SPDX-License-Identifier: Apache-2.0
//! Check the configuration named by `SHOEPHONE_CONFIG` and embed it. A
//! refusal may name a host, a principal, a runner or a caller, and never a
//! secret (see `config::worker_config`). A test build takes its
//! configuration from the test.

#[path = "src/config.rs"]
#[allow(dead_code)]
mod config;

use std::path::PathBuf;

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-changed=src/config.rs");
    println!("cargo::rerun-if-env-changed=SHOEPHONE_CONFIG");
    if let Err(why) = embed() {
        println!("cargo::error={why}");
    }
}

fn embed() -> Result<(), String> {
    let env = |name: &str| std::env::var_os(name).map(PathBuf::from);
    let out = env("OUT_DIR").ok_or("no OUT_DIR")?.join("config.toml");
    let write = |text: &str| std::fs::write(&out, text).map_err(|e| e.to_string());
    // Only the WebAssembly build reads it.
    if std::env::var_os("CARGO_FEATURE_TEST_HOOKS").is_some()
        || std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() != Ok("wasm32")
    {
        return write("");
    }
    let named = env("SHOEPHONE_CONFIG").filter(|p| !p.as_os_str().is_empty());
    let named = named.ok_or("set SHOEPHONE_CONFIG to the configuration file to build in")?;
    let repository = env("CARGO_MANIFEST_DIR")
        .ok_or("no CARGO_MANIFEST_DIR")?
        .join("../..");
    let path = config::outside_repository(&named, &repository)?;
    println!("cargo::rerun-if-changed={}", path.display());
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    config::worker_config(&text)?;
    write(&text)
}
