// SPDX-License-Identifier: MIT OR Apache-2.0
// Feature `btc`: compile libsimplicity's C Bitcoin application (btc/Csrc).
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=btc");
    if std::env::var("CARGO_FEATURE_BTC").is_err() {
        return;
    }
    // Read at run time: env!() bakes in the path the build script was
    // compiled at, which goes stale when the checkout moves (the swap did).
    let root = std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("btc");
    let c = root.join("Csrc");
    let mut b = cc::Build::new();
    let wasm = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap() == "wasm32";
    // Size matters under the registered-evaluator cap; speed natively.
    if wasm { b.opt_level_str("z"); } else { b.opt_level(2); }
    b.std("c11").define("PRODUCTION", None).flag_if_supported("-fno-inline-functions")
        .include(c.join("include"));
    if wasm {
        b.include(root.join("sysroot"));
    }
    for f in ["bitstream", "cmr", "dag", "deserialize", "eval", "frame", "jets", "jets-secp256k1", "rsort",
              "sha256", "type", "typeInference", "bitcoin/env", "bitcoin/exec", "bitcoin/ops",
              "bitcoin/bitcoinJets", "bitcoin/primitive", "bitcoin/cmr", "bitcoin/txEnv"] {
        b.file(c.join(format!("{f}.c")));
    }
    b.compile("ArkBitcoinSimplicity");
}
