# Rust 1.98.1 + wasm32-unknown-unknown std (for sapling-runner/guest/build.sh)
let
  f = builtins.getFlake "path:${toString ./..}";
  sys = builtins.currentSystem;
  fx = f.inputs.fenix.packages.${sys};
  spec = { name = "1.98.1"; sha256 = "sha256-p8h3Sl/YRByZfZTAKXdsvF6xEenXKrXSVvpphmZENH4="; };
  host = fx.fromToolchainName spec;
  wasm = fx.targets.wasm32-unknown-unknown.fromToolchainName spec;
in fx.combine [ host.rustc host.cargo host.rust-src host.rust-std wasm.rust-std ]
