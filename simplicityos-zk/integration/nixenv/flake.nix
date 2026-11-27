{
	description = "simplicityos-zk integration (copied from cashu-simplicityos): a Cashu mint whose Bark reserve is under SimplicityOS spending restrictions (regtest demo)";

	# Toolchain pins follow the shepherd hub (nixos-26.05, Rust 1.90.0).
	inputs = {
		nixpkgs.url = "nixpkgs/nixos-26.05";
		flake-utils.url = "github:numtide/flake-utils";
		fenix = {
			url = "github:nix-community/fenix";
			inputs.nixpkgs.follows = "nixpkgs";
		};
		# Source pins for the demo stack (not flakes we evaluate).
		shepherd = { url = "git+https://gitlab.com/matthewvuk/shepherd.git?submodules=1"; flake = false; };
		shepherd-bark = { url = "git+https://gitlab.com/matthewvuk/shepherd-bark.git"; flake = false; };
		cdk-payment-processors = { url = "github:cashubtc/cdk-payment-processors"; flake = false; };
	};

	outputs = { self, nixpkgs, flake-utils, fenix, shepherd, shepherd-bark, cdk-payment-processors }:
		flake-utils.lib.eachDefaultSystem (system:
			let
				pkgs = import nixpkgs { inherit system; };
				lib = pkgs.lib;
				rust = fenix.packages.${system}.fromToolchainName {
					name = "1.90.0";
					sha256 = "sha256-SJwZ8g0zF2WrKDVmHrVG3pD2RGoQeo24MEXnNx5FyuI=";
				};
				# The co-signer and plugins pin 1.98.1 (their rust-toolchain.toml).
				rust198 = fenix.packages.${system}.fromToolchainName {
					name = "1.98.1";
					sha256 = "sha256-p8h3Sl/YRByZfZTAKXdsvF6xEenXKrXSVvpphmZENH4=";
				};
				rust198Env = pkgs.symlinkJoin { name = "rust-1.98.1"; paths = [ rust198.rustc rust198.cargo rust198.rust-src rust198.rust-std ]; };
			in {
				devShells.default = pkgs.mkShell {
					packages = [
						rust.rustc rust.cargo rust.clippy rust.rust-src rust.rust-std
						pkgs.stdenv.cc pkgs.llvmPackages.clang pkgs.pkg-config
						pkgs.openssl pkgs.protobuf pkgs.sqlite
						pkgs.bitcoind pkgs.postgresql_17 pkgs.grpcurl
						pkgs.git pkgs.just pkgs.jq pkgs.xxd pkgs.sqlite-interactive
						(pkgs.python3.withPackages (ps: [ ps.grpcio ps.grpcio-tools ps.protobuf ]))
						# GNU tools the shepherd harness expects (macOS ships BSD ones)
						pkgs.gnused pkgs.flock pkgs.coreutils pkgs.bashInteractive
						# nix rsync: a host rsync breaks under this LD_LIBRARY_PATH on Linux
						pkgs.rsync
					] ++ lib.optionals pkgs.stdenv.hostPlatform.isLinux [
						pkgs.iproute2 pkgs.lsof   # real ss on Linux (bin/ss is the macOS stand-in)
					] ++ [
						# simplicityos-zk integration: snarkjs / circomlibjs (toolchain/node_modules) for the evidence provider
						pkgs.nodejs_22
					];
					LIBCLANG_PATH = "${pkgs.llvmPackages.clang-unwrapped.lib}/lib/";
					# Not on Linux: nix's linker already sets RPATH, and this path breaks host tools (curl, rsync: glibc mismatch)
					LD_LIBRARY_PATH = lib.optionalString (!pkgs.stdenv.hostPlatform.isLinux) (lib.makeLibraryPath [ pkgs.gcc.cc.lib pkgs.openssl.out pkgs.sqlite ]);
					# Pinned sources, for the demo scripts.
					SHEPHERD_SRC = "${shepherd}";
					SHEPHERD_BARK_SRC = "${shepherd-bark}";
					CDK_PP_SRC = "${cdk-payment-processors}";
					# Prepend to PATH to build the 1.98.1-pinned crates.
					RUST_1_98_BIN = "${rust198Env}/bin";
					shellHook = ''
						export PATH="$PWD/bin:$PATH"   # bin/ss: a macOS stand-in for iproute2's ss
						echo "cashu-simplicityos dev shell: see DEMOS.md"
					'';
				};
			});
}
