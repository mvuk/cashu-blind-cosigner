{
	description = "cashu-simplicityos: a Cashu mint whose Bark reserve is under SimplicityOS spending restrictions (regtest demo)";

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
			in {
				devShells.default = pkgs.mkShell {
					packages = [
						rust.rustc rust.cargo rust.clippy rust.rust-src rust.rust-std
						pkgs.stdenv.cc pkgs.llvmPackages.clang pkgs.pkg-config
						pkgs.openssl pkgs.protobuf pkgs.sqlite
						pkgs.bitcoind pkgs.postgresql_17 pkgs.grpcurl
						pkgs.git pkgs.just pkgs.jq pkgs.python3 pkgs.xxd
					];
					LIBCLANG_PATH = "${pkgs.llvmPackages.clang-unwrapped.lib}/lib/";
					LD_LIBRARY_PATH = lib.makeLibraryPath [ pkgs.gcc.cc.lib pkgs.openssl.out pkgs.sqlite ];
					# Pinned sources, for the demo scripts.
					SHEPHERD_SRC = "${shepherd}";
					SHEPHERD_BARK_SRC = "${shepherd-bark}";
					CDK_PP_SRC = "${cdk-payment-processors}";
					shellHook = ''
						echo "cashu-simplicityos dev shell: see DEMO-PLAN.md"
					'';
				};
			});
}
