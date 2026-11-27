{
	description = "cashu-blind-cosigner: a Cashu mint whose Bark reserve is guarded by a blind ZK co-signer on SimplicityOS (regtest demo)";

	# The apps run ./deploy.sh from the checkout (build output and chain state live in the working tree, gitignored),
	# so run them from the repo root:  nix run .#setup ; nix run .#demo ; nix run .#down
	# deploy.sh enters the sub-flakes itself (simplicityos-zk/integration/nixenv for Rust, simplicityos-zk for circom/node).
	inputs.nixpkgs.url = "github:NixOS/nixpkgs/fa1373130d5a21c040a47c5dbe1913d59ed91808";   # same pin as integration/nixenv

	outputs = { self, nixpkgs }:
		let
			systems = [ "x86_64-linux" "aarch64-darwin" ];
			forAll = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
			app = pkgs: cmd: {
				type = "app";
				program = toString (pkgs.writeShellScript "cbc-${cmd}" ''
					export PATH=${pkgs.lib.makeBinPath [ pkgs.git pkgs.curl pkgs.coreutils pkgs.python3 pkgs.gnugrep pkgs.gnused pkgs.findutils ]}:$PATH
					root=''${CBC_ROOT:-$PWD}
					[ -x "$root/deploy.sh" ] || { echo "run this from the cashu-blind-cosigner checkout (or set CBC_ROOT)" >&2; exit 1; }
					exec "$root/deploy.sh" ${cmd} "$@"
				'');
			};
		in {
			apps = forAll (pkgs: {
				setup = app pkgs "setup";
				up = app pkgs "up";
				demo = app pkgs "demo";
				down = app pkgs "down";
				status = app pkgs "status";
				default = app pkgs "demo";
			});
			devShells = forAll (pkgs: {
				default = pkgs.mkShell {
					packages = [ pkgs.git pkgs.curl pkgs.python3 pkgs.jq pkgs.bashInteractive ];
					shellHook = ''echo "cashu-blind-cosigner: ./deploy.sh setup | up | demo | down  (or nix run .#setup etc.)"'';
				};
			});
		};
}
