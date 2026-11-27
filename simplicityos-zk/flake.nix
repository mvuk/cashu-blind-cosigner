{
  description = "simplicityos-zk: circuits for Bark + SimplicityOS + simple-groth16";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
  outputs = { self, nixpkgs }:
    let
      systems = [ "aarch64-darwin" "x86_64-linux" "aarch64-linux" ];
      forAll = f: nixpkgs.lib.genAttrs systems (s: f nixpkgs.legacyPackages.${s});
    in {
      devShells = forAll (pkgs: {
        default = pkgs.mkShell {
          packages = [ pkgs.circom pkgs.nodejs_22 pkgs.python3 pkgs.cargo pkgs.rustc pkgs.libiconv
            # tools/rapidsnark/build.sh (native Groth16 prover): cmake + GMP (arm64 asm needs no nasm)
            pkgs.cmake pkgs.gmp pkgs.git ]
            ++ pkgs.lib.optional pkgs.stdenv.hostPlatform.isx86_64 pkgs.nasm   # x86_64 asm field arithmetic
            ++ pkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [ pkgs.bitcoind pkgs.sqlite ];   # integration-mint (the Mac used a store path)
          shellHook = ''
            export ZK_ROOT=$PWD
            export PATH=$ZK_ROOT/toolchain/node_modules/.bin:$PATH
            export CIRCOMLIB=$ZK_ROOT/toolchain/node_modules/circomlib/circuits
          '';
        };
      });
    };
}
