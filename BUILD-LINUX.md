# Building on x86_64 Linux (desktop, 2026-11-27)

Everything builds inside the integration dev shell:
`nix develop path:simplicityos-zk/integration/nixenv` (Rust 1.90 default, 1.98.1 at `$RUST_1_98_BIN`).
Sources come from the backed-up shepherd tree (read-only, never modified):
`CS_SHEPHERD=/mnt/hdd2/asia-trip-2026/projects/cashu-simplicityos/.demo/shepherd`.
All build output is under gitignored `build/` / `target/` dirs on /mnt/hdd2.

## Done

| binary | path (under `simplicityos-zk/`) |
|---|---|
| captaind, watchmand (shepherd-bark 5d035cdc, debug) | `integration/build/target/bark/debug/{captaind,watchmand}` |
| demo-cosigner + ZK/blind overlay (release, 1.98.1) | `integration/build/target/demos/release/demo-cosigner` |
| sdemo + blind custody overlay (debug) | `integration/build/target/demos/debug/sdemo` |
| prunesrv (release) | `integration/tools/prunesrv/target/release/prunesrv` |
| route demo-cosigner, + reserve tier (release, 1.98.1) | `integration-mint/ark/route/build/target/demos/release/demo-cosigner` |
| simplicity-demos (srun, release) | `integration/build/shepherd/.quickstart/target/srun/release/simplicity-demos` (route symlinks to it) |
| btcprune (release) | `tools/btcprune/target/release/btcprune` |
| rapidsnark prover/verifier (C++, x86_64 asm) | `tools/rapidsnark/bin/{prover,verifier}` (`nix develop path:simplicityos-zk -c tools/rapidsnark/build.sh`) |
| snarkjs/circomlib (`npm ci`) | `toolchain/node_modules` |

Engine ids match `integration/env.sh` (stock 5040a12d…, ZK d8af971f…); route adds
`simplicity-btc-zk-reserve 00259aca…`.

Commands:
```
cd simplicityos-zk/integration
CS_SHEPHERD=/mnt/hdd2/asia-trip-2026/projects/cashu-simplicityos/.demo/shepherd \
  ZK_CARGO_OFFLINE= CARGO_INCREMENTAL=0 ./setup.sh
cd ../integration-mint/ark/route && ZK_CARGO_OFFLINE= CARGO_INCREMENTAL=0 ./setup.sh
```
`shepherd-bithovenos` is public on gitlab now (main = 554eb92), so the co-signer builds with no git workaround.

## Script changes (Linux-compat, macOS unchanged in behaviour)
- `integration/setup.sh`: `cp -c` only on Darwin (`cp -a --reflink=auto` elsewhere), skipped when the
  source has no target dir; builds captaind/watchmand into `build/target/bark` when the source tree has
  none; `qs.env` points at those; lock dir `$ZK/.heavy.lock` (= `~/simplicityos-zk/.heavy.lock` on the Mac);
  `ZK_CARGO_OFFLINE=` drops `--offline` (default stays `--offline`).
- `integration/overlay/wallet/apply.sh`: finds the shepherd 84de67d cargo checkout via `$CARGO_HOME`,
  `cargo fetch`es it if missing, `ZK_HUB_84DE67D` override.
- `integration/nixenv/flake.nix`: adds `pkgs.rsync` (host rsync breaks under the shell's LD_LIBRARY_PATH).
- New `integration-mint/ark/route/setup.sh`: route build area from integration's (copy shepherd, clone
  target, route overlay, cosigner build with a stamp file).
- `.gitignore`: `.rq`, `.heavy.lock/`.
- `simplicityos-zk/flake.nix`: `nasm` on x86_64 (rapidsnark's x86 asm); `tools/rapidsnark/build.sh`:
  `CXXFLAGS=-include cstdint` (GCC 16 rejects v0.0.8's bare uint32_t).

## Failed / blockers
- **A/K pins:** the circuits pin captaind's key A and the co-signer root K. Those come from
  `integration/build/shepherd/.quickstart/run/{captaind/data/mnemonic,cells/zk-off/root.seed}` on the
  Mac; `build/` was not in the Mac backup. Copy those two files from the Mac (into integration's and the
  route's run dirs) before `up.sh`, or the Mac zkeys won't match a fresh Linux stack.
- zkeys not generated here (by design): `integration/l2/build/*`, `integration-mint/ark/build/*.zkey`.
- cashu-simplicityos' own `scripts/build.sh` targets (cdk-mintd, ark-cashu) not built.

## Next
- Copy mnemonic + root.seed + zkeys from the Mac, then `integration/up.sh`, `route/up.sh`, `run-ark-melt.sh`.

# Phase 2: a runnable demo with FRESH keys (2026-11-27, Mac keys assumed lost)

## Done so far
- ptau files copied from the Mac backup into `simplicityos-zk/toolchain/ptau/` (gitignored, sizes match).
- cdk-mintd + ark-cashu built: `cashu-simplicityos/.demo/target-cdk/release/cdk-mintd`,
  `cashu-simplicityos/ark-cashu/target/release/ark-cashu` (cdk 8006cc30 copied from the trip archive).
- Route stack up with fresh keys (`route/up.sh` after `touch build/shepherd/.quickstart/run/.route-fresh`):
  K = 027d8051012857052cd3a1282a187037b4f983c08fa6a0ad6dda8470d179278a4d (co-signer root, `l2/keys.py root`),
  A = 028f1a4c3f10cd67d741959c80a808e38c3a1a697fa18daf6c9ae2c324d0788303 (captaind, `sdemo info`).
  `l2/gen_tables.py K A` regenerated `integration/l2/circuit/{ktable,atable}.circom` (left UNcommitted: the
  committed ones are the Mac's K/A).
- The shepherd-bark copy in build/ has no .git; `.quickstart/shepherd-bark/.git` is a symlink to a fresh clone
  at 5d035cdc (`integration/build/git/shepherd-bark`, identical tree).

## Linux fixes (phase 2)
- nixenv: `LD_LIBRARY_PATH` only off Linux (nix RPATHs suffice; it broke host curl/rsync); iproute2 + lsof.
- `integration/bin/ss`: on Linux exec the real ss.
- root flake: bitcoind + sqlite on Linux; `integration-mint/env.sh` falls back to the flake's bitcoind.
- m2m3 scripts: `$HOME/simplicityos-zk` -> repo-relative `$ZK`; `lib-mint.sh` finds `cashu-simplicityos` as the sibling subtree.
- `integration-mint/ark/setup.sh`: `ZK_HEAVY_LOCK` override (parallel setups); `ark/build-all-linux.sh`.

## Circuit setups (all done, ~5-15 min each, run in parallel)
- `level2-reserve/setup.sh` -> `level2-reserve/build/rs.zkey` (5 min). Not key-pinned (the M1 co-signer is a fixed dev key).
- `nix develop path:simplicityos-zk -c integration-mint/ark/build-all-linux.sh`: prod compile with the new K/A, then
  vtxo_reserve (2^21) || cp_reserve, own_policy2 (2^20). New VK sha256 (appended to `ark/build/SETUP.txt`):
  vtxo_reserve 08a453bf…, cp_reserve 432a53c2…, own_policy2 e4afc503… (Mac's were ed540771…, a7e3738b…, 8a34de07…).
- Also built: `tools/{gateexec,bip340verify,zk-engine}` (release) for cosignerd / level2-reserve.

## Results
- **M1: PASS 24/24** (backend onchain-dev): `simplicityos-zk/integration-mint/receipts/m1-20261127-104900.json`.
  `integration-mint/up.sh` then `integration-mint/run-m1.sh`.
- **M2/M3 with a real CDK mint: PASS 25/25**: `simplicityos-zk/integration-mint/m2m3/receipts/zk-mint-20261127-105528.json`.
  `IDLE_S=10 integration-mint/m2m3/go.sh` (M1's stack up; cdk-mintd + ark-cashu from `cashu-simplicityos/`).
- **Ark blind melt: PASS 7/7** on the fresh route stack (new captaind mnemonic + co-signer seed, K/A above):
  `simplicityos-zk/integration-mint/ark/route/receipts/arkmelt-20261127-105514.json`.
  `integration-mint/ark/route/up.sh` then `integration-mint/ark/route/run-ark-melt.sh`.

All three stacks are still up (M1's on 19800-19820; the route on 19900-19939). Stop:
`integration-mint/down.sh`, `integration-mint/ark/route/down.sh`.

## Left / not done
- `integration/l2/circuit/{ktable,atable}.circom` regenerated for the Linux K/A and left uncommitted (the
  committed ones pin the Mac's stack). Regenerate: `python3 integration/l2/gen_tables.py <K> <A>` (values above).
- integration/ (port 19700) Level 2 stack: `l2/setup.sh` / `setup_own.sh` (ap.zkey, op.zkey) not run; the
  route melt did not need them.
- m2m3 run dir `integration-mint/m2m3/run/20261127-105518/` (mint DB, wallets) not committed.

# Phase 3: deploy from a clean clone (`deploy.sh` + top-level `flake.nix`)

`nix run .#setup` then `nix run .#demo` (apps call `./deploy.sh setup|up|demo|down|status`; stamps + logs in `.deploy/`).
Sources come only from public URLs: shepherd hub 7b2ce06d (+ plugin submodules) and cdk 8006cc30 via
`cashu-simplicityos/scripts/setup.sh`, shepherd-bark 5d035cdc, shepherd-bithovenos 554eb928 (crate dep, now
public), ptau from the PSE ppot bucket (sha256-checked: 2^20 5604125…, 2^21 b413120…).

Fixes found by the clean-clone test:
- cashu-simplicityos overlay: the BithovenOS engine dep had no rev without a local clone -> pinned 554eb928.
- integration/setup.sh: release `.heavy.lock` on exit (a failed build left it held); deploy clears stale locks.

## Clean-clone result (2026-11-27, `git clone` of b43ef41 into /mnt/hdd2/cbc-clean, empty CARGO_HOME)
`nix run .#setup`: 54 min total (sources 22 s, integration builds 515 s, srun 21 s, route 8 s, tools 54 s,
cdk-mintd + ark-cashu 166 s, npm 3 s, rapidsnark 15 s, ptau download 1362 s, rs.zkey 258 s, route keys 36 s,
ark circuits 781 s). Fresh keys: K 03451aad…c91a1c, A 02364847…7aafbb.
`nix run .#demo`: 12 min. **M1 24/24, M2/M3 25/25, Ark blind melt 7/7.** Receipts (committed):
`integration-mint/receipts/m1-20261127-122151.json`, `integration-mint/m2m3/receipts/zk-mint-20261127-122618.json`,
`integration-mint/ark/route/receipts/arkmelt-20261127-122833.json`.
Disk 24 GB in the checkout (ptau 3.4, integration/build 8.8, integration-mint 8.4, cashu-simplicityos 2.3).

Not reproducible bit for bit: the route stack's K/A are fresh on every new checkout, so the ark zkeys/VKs differ
per deployment (by design); rs.zkey uses fixed dev entropy. `integration-mint/m2m3/run/current` is a tracked
symlink that every M2/M3 run moves.
