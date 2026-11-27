# integration-mint/ark/route: status

Updated 13:33. The coordinator committed the first co-signer work as 5c0a679. Nothing here is committed or pushed by me.

## Co-signer (Rust overlay): compiled, route-tested
- `overlay/cosigner/blind.rs`:
  - stages `own-reserve`, `vtxo-reserve` and `cp-reserve` for zk-reserve keys;
  - a nonce guard per (key, stage, output index), with Com still first;
  - the per-reserve record, at `ZK_RESERVE_STATE`;
  - routes `/v1/reserve/register` and `/v1/reserve/info`, plus `/dev/clock` (only with ZK_RESERVE_DEV_CLOCK=1);
  - native checks ported from cosignerd.py: Q's (path 0) or Op's (path 1) BIP340 signature on Ac, L's signature on (C, Lc, t), and t no more than 600 s before the commit-time clock;
  - a refusal of an Ac that was already spent;
  - S advancing only when vtxo-reserve is signed;
  - the verifier CMR for each stage taken from the record. Registration checks that program = SHA256(cmr_own‖cmr_vtxo‖cmr_cp) and parameters = recovery spk.
- `overlay/cosigner/zk_engine.rs` adds `SimplicityBtcZkReserve`, engine id `00259aca…f372`. It accepts reserve views (OP_RETURN OP_PUSHDATA2 n > 257); otherwise it applies the blind tier's rules.
- **Bug found by the route test, fixed and rebuilt at 13:30** (no lock, as the coordinator instructed; 10 s): sign_inner hard-coded the zk-blind engine id in its ProgramCommitment, so a reserve view went to the blind engine and was refused ("only blind views"). It now uses the key's own evaluator. The stack's co-signer cell was restarted on the new binary.
- `tests/test_route.py`: the standalone co-signer on 127.0.0.1:19937, with integration's regtest root seed.
  - **24/24 PASS on the 5c0a679 binary.** It covers register, refused re-registration, the CMR binding, commits, the ROS-guard refusals per (key, stage, output), payment and change open together, cancel, the OS-core refusals (wrong key on Ac, L 601 s old, L signed by the wrong key), freshness against the dev clock, and S unchanged after refusals.
  - **24/24 PASS on the rebuilt binary**, with the test tightened: the reserve engine now judges the reserve view (a junk envelope gets "missing SMPL", not "only blind views").

## View helper: done, checked against model.py
- `l2/cosigner_view.py` builds the views from ../CIRCUITS.md: own-reserve (257 bytes, MARK2), vtxo-reserve (394 bytes), cp-reserve (291 bytes, Kres = the reserve's own VTXO key).
- The outputs_hash of all three views is identical to `model.py`'s for the same values.

## Wallet helper: written, not yet run (needs the zkeys)
- `l2/blindwallet.py` is a copy that routes reserve programs to `l2/reservewallet.py`.
  - **Stage detection:** from the prevout (VTXO key or checkpoint key) and the input's vout; the 156-byte preimage selects own-reserve.
  - **Refusal before any nonce:** it refuses any transaction that isn't the authorised melt: [x, bal−x to Kreq, P2A]; [x→dest, P2A]; [bal−x→Kres, P2A].
  - **Circuit inputs:** built exactly as `model.melt()` builds them.
  - **Shared values:** one Ac and one Lc for the package; S_new is computed from the co-signer's `now` at commit.
  - **Proving:** rapidsnark (PROVER=rapidsnark is the default), then simple-groth16's verifier witness, then prunesrv.
  - **After the VTXO stage is signed:** it writes `window_new` back for blindpay.
  - **On any refusal:** it cancels every open session.

## blindpay `ark` backend: written; setup/info wiring checked
- `blindpay.py` is a copy: BLINDPAY_BACKEND=ark goes to `arkpay.py`, onchain-dev is unchanged, and anything else exits 2.
- `blindpay.sh` enters integration's nix shell and route/env.sh.
- **setup** has two phases and can be resumed: a fixed share u, the vault (an Ark wallet's VTXO key), Cpol (7 inputs), the three verifier texts with Cpol pinned, their prunesrv names and CMRs, prog.json, the policy file, then registration.
- **receive:** `sdemo receive --state-secret u`.
- **pay:**
  - L signs on the co-signer's clock; Q or Op signs Ac over (path, x, dest key);
  - `assign-next --state-secret u`, so the change pays the same C;
  - `SDEMO_CHANGE_SPLIT_FACTOR=1 sdemo send`;
  - the new window opening is kept.
- **presign-recovery / recover:** `sdemo bundle`, then `recover-offline`.
- Checked: `info` without a reserve, `setup` without zkeys, and an unknown backend each give a clean JSON error.

## Run scripts (written, waiting for cp_reserve / own_policy2 zkeys; vtxo_reserve.zkey landed 13:29)
- `run-ark-melt.sh`: one melt with change, end to end (see Next).
- `run-m1-ark.sh` + `m1_ark.py`: M1's 11 steps on Ark. Destinations are Ark wallets d1/evil; the dev clock rolls the window; the recovery exit runs with the co-signer and captaind stopped; plus a blindness scan.
  - **Grading differs from onchain-dev:** a refusal must move nothing, but its stage isn't pinned. On Ark the WALLET refuses misused quotes and a rewound window (no proof exists, so no request is made or the session is cancelled), where the onchain-dev mint proved its own values and the engine refused.
- `arkpay.py` makes each circuit's verifier text once (placeholder pin 1), then substitutes Cpol. The vtxo_reserve base is generated (2.76 MB, pin found once).
- `--auth-for` and `--auth-by` are supported, and the vault address is pinned at setup, so sweeps pay the key committed in Cpol.

## Stack: up (route/up.sh), ports 19900–19939
- bitcoind 19900, postgres 19903, captaind 19904–19906, watchmand 19907, co-signer zk-off 19939, prunesrv 19938.
- The run dir is fresh but keeps integration's captaind mnemonic and co-signer root seed. **captaind's A = 03f252c4…8136 has been checked to equal the A pinned in the circuits.**
- `~/simplicityos-zk/.rq` is a symlink to `build/shepherd/.quickstart`, because postgres' socket path must stay under 103 bytes.
- `route/down.sh` stops everything.

## Next
1. Done: rebuild, route test, cell restart.
2. When `../build/{own_policy2,vtxo_reserve,cp_reserve}.zkey` exist: `./run-ark-melt.sh`. It does setup, a 300k deposit, the recovery pre-signature, a 100k melt with change and the blindness scan.
3. Then M1 with BLINDPAY_BACKEND=ark through this blindpay.sh.

## Risks not yet exercised
- That the change lands on the same C. Read in code, not yet run:
  - `assign-next --state-secret u` sets StateKeys[last+1] = u and only records the assignment; the key is not derived.
  - bark's change derivation takes index last+1, and the allocator assigns the inherited program to it (an overwrite).
  - StateKeys' `derive_public_key` and `local_keypair` return u for that index, so the change user share is U and the change key is C.
  - Still open: bark with two key indices that share one pubkey.
- One reserve VTXO per melt (CIRCUITS.md). After the first melt there is one change VTXO, so this holds.
- cp-reserve does not check that its Ac equals the Ac the vtxo-reserve stage signed. It relies on the checkpoint coin existing and on both circuits opening the same Ac.
