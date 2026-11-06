# integration-mint/ark/route: status at the deadline (13:10)

## Built (source only)
- `overlay/cosigner/blind.rs` (copied from integration/overlay/cosigner/ and changed):
  - the ROS guard is keyed by (key, stage, output index). Com is still sent first. Only cp-reserve accepts `output: 1`.
  - stages `own-reserve`, `vtxo-reserve` and `cp-reserve`, accepted only for keys under the new zk-reserve engine.
  - the per-reserve record, kept at `$ZK_RESERVE_STATE` (default `$ZK_BLIND_STORE/reserves.json`) and keyed by the joint key: C, S, L_x, Q_x, Op_x, recovery_spk, cmrs{own,vtxo,cp}, ac_used.
    - `POST /v1/reserve/register` checks that program = SHA256(cmr_own‖cmr_vtxo‖cmr_cp) and parameters = recovery spk. It refuses to re-register unless ZK_RESERVE_DEV_RESET=1.
    - `POST /v1/reserve/info` and `POST /dev/clock` (only with ZK_RESERVE_DEV_CLOCK=1).
  - commit returns `now` (the co-signer's clock) and `window_S` for reserve stages.
  - sign runs native checks ported from cosignerd.py: Q's (path 0) or Op's (path 1) BIP340 signature on tagged(AUTH_TAG, C, path, Ac), L's signature on tagged(LIAB_TAG, C, Lc, t u64le), and t no more than 600 s before the commit-time clock.
    - It also refuses an Ac that was already spent.
    - It picks the verifier CMR for each stage from the record.
    - It hands these fields to the view helper as `q.reserve`: S_old, S_new, Lc, Ac, now, path, output, t.
    - S advances, and Ac is marked spent, only when vtxo-reserve is signed. cp stages use S_old = S_new = S at commit.
- `overlay/cosigner/zk_engine.rs` adds the engine `SimplicityBtcZkReserve` (its own tag, so blind-tier keys keep their semantics).
  - It accepts a reserve view: one 0-sat output, OP_RETURN OP_PUSHDATA2 n with n > 257.
  - Otherwise it applies the blind tier's rules (blind view, or recovery claim to the committed spk).
- `overlay/apply.sh` is the copy of the integration overlay, plus the reserve engine in the `simplicityos-zk` engine set. It has been applied to `build/shepherd`.
- `build/shepherd` and `build/target/demos` are an rsync copy and an APFS clone of integration/build. integration/ is unchanged.

## Not done
- **Not compiled.** Next step:
  `mkdir ~/simplicityos-zk/.heavy.lock; cd build/shepherd/plugins/shepherd-demos/harness/cosigner && CARGO_TARGET_DIR=<route>/build/target/demos cargo build --release --offline; rmdir ~/simplicityos-zk/.heavy.lock`
  Run it inside integration's nix shell with RUST_1_98_BIN on PATH, as in integration/setup.sh.
  - The workspace crates rebuild because the path changed.
  - Expect small type fixes: `key.program.program()` / `parameters()` slice comparisons, and `tagged(&[&[u8]])` arguments.
- `l2/cosigner_view.py` is copied but not changed. It must:
  - build the reserve view from `q.reserve`, with the layout the circuits agent fixes in `../CIRCUITS.md` (not written yet at 13:08);
  - for cp-reserve, set Kreq = 0 for output 0 and the reserve's own VTXO key, `Coin(U,S,A,exit_delta,expiry,'vtxo').spk[2:]`, for output 1;
  - treat own-reserve as ownership.
- `l2/blindwallet.py` is copied but not changed (task 2). It needs:
  - detection of the four stages from the prevout and the output index;
  - a 2-output preimage in `own`;
  - reserve inputs (S_new, Lc, Ac shared across the package);
  - proving with rapidsnark;
  - the rec/auth fields sent on sign.
- blindpay.py `ark` branch (task 3): not started.
- The wallet custody overlay needs no Rust change: set ZK_BLIND_ENGINE to the zk-reserve engine id for the reserve wallet.
- Fixed user share for the change, so it pays the same joint key: not started (ARK-BACKEND.md item 1).
- No circuits or setups were present, so there was no end-to-end melt and no M1. No stack was started and no ports were used.

## Open design points
- cp-reserve does not check that its Ac matches an Ac the vtxo-reserve stage already signed (it can't rely on the order the stages finish in). The binding rests on the checkpoint coin existing, and on the circuits opening the same Ac.
