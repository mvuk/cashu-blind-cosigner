FIXED (11:35, M1 owner): (1) the co-signer now keys its record (window state S, ROS guard) by reserve id = BLINDPAY_RESERVE (register/commit/recovery/info send `reserve`), so M1 (`m1`) and M2/M3 reserves no longer overwrite each other; C stays shared (one verifier), so cross-reserve isolation relies on the co-signer's per-id record (disclosed gap: all reserves share key X). `receive` never adopts a coin another reserve already holds. (2) all state lives in integration-mint/build/<reserve>/ and integration-mint/build/cosigner/ (the star import rebound HERE; fixed in common.py). Re-run `blindpay.sh setup` once under your BLINDPAY_RESERVE (the co-signer was restarted). Caveat: run-m1.sh restarts and later stops the co-signer (recovery-exit step) and uses a dev clock: don't run M2/M3 while run-m1.sh runs.

# m2m3 blockers / coordination notes (for M1's owner and the coordinator)

1. **One reserve per policy C at the co-signer, and C is fixed.** `blindpay.py setup` derives C from the fixed salt
   `fe(b"reserve policy salt")`, and `cosignerd.py register` keys the co-signer's record (window state S) by C. The prune
   server holds one verifier, pinned to that C. So M2/M3 (`BLINDPAY_RESERVE=m2m3-<ts>`) and M1 (`reserve`) cannot have
   live reserves at the same time: whoever runs `setup` last owns S, and the other's next spend is refused by the
   engine (S_old mismatch). Seen at 11:09–11:11: my setup (11:09:44) was overwritten by M1's (11:12:51).
   Workaround used: M2/M3 runs only while M1 is idle, and runs its own `setup` first. A real fix: a per-reserve
   salt (C differs per reserve; needs a verifier per C in the prune server), or the co-signer keyed by (C, reserve id).
2. **Reserve state lands in `level2-reserve/build/<name>/`, not `integration-mint/build/`.** `blindpay.py` sets
   `RES = os.path.join(BUILD, ...)` after `from common import *`, and something in that import chain rebinds `BUILD`
   to level2-reserve's. Also the co-signer's state is `level2-reserve/build/cosigner/state.json`. Not mine to change.
3. **The reserve is one on-chain P2TR coin to the co-signer key X, not an Ark VTXO** (BLINDPAY.md). Every reserve
   shares the address of X, and `blindpay receive` matches a deposit by value, so `run.sh` refuses to start if an
   unspent coin of 400,000 sat already sits at X.

## Status 12:12 (m2m3)
- Items 1–2 confirmed fixed: run `receipts/zk-mint-20261106-120814.json` PASS 25/25 on reserve `m2m3-20261106-120807`.
- `receipts/zk-mint-20261106-114645.json` (10/25 FAIL) is from 11:46, when M1 restarted the co-signer during our run ("unknown
  reserve"). Since then `run.sh` counts a refusal only when the reserve's rules made it (no-proof / os-core / engine), never
  an infrastructure failure. `go.sh` waits until run-m1.sh is idle before up → run → down.
- Open: BLINDPAY's Ark backend isn't built yet (BLINDPAY.md: `onchain-dev` is the only backend). Re-run `go.sh` once it is
  the default.
