# cashu-reserve on BithovenOS 🎼

The same reserve and the same 15 vectors as the SimplicityOS 🌸 program
(`../simplicity/`, `simplicity-runner/src/demos/cashu_reserve.rs`). Here the
rules are written in [Bithoven](https://github.com/ChrisCho-H/bithoven) with
its BIP448 extension pack, and the BithovenOS co-signer engine emulates
`OP_TEMPLATEHASH`, `OP_CHECKSIGFROMSTACK` and `OP_INTERNALKEY` when it judges a
spend.

[`cashu_reserve.bithoven`](cashu_reserve.bithoven) compiles to a 145-byte
tapscript leaf. Every spend of the reserve needs two rebindable signatures over
the template hash of the exact logical payment `[(x, dest), (bal − x, next state)]`:

| Path | Signers |
|---|---|
| melt | the mint's quote key **Q** + the policy signer **P** |
| sweep | the operator **Op** + the policy signer **P** |
| recover | the pre-signed recovery claim (co-signer, no program) |

## Where each rule lives

Bitcoin Script has no amount introspection, even with BIP448, so the rules
that compare amounts or read a clock can't be in the script. They move to P:
an independent signer, which can be a FROST panel. P runs the same checks as
the SimplicityOS program, and the script refuses any spend P hasn't signed.

| Step (M1) | Expect | Refused by |
|---|---|---|
| CR-02 pay EVIL with no quote signature (drain) | refuse | **script**: no Q signature |
| CR-03 a quote for D1 replayed to pay EVIL | refuse | **script**: the template differs |
| CR-04 a quote for 100k used to pay 150k | refuse | **script**: the template differs |
| CR-10 a melt signed by Op, not Q | refuse | **script**: wrong key |
| CR-05 melt 250k (cap 200k) | refuse | **P** |
| CR-06 velocity: 350k in the window (cap 300k) | refuse | **P** |
| CR-08 change claims the counter was not advanced | refuse | **P** (successor state) |
| CR-09 change to EVIL | refuse | **P** (successor state) |
| CR-12 sweep below the floor | refuse | **P** |
| CR-13 sweep to EVIL | refuse | **P** (cold vault only) |
| CR-14 stale liabilities record | refuse | **P** |
| CR-15 replay of an old state | refuse | **P** (successor state) |
| CR-01, CR-07, CR-11 melt, melt after the window rolled, sweep | accept | |

**15/15** through `engine-api/1`: `requests.json`, made by
`cargo run -p bithovenos-conformance cashu-reserve` in shepherd-bithovenos, then
replayed live by `harness/oracle.sh` on 2026-11-04. Both `bithoven-off` (one
co-signer) and `bithoven-on` (2-of-3 FROST panel, every member) pass with 0
disagreement. Receipts are in `receipts/m1-cashu-reserve-bithovenos/`.

```sh
harness/oracle.sh cashu-reserve bithoven-off   # one co-signer
harness/oracle.sh cashu-reserve bithoven-on    # 2-of-3 FROST panel
```

## What's honest to say

- **The script doesn't do arithmetic.** The SimplicityOS program enforces the
  cap, window and floor itself. Here they're P's software, and the script
  makes P's signature mandatory. The difference shows up when P is
  compromised. Against a compromised quote key alone, both versions hold.
- **The script does bind every signature to one transaction.** A quote can't
  be replayed to another payee or amount, and no signature over a message can
  be reused for another spend.
- **The successor state** is a stand-in script per state offline
  (`OP_1 <tagged('CashuBithoven/state/v1', s ‖ w)>`). On regtest it would be
  the program key salted with the state.
- **No REGTEST run yet.** There's no `bithoven/e2e.sh` here, so `run.sh`
  skips this demo in the BithovenOS cells. The wallet driver doesn't yet build
  Bithoven witnesses.
