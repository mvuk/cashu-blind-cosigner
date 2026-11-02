# Demo plan: the simplest Cashu mint with a SimplicityOS reserve

Goal: a regtest demo, built with Nix. A CDK mint's Bark reserve leaves only
through melts, and a direct drain of the reserve is refused by the co-signer.
FROST is off and there is one mint. Each milestone is a runnable step.

## The stack

```
 cdk-mintd ──gRPC──► bark payment processor ──► shepherd-bark wallet
                                                    │  reserve VTXOs under a
                                                    │  solo SimplicityOS key S'
                                                    ▼
 bitcoind (regtest) ◄── captaind (stock) ◄── shepherd co-signer 🌸
                          + CLN for Lightning      runs the reserve program
```

Pins come from `flake.nix` inputs: `shepherd` (hub and quickstart),
`shepherd-bark`, and `cdk-payment-processors`.

## M0: a reserve that only pays small amounts (no CDK)

Works with today's code (✅ rows in `RESTRICTIONS.md`).

- Start the shepherd quickstart stack (`up.sh`, cell `simplicity-off`).
- Board a "reserve" wallet into a solo program coin with a cap program (R5),
  written with `author-btc` in the Bitcoin environment.
- Demo:
  1. the reserve pays 30 000 sat → co-signed;
  2. the reserve tries to send its whole balance to an attacker key →
     refused.
- This is `quickstart/demo.sh` steps 4–6 with a cap instead of a floor.

## M1: CDK in front (melt passes, drain refused)

Needs FINDINGS §5 items 1, 5 and 6.

- Patch the bark processor to build its wallet from shepherd-bark, with the
  reserve on a solo program key and a refresh loop.
- Keep change solo: a `ChangePolicy` that keeps program and mode.
- Deposits: Lightning lands on a hot key; a sweep moves it into the reserve
  (R14).
- Program R1 + R2 + R5: one server HTLC output under the cap, change to the
  reserve script, nothing else.
- Demo:
  1. mint 100 000 sat of ecash;
  2. melt 20 000 sat to a CLN invoice → co-signed and paid;
  3. call the processor's `send_arkoor_payment` to an outside key → refused.

## M2: melt-only for real (C1)

Needs FINDINGS §5 items 2 and 3.

- The mint signs each accepted melt quote: payment hash, amount and fee
  reserve.
- The processor attaches that record to the co-signing request.
- The program checks the record's signature, rebuilds the HTLC output from the
  hash, and bounds value ≤ amount + fee reserve (C1, R6).
- Demo: paying an invoice that has no melt quote is refused, even from the
  mint's own wallet.

## M3: velocity, floor, and a panel

- C2 velocity and R10 floor, from the co-signer's own counter.
- Swap the single co-signer for a 2-of-3 FROST panel (R17).

## Open checks before M1

- Does the shepherd quickstart already run CLN behind captaind for Lightning
  sends?
- Is the processor's bark 0.7.1 API close enough to the shepherd-bark rev in
  `plugins.lock`?
- Disk: the quickstart needs about 30 GB of cargo output. Building on the
  Ubuntu desktop may be quicker than on the Mac.
