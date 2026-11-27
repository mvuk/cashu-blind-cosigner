# Findings: can SimplicityOS restrict a Cashu mint's reserve today?

_2026-11-02. Read from fresh clones: `cashubtc/cdk` (main 8006cc30 and branch
`bls-federation` 3183d04b), `cashubtc/cdk-payment-processors` (d7244e2),
`cashubtc/nuts` (1363de4), and `matthewvuk/shepherd`, `shepherd-bark`,
`shepherd-cosigner`, `shepherd-simplicityos`, `shepherd-demos` (2026-10-20 heads).
It builds on `shepherd-demos/CASHU.md` (2026-10-19)._

**Short answer:** on Ark, yes, and it now runs (see `DEMOS.md`). On
Lightning, not yet. Binding issuance needs CDK work.

> **Correction (2026-11-02, after building).** This document first said joint
> keys can't enforce melt-only, because the co-signer only sees the checkpoint
> transaction. That holds for a plain joint key, but not for shepherd's
> **RECUR binding**. There:
> - the parties sign the *logical* payment;
> - the program recomputes it and checks the signature on every checkpoint
>   stage;
> - the change goes to the next state's key, which the program derives itself.
>
> The `cashu-reserve` program uses this. Melt-only, caps, velocity and the
> solvency floor all run on regtest through a real CDK mint, with no changes
> to shepherd's co-signer or allocator. Sections 2, 3 and 5 below describe
> the solo-key and Lightning paths, and still apply there.

## 1. The melt path, as the code runs it

The CDK Bark processor (`crates/bark/src/backend.rs`, stock bark-wallet 0.7.1):

| Step | Bark call | Line |
|---|---|---|
| bolt11 mint quote | `bolt11_invoice` | 2540 |
| on-chain mint quote | address from a separate BDK wallet, then `board_psbt` after 1 conf | 2495, 1393 |
| deposit detection | polling in `wait_payment_event`, `try_claim_all_lightning_receives` | 3073, 3098 |
| melt to Lightning | `estimate_lightning_send_fee`, fee cap, `pay_lightning_invoice`, `check_lightning_payment` | 2984, 2116, 3015, 3021 |
| melt on-chain | `send_onchain` (an offboard) | 2864 |
| melt to Ark address | `send_arkoor_payment` (custom method) | 2746 |

The processor never refreshes VTXOs (`run_daemon: false`, line 978).

A Lightning send in bark (`shepherd-bark/bark/src/actions/lightning/pay.rs`,
504-616) is an **arkoor package**. Output 0 is `ServerHtlcSend{htlc_key,
payment_hash, htlc_expiry}` worth amount + fee, and the change goes to a fresh
`htlc_key`. The payment hash lives only inside the taproot tree (internal key
`musig(user, server)`), so it shows up as an ordinary P2TR output. After a
successful payment the user signs nothing more. A failed payment is revoked by
a second arkoor spend signed by `htlc_key`.

## 2. What the SimplicityOS co-signer can see

| Key mode | VTXO key | What the program sees for an arkoor spend |
|---|---|---|
| joint | `KeyAgg(KeyAgg(U,S), A)` | only the checkpoint tx: every output is the checkpoint script, so destinations, values and the HTLC are invisible (`shepherd-cosigner/cosigner/src/authorizer.rs:99-102`) |
| solo | `KeyAgg(S', A)` | a logical view with the real output scripts and values (`authorizer.rs:188-199`) |

- The program can bound the HTLC's **value** and match output scripts.
- It can check the **payment hash** only if the witness carries `htlc_key`,
  hash, expiry, server key and `exit_delta`, so the program can rebuild the
  P2TR output. No program does this yet.
- `Operation::Lightning` exists in `engine-api` (`view.rs:50`) but is never
  emitted. Bark's operation bytes, which hold the payment hash, are not
  forwarded.
- The evidence provider only sees a `SigningInput`, so a signed melt-quote
  record can't be attached yet.

## 3. What shepherd-bark routes, and what blocks the reserve

- Every signature by a program key goes to the co-signer, whatever the
  operation (`programs/src/custody.rs:465-600`).
- **Change is forced to joint keys** (`programs/src/allocator.rs:33,39`). So
  the change from a solo reserve, including the HTLC and revocation keys, lands
  where C1 can't be enforced. **This is the first blocker.**
- Solo keys refuse `LightningReceive` (`legacy/solo.rs:273`, ATLAS D37, still
  open). A solo reserve can't take bolt11 deposits straight in.
- Dynamic exits are refused for program keys, which only leave through
  pre-signed recovery claims. The HTLC timeout exit can't run.
- The CDK processor is not wired to shepherd-bark at all.

## 4. CDK federation and binding issuance

- The federation code is only on branch `origin/bls-federation` (callebtc,
  2026-10-19), not on `main`.
- Ecash is blind-signed with **threshold BLS12-381**:
  - keysets use version byte `02`;
  - NUT-12 DLEQ is dropped;
  - the wallet Lagrange-combines the members' partial signatures itself
    (`wallet/federation.rs:215`).
- Mint signing already requires an accepted journal entry and a paid quote,
  plus a quorum of payment observations covering `amount_issued + new`
  (`cdk/src/mint/federation/application.rs:2193`, `helpers.rs:471-498`). So
  **issuance tied to deposits already exists inside the federation.**
- Reserve spends release FROST shares only for an accepted plan. For a
  Lightning send, `validate_bark` binds the payment hash, amount, fee and
  inputs (`cdk-axum/src/federation/frost_signing.rs:1455-1600`). That covers
  C1 for an honest guardian, as hand-written Rust.
- **Missing in CDK:**
  - a share an outside party is required to hold (no weighted or nested
    access structure);
  - a counter attested by consensus (`keyset_amounts` on `main` is per-mint
    and internal only);
  - any check of a reserve spend against issued minus redeemed;
  - a proof-of-liabilities NUT.
- **The suggestion in 2.1.6.4 of the library needs:** additive composition
  `K = K_fed + K_out` (wallet combine, keyset ID and DKG changes), or giving
  the outsider several share IDs.

## 5. What C1 over Lightning still needs, in order

(For Ark melts, the RECUR binding already does it; see the correction at the top.)

1. Keep reserve change solo (a `ChangePolicy` that keeps the program and mode),
   or give joint keys a logical view.
2. Emit `Operation::Lightning` and forward the payment hash and HTLC parameters
   to the program.
3. Let the evidence provider attach a signed melt-quote record to the witness.
4. Write the reserve program: allow the HTLC output and change, the revocation,
   and refresh and forfeit; refuse everything else.
5. Decide how Lightning deposits reach the reserve while solo keys refuse
   receives (receive on a hot key, then sweep into the reserve).
6. Point the CDK processor at shepherd-bark, and add a refresh loop.
