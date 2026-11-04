# Demos: a Cashu mint whose reserve can only leave for melts

Everything runs on one machine, on regtest, built with Nix. Ark only, no
Lightning. Last full run: 2026-11-02 on macOS (aarch64), every milestone
passed in both co-signer cells.

```
 ark-cashu (user wallet) ──HTTP──► cdk-mintd ──gRPC──► arkoor processor
                                                          │ reserve: one RECUR coin,
                                                          │ a shepherd program wallet
                                                          ▼
 bitcoind (regtest) ◄── captaind (stock) ◄── shepherd co-signer 🌸 runs cashu-reserve
                                             (1 key, or a 2-of-3 FROST panel)
```

## The program: `cashu-reserve`

`overlay/shepherd-demos/simplicity-runner/src/demos/cashu_reserve.rs`.
Bitcoin-environment Simplicity (libsimplicity C).
- CMR `69931727c025…`, 3,511 bytes.
- Admission bound 2,314.6 WU.

It is a fork of shepherd-demos' `custody-policy` RECUR binding:
- **State:** the reserve is one coin whose state `(melted_in_window, window_start, bal)` is carried from spend to spend in its key.
- **What gets signed:** the *logical* payment, `[(x, dest), (bal − x, next state)]`, which the program recomputes on every checkpoint stage.

| Path | Rules |
|---|---|
| `melt` | the mint's quote key Q signs `tagged('CashuReserve/melt/v1', mint_id ‖ view ‖ sha256(quote_id))`; x ≤ 200,000 sat (per melt); window total ≤ 300,000 sat per 3,600 s |
| `sweep` | the operator signs; the destination is the committed cold vault; the liabilities record from L is ≤ 600 s old; the reserve left ≥ liabilities; counts toward the window |
| `recover` | the pre-signed claim to the committed L1 address (no co-signer, no server) |

Q, Op, L and the clock K are fixture keys held by the simplicity-runner. The
reserve wallet alone can't move the reserve.

## M0: SimplicityOS on Ark (shepherd's quickstart)

`quickstart/demo.sh`: board, arkoor, round refresh, and a program coin the
co-signer signs for only when its program passes. **PASS 10/10**
(`receipts/m0-quickstart/`).

## M1: the reserve program on Ark, no mint yet

`overlay/shepherd-demos/demos/cashu-reserve/simplicity/e2e.sh`, run by the
harness (`run.sh cashu-reserve <cell>`).

| Step | Expect | Result |
|---|---|---|
| a 1,000,000 sat deposit lands in the reserve's state-0 key | accept | ✅ |
| pay EVIL with no quote signature (drain) | refuse | ✅ program refused |
| a quote signed for D1, replayed to pay EVIL | refuse | ✅ program refused |
| a quote for 100k used to pay 150k | refuse | ✅ program refused |
| melt 150k to D1 under its quote | accept | ✅ D1 +150k, reserve 850k |
| melt 200k more inside the window (350k > 300k) | refuse | ✅ program refused |
| melt 150k after the window rolled | accept | ✅ reserve 700k |
| sweep 100k with liabilities 650k (would leave 600k) | refuse | ✅ program refused |
| sweep 50k to EVIL | refuse | ✅ program refused |
| sweep 100k with liabilities 550k | accept | ✅ cold vault +100k |
| co-signer and captaind stopped: the reserve exits by its pre-signed claim | accept | ✅ 600k paid on L1 |

**PASS 19/19** with one co-signer, **20/20** with the 2-of-3 FROST panel. The
extra step checks that two members each refused every refusal.

Offline: 15 engine vectors, PASS 15/15 in both cells
(`receipts/m1-cashu-reserve/oracle-results.json`).

## M2: a real Cashu mint in front

`scripts/cashu-mint.sh`. It runs:
- `cdk-mintd`: cashubtc/cdk 8006cc30, gRPC processor backend;
- `processor/arkoor_processor.py`: the `arkoor` custom method, its wallet the reserve;
- `ark-cashu`: a CDK wallet that mints and melts over `arkoor`.

| Step | Result |
|---|---|
| alice mints 400,000 sat of ecash by paying the mint's Ark address | ✅ reserve 400k |
| alice melts 100,000 to bob's Ark address | ✅ quote Paid, bob +100k |
| someone with the reserve wallet pays themselves 50,000 | ✅ program refused, reserve unchanged |

## M3: caps, velocity, floor, panel

The same run, continued:

| Step | Result |
|---|---|
| a 250,000 melt (above the 200,000 cap) | ✅ melt fails, program refused, alice keeps her ecash |
| a 150,000 melt (250k in the window) | ✅ Paid |
| a 100,000 melt (350k in the window) | ✅ melt fails, program refused |
| liabilities read from the mint's own database (`keyset_amounts`: issued − redeemed) | ✅ 150,000 |
| the operator sweeps 40,000 to the cold vault (would leave 110k < 150k) | ✅ program refused |

**PASS 25/25** with one co-signer, **26/26** with the FROST panel
(`receipts/cashu-mint/`).

## M1 on BithovenOS 🎼 (ORACLE)

The same reserve and the same 15 vectors, with the rules written in
[Bithoven](https://github.com/ChrisCho-H/bithoven) using its BIP448 extension
pack. The shepherd co-signer runs them through the BithovenOS engine
([shepherd-bithovenos](https://gitlab.com/matthewvuk/shepherd-bithovenos), not
published yet), which emulates `OP_TEMPLATEHASH`, `OP_CHECKSIGFROMSTACK` and
`OP_INTERNALKEY`. Program and notes:
`overlay/shepherd-demos/demos/cashu-reserve/bithoven/`.

Every spend needs two rebindable signatures over the exact logical payment:
- **Q or Op**, checked by the script. This stops drains, replays to another
  payee or amount, and spends by the wrong key.
- **The policy signer P.** It runs the cap, velocity window, successor-state,
  cold-vault, freshness and floor checks that the SimplicityOS program does
  in-script and Script can't, because Script has no amount introspection even
  with BIP448.

| Cell | Result |
|---|---|
| `bithoven-off` (one co-signer) | **PASS 15/15** (3 accept, 12 refuse), 0 disagree |
| `bithoven-on` (2-of-3 FROST panel, all three members asked) | **PASS 15/15**, 0 disagree |

Receipts: `receipts/m1-cashu-reserve-bithovenos/`. REGTEST (M1 end to end,
M2/M3 with the mint) isn't built for BithovenOS: the wallet driver doesn't
yet assemble Bithoven witnesses.

```sh
overlay/apply.sh   # also wires BithovenOS into .demo (co-signer, cells, oracle)
# build the co-signer with the local engine until it is published:
#   GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=url.$HOME/asia-talks/repos/shepherd-bithovenos.insteadOf \
#   GIT_CONFIG_VALUE_0=https://gitlab.com/matthewvuk/shepherd-bithovenos.git CARGO_NET_GIT_FETCH_WITH_CLI=true ...
.demo/shepherd/plugins/shepherd-demos/harness/oracle.sh cashu-reserve bithoven-off
.demo/shepherd/plugins/shepherd-demos/harness/oracle.sh cashu-reserve bithoven-on
```

## M1 on SaplingOS 🌱 (ORACLE)

The same reserve and the same 15 vectors, with the rules written as a Rust
program compiled to inline WASM. The shepherd co-signer runs it through the
SaplingOS engine
([shepherd-saplingos](https://gitlab.com/matthewvuk/shepherd-saplingos)).
Program and notes: `overlay/shepherd-demos/demos/cashu-reserve/sapling/`.

Every rule is in the program, as on SimplicityOS: the quote key, the 200k
per-melt cap, the 300k velocity window, the cold vault, the liabilities floor
and freshness, and the successor state. The program derives the next state's
key itself and checks that the change pays it.

| Cell | Offline (sapling-runner) | Live (harness/oracle.sh) |
|---|---|---|
| `sapling-off` (one co-signer) | **PASS 15/15** (3 accept, 12 refuse) | **PASS 15/15**, 0 disagree |
| `sapling-on` (2-of-3 FROST panel) | **PASS 15/15** | **PASS 15/15**, all three members asked, 0 disagree |

Receipts: `receipts/m1-cashu-reserve-saplingos/`. REGTEST (M1 end to end,
M2/M3 with the mint) isn't built for SaplingOS yet: there's no
`sapling/e2e.sh` for this demo.

```sh
overlay/apply.sh          # also registers the demo in sapling-runner
scripts/sapling-oracle.sh # toolchain, wasm byte check, offline oracle, live cells
```

## Run it

```sh
nix develop
scripts/setup.sh      # pinned shepherd + cdk into .demo/, overlay applied
scripts/build.sh      # ~25 min the first time
scripts/up.sh         # bitcoind, postgres, captaind, watchmand, co-signer
scripts/demo-all.sh   # M0, M1, M2+M3
QS_CELL=simplicity-on scripts/up.sh && QS_CELL=simplicity-on scripts/demo-all.sh   # FROST panel
scripts/down.sh --wipe
```

## What's honest to say about it

- **One reserve coin.** The demo mint takes one deposit. Several deposits would
  be several coins, each with its own window. A shared window needs
  multi-input transitions, which aren't built.
- **Fixture keys.** Q, Op, L and K are fixture keys signed by the runner, not
  an HSM, a separate signer or a real clock. Times in M1 are synthetic. In M2
  and M3 the clock record carries the real time.
- **Liabilities.** In M3, L's number comes from the mint's own database. If the
  mint lies to L, the floor is wrong. Users checking their own inclusion, or an
  outside attestor, is what makes it meaningful (FINDINGS §4).
- **Printing.** The mint can still print ecash and melt it. Within the window
  and the cap, the reserve sees a valid melt (RESTRICTIONS, last section).
- **Patches to shepherd.** The overlay changes two things in the pinned
  shepherd checkout:
  - it adds the `cashu-reserve` demo to shepherd-demos;
  - it patches the wallet driver with `address-script` and a 10-second grace
    in `receive`.

  Nothing else in shepherd changed.
