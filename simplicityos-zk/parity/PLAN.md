# Feature parity with ~/cashu-simplicityos (regtest only)

The bar is `~/cashu-simplicityos/DEMOS.md` M0–M3. BithovenOS and SaplingOS are out of scope.

| Bar | Plain SimplicityOS | ZK version | Owner |
|---|---|---|---|
| M0 quickstart (program coin lifecycle) | 10/10 | levels 0/1 on regtest: 15/15, 19/19 | done |
| M1 reserve on Ark: melt, caps, velocity, sweep + floor, recovery exit | 11 steps | circuit `level2-reserve/` 17/17 standalone; needs the real blind route + recovery exit | next, after the L2 route |
| FROST panel cell (2-of-3; 3-of-5, 11-of-15 receipts) | 26/26 | agent running (`integration-frost/`, `level2-blind/frost/`) | running |
| M2 a real CDK mint in front | mint, melt, unauthorised spend refused | not started | after M1 |
| M3 caps, velocity, floor through the mint | 25/25 single co-signer, 26/26 panel | not started | after M1 |

## M2/M3, ZK version: what changes

The mint side is `processor/arkoor_processor.py` (a CDK gRPC payment processor, 263 lines). In the plain
version, `MakePayment` computes the next RECUR state, writes a melt vector with the quote key Q's signature
over the exact payment, and lets the reserve wallet send. The SimplicityOS co-signer then runs the
visible `cashu-reserve` program.

In the ZK version the processor is the **user** of the blind protocol:

1. `MakePayment(quote, address, x)`: build the hidden melt transaction (pay x to the melt destination,
   change back to the reserve's own key).
2. Get the liabilities record from L: `Lc = Poseidon(liab, saltL)`, t, signature. In the plain version
   L reads `keyset_amounts` (issued − redeemed) from the mint's database. Keep that source.
3. Quote authorisation: Q signs the salted commitment Ac to (path, x, dest), as `level2-reserve` does.
4. Commit (`Com`) → nonce R from the co-signer (one open nonce per key) → witness → proof (rapidsnark) →
   send c, the proof, S_new, (Lc, t, sig_L).
5. The co-signer's OS core checks sig_L and its freshness, builds the blind view, runs the engine, and signs
   blind. The processor unblinds, aggregates with captaind's partial (nested MuSig2) and broadcasts.
6. Report Paid or Failed to CDK exactly as today. A refusal must leave alice's ecash unspent, as in M3.

The mint quote side (`CreatePayment`, `WaitPaymentEvent`) receives into the reserve's address and is
unchanged, except that the reserve's window state S starts at the genesis commitment.

## Steps (ZK M2/M3 harness, `integration/` style, regtest ports of its own)

1. Fork `arkoor_processor.py` → `zk_arkoor_processor.py`, keeping the gRPC surface identical.
2. Reuse `cashu-mint.sh` (cdk-mintd at cdk 8006cc30, gRPC backend; the `ark-cashu` wallet) against the
   ZK reserve.
3. Re-run M2's 3 steps and M3's 5 steps. Score with the same counting as the plain version
   (25 single, 26 panel).
4. Add a scan of everything the co-signer received in the run: no melt amount, destination,
   liabilities or window state.
