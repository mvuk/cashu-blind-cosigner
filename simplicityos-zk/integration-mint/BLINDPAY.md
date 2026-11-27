# BLINDPAY: the reserve melt/sweep API for the mint processor (stable)

**Backend: `BLINDPAY_BACKEND=onchain-dev` (the only one built; the default).** The reserve is an on-chain regtest
coin and the co-signer is `cosignerd.py` (level2-reserve's OS core + the SimplicityOS engine via gateexec), NOT the
shepherd co-signer and NOT an Ark VTXO. That is not parity with cashu-simplicityos (an Ark VTXO spent arkoor through the
real shepherd co-signer and stock captaind). `BLINDPAY_BACKEND=ark` is refused (exit 2) until it exists; see
"Why no Ark backend yet" below. Every receipt carries `"backend"`.

One command. One JSON object on stdout. Exit 0 = done, 3 = refused (nothing moved), 2 = error.
It enters the nix shell itself; callers need no environment. Needs the stack: `integration-mint/up.sh`.

```sh
B=~/simplicityos-zk/integration-mint/blindpay.sh

$B info                                     # {"reserve_address","reserve_key","balance_sat","outpoint","window":{...},"cosigner"}
$B receive --amount N --quote QID [--timeout 900]
     # blocks until N sat land at the reserve address (the mint quote's "request");
     # first line on stderr: "address <bcrt1p...>"; also `$B address` prints it at once.
     # -> {"status":"received","amount_sat":N,"outpoint":"txid:vout","quote":QID}
$B pay --path melt|sweep --amount X --dest DEST --quote QID [--liab-db MINT.sqlite | --liab N]
     # DEST: a bcrt1p... (P2TR) address, or a 64-hex x-only key; for a sweep: "vault" (the cold vault)
     # -> {"status":"paid","txid":..,"quote":QID,"amount_sat":X,"reserve_after_sat":..,"proof_s":..,"engine":{..}}
     # -> {"status":"refused","stage":"no-proof|os-core|engine","reason":"..","quote":QID}   (exit 3)
$B attack-drain --amount X --dest DEST      # the reserve wallet without Q (a forged quote key): must be refused (exit 3)
$B liabilities --liab-db MINT.sqlite        # {"liab_sat": issued - redeemed}
```

Python callers: `subprocess.run([B, "pay", "--path", "melt", ...])`, read stdout as JSON, map
exit 0 → QUOTE_STATE_PAID, exit 3 → QUOTE_STATE_FAILED (the melt fails; CDK keeps the ecash unspent).

## What `pay` does (the processor is the USER of the blind protocol)

1. **L's record.** L reads the mint's own database, `select sum(total_issued) - sum(total_redeemed) from keyset_amounts`
   (`--liab-db`; `--liab N` overrides, for M1), and signs `Lc = Poseidon(liab, saltL)` with time t (fixture key L).
2. **Q's authorisation.** Q (the mint's quote key; Op for a sweep) signs `Ac = Poseidon(path, x, destHi, destLo, saltA)`;
   saltA is derived from the quote id and fresh randomness.
3. Commit: the co-signer returns its nonce R and its clock `now`.
4. Witness → Groth16 proof (`level2-reserve/circuit/reserve.circom`, rapidsnark) for the hidden spend
   `[(x, dest), (bal − x, reserve)]` with the window state S → S_new.
5. Send c, the pruned verifier envelope, S_new, (Lc, t, sig_L), (Ac, sig_Q). The co-signer's OS core checks sig_L
   (≤ 600 s old) and sig_Q/sig_Op natively, builds the blind view from its own S and clock, runs the SimplicityOS
   engine (libsimplicity, 60k WU), signs blind on accept and advances S.
6. Unblind → BIP340 signature on the real transaction → broadcast to regtest bitcoind, mined → `txid`.

The co-signer never receives x, dest, bal, liab, the window state or the transaction (scan: `blindscan.py`).

Fixture keys Q, Op, L are dev keys (as cashu-simplicityos). Ports: bitcoind 19800/19801, co-signer 19810, prune server 19820.

## Where the reserve lives (read this, M2/M3)

The reserve is ONE regtest **on-chain** P2TR coin, key path to the co-signer key X (the shape
`level2-reserve/reserve.circom` proves as-is). It is not an Ark VTXO: the Ark blind route (integration/) has no
change outputs and its circuits don't carry the reserve rules, and a merged circuit doesn't fit the 2^20 setup in
the time given. So: a deposit is an on-chain payment to `$B address` (e.g. `bitcoin-cli -rpcport=19800 ... sendtoaddress`,
then a block), and a melt pays an on-chain P2TR output to DEST. The transactions pay no fee (the circuit fixes
outputs = [x, bal − x]); our bitcoind runs with `-minrelaytxfee=0 -blockmintxfee=0`.
RPC: `127.0.0.1:19800`, user/pass `demos`/`demos`, wallet `miner`. Helper: `$B mine N`, `$B fund ADDRESS SATS` (pays + mines 1).

**State:** `build/reserve/` (the mint side) and `build/cosigner/` (the co-signer's S). Never delete them by hand; `blindpay.sh setup`
starts a new reserve (and re-registers it with the co-signer). Run M1 and M2/M3 one after the other, not at the same time.

## Why no Ark backend yet (as of 11:50; the full remaining plan is ARK-BACKEND.md)

integration/'s blind route passes (l2blind 17/17), but its circuits prove ONE output: the coin's full value to one
allowed key, ≤ cap. A reserve melt needs pay + change back to the reserve, plus the reserve rules (Q/Op authorisation
commitment, L's liabilities floor, window state S → S_new, vault-only sweeps). Doing that on the Ark route needs:
- a stage circuit = ark_policy.circom (976,111 constraints) + reserve rules (~120k) + a second output: past 2^20, so a
  2^21 powers-of-tau (not in toolchain/ptau) and a new phase-2 setup;
- the checkpoint stage twice (payment and change each get their own checkpoint → arkoor tx, so two blind sessions on
  the same key and stage: the route's ROS guard allows one);
- own_policy.circom for a two-output attestation preimage (it is fixed at 114 bytes, one output);
- the reserve's change paying the same joint key (a fixed user share, as RECUR's `--state-secret`), so the
  co-signer can name the change key itself.
None of that fits the deadline. onchain-dev keeps the same API, so the processor will not change when it lands.

## Receipts

| Receipt | Backend | Result |
|---|---|---|
| `receipts/m1-20261106-115120.json` | onchain-dev | PASS 24/24 (M1's 11 steps, extra refusals, balances, recovery exit, co-signer blindness scan) |
