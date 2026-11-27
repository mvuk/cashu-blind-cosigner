# Level 2: the blind Cashu reserve

**The mint operator can't rug the reserve, and the co-signer stays blind.** Money leaves the reserve only through
spends that a proof can show follow the reserve's rules. The co-signer checks the proof and signs blind: it never
sees the transaction, the amount, the destination, the balance, the liabilities or the window state.

This builds on level 2 (`level2-blind/`: blind Schnorr, the blind view, the universal verifier in the SimplicityOS
engine). It copies what it needs from there and does not change `level2-blind/` or `tests/`.

## The rules (`circuit/reserve.circom`, 771,396 constraints)

A spend of the reserve (balance `bal`) is a hidden transaction with two outputs: the payment `(x, dest)` and the change
`(bal − x)`.

| Rule | How it is enforced |
|---|---|
| The change goes back to the reserve | the circuit builds the change output itself, to the reserve key (in the policy) |
| `bal` is the coin's real amount | the circuit computes `sha_amounts = SHA256(u64le bal)` inside the sighash |
| **Reserve left ≥ liabilities, on every spend** | `liab` must open `Lc = Poseidon(liab, salt)`, the commitment the attester L signed; `bal − x ≥ liab` |
| Melt: at most 200,000 sat each | `path = 0 → x ≤ meltCap` |
| Melts need the quote key Q, sweeps the operator Op | `(path, x, dest)` opens `Ac`, which Q or Op signed; the OS core checks the signature natively |
| Dust floor: no output under 330 sat | `x ≥ minOut`, change `≥ minOut` |
| Sweep: only to the cold vault | `path = 1 → dest = vault` |
| At most 300,000 sat per 3,600 s, across melts and sweeps | the window state `(melted, wstart)` opens `S_old`; rolls when `now ≥ wstart + 3600`; `melted' ≤ velCap`; `S_new` commits the new state under a fresh salt |
| The policy can't be swapped | `C = Poseidon(meltCap, velCap, windowLen, vault, reserve, salt)`, pinned in the verifier program |

plus level 2's blind Schnorr: `m` (the hidden transaction's BIP341 sighash), `R' = R + αG + βX`, `e`, `c = e + β`.

**The co-signer's OS core** keeps, for this reserve, the current `S`, L's key and `C`. It checks L's BIP340 signature
on `(C, Lc, t)` and that the record is at most 600 s old, natively, before the engine runs. Then it builds the
blind view itself, one 0-sat output `OP_RETURN <c><Rx><Ry><S_old><S_new><Lc><now>`, with `S_old` from its own record and
`now` from its own clock. The engine runs the verifier against that view, so a proof made for any other state,
liabilities or time fails inside the engine. On accept it signs blind and advances `S` to `S_new`.

## Results (`run.py`, out/summary.json): 17/17

One reserve of 1,000,000 sat, the cases in order (the state carries from each accepted spend to the next).
Engine verdicts are from the SimplicityOS engine (libsimplicity C, Bitcoin jets), ceiling 60k WU.

| Case | Attempt | Result |
|---|---|---|
| RS-01 | melt 150k to the Lightning gateway; liabilities 700k | ✅ **signed**: proof 1.6 s, engine accept, 48,958,857 mWU, BIP340 signature verifies (libsecp256k1) |
| RS-02 | melt 200k more in the same hour (350k > 300k) | ❌ no proof can exist |
| RS-03 | **rug:** change of 750k to EVIL instead of the reserve | ❌ no proof can exist |
| RS-04 | **rug:** sweep 300k leaving 550k under 700k of liabilities | ❌ no proof can exist |
| RS-05 | **rug:** sweep 50k to EVIL | ❌ no proof can exist |
| RS-06 | **rug:** L attests 700k, the mint proves with liabilities 0 | ❌ engine refuses (28.3 ms): the proof is for another `Lc` than the one L signed |
| RS-07 | liabilities record 900 s old | ❌ OS core refuses before the engine |
| RS-08 | **rewind:** prove from the genesis window state to dodge the 150k already melted | ❌ engine refuses (17.4 ms): the proof is for another `S_old` than the co-signer's |
| RS-09 | melt 250k (over the 200k cap) | ❌ no proof can exist |
| RS-10 | sweep 100k to the cold vault after the window rolled; liabilities 650k | ✅ **signed** (engine 19.0 ms) |
| RS-11 | melt 150k in the new window; liabilities 500k | ✅ **signed** |
| RS-12 | **drain:** melt 20k to EVIL, authorised by a key that is not Q | ❌ OS core refuses (no valid quote signature) |
| RS-13 | a quote Q signed for D1, replayed to pay EVIL | ❌ engine refuses (18.4 ms): the proof is for another `Ac` |
| RS-14 | a quote for 10k used to pay 40k | ❌ engine refuses (18.1 ms) |
| RS-15 | a sweep authorised by Q (a melt key) instead of the operator Op | ❌ engine refuses (18.5 ms): the path differs |
| RS-16 | dust: melt 100 sat (under the 330 sat floor) | ❌ no proof can exist |
| RS-17 | melt 30k to D1 under its quote; liabilities 400k | ✅ **signed** (engine 18.4 ms, BIP340 signature verifies) |

Proofs: rapidsnark, 1.1–1.7 s each; every engine run 48,958,857 mWU. Groth16 setup: PSE ppot 2^20 + one dev contributor (7 min warm; 76 min the first time). The full run: 855 s.

## Run

```sh
nix develop .. -c ./setup.sh                        # compile + Groth16 setup (about 76 min)
PROVER=rapidsnark nix develop .. -c python3 run.py  # the 11 cases, about 10 min (most of it the first verifier generation)
```

## What this does not do yet (honest list)

- **L is trusted to read the books honestly.** L signs a commitment to the liabilities; it could sign a wrong number.
  `FEASIBILITY.md` §2.2 design 1 (a ZK liabilities proof over the mint's sum-trees) would replace that trust.
- **Printing ecash outside the books** is not caught (`FEASIBILITY.md` §2.1: needs an issuance key share, CDK work).
- **Q and Op's signatures are checked by the OS core**, like L's; the circuit opens their commitment `Ac`. The co-signer
  therefore learns whether a spend is a melt or a sweep.
- **The recovery claim** (`circuit/claim.circom`) is compiled but not yet set up or run. See HANDOFF.md.
- **Input binding**: `shaPrevouts` is free (tests/SCOPE.md `l2_other_coin_same_key`); the nested change circuit fixes it.
- **L's signature is checked by the OS core**, not inside the circuit, to stay within the 2^20 setup. The co-signer
  learns L's key and the time `t` of the record, not the liabilities.
- **One input, P2TR key path to the co-signer key X**, as level 2. Bark's nested MuSig2 and the several co-signatures of
  an Ark payment are level 2's open items too.
- **Dev setup and dev keys**: one phase-2 contributor; Python crypto, no constant time. No cryptographer review.
- The co-signer knows which reserve it signs for (its per-reserve record), as level 2 knows which key it uses.
