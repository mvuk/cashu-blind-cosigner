# Ark reserve circuits (integration-mint/ark): artifacts and layouts for the route

Status: **all three set up** (DEV beacon phase 2; full hashes in `build/SETUP.txt`). The dev witnesses of all four honest stages (1, 2, 3a, 3b) give exactly the root the model's co-signer view expects, and every model session's unblinded signature verifies with BIP340 on the real sighash. Regtest only. DEV setups (fixed beacon phase 2), not a ceremony.

| Stage | Circuit | Constraints | ptau | zkey / VK (build/) | VK sha256 |
|---|---|---|---|---|---|
| 1 ownership (2 outputs) | `circuit/own_policy2.circom` | **682,796** | 2^20 | `own_policy2.zkey`, `own_policy2_vk.json` | `8a34de07cb35a27a7846d43094166590186876b2331c7fabb0b5b68f0274250e` (zkey `4737d972…a60a`; setup 7m09s + beacon 1m23s) |
| 2 VTXO → checkpoint | `circuit/vtxo_reserve.circom` | **1,098,375** | 2^21 | `vtxo_reserve.zkey`, `vtxo_reserve_vk.json` | `ed54077118a9a012849820237f513abc43b0ab8bb83433a889084c084d0c9a5c` (zkey `5b5052e0…1442`; setup 14m19s + beacon 2m43s) |
| 3a/3b checkpoint → arkoor | `circuit/cp_reserve.circom` | **1,034,418** (2^20 − 14k) | 2^20 | `cp_reserve.zkey`, `cp_reserve_vk.json` | `a7e3738b788899143a3e06a56ec1aaa08a138c41d1b723766184838dcb8370af` (zkey `2c9540d3…461e`; setup 12m08s + beacon 1m50s) |

- Production wasm/r1cs: `build/<circuit>_js/<circuit>.wasm`, `build/<circuit>.r1cs`. They pin the regtest
  co-signer root K and captaind's A, from `integration/l2/circuit/{ktable,atable}.circom` (the same as l2's `ap.zkey`).
- Dev builds (`dev/`) pin the dev K/A of `integration/l2/dev/keys.txt`. Witness tests only.
- Compile: `./compile.sh <circuit> dev|prod`. Setup: `./setup.sh <circuit> 20|21`. `./setup_all.sh` waits for the 2^21
  ptau, then runs all three. Each takes the heavy lock and appends the VK hashes to `build/SETUP.txt`.
- **Witness tests** (`tests/suite_ark_reserve.py`, dev wasm): **37/37 pass**. ua_vtxo_reserve_vectors 21/21,
  ua_cp_reserve_vectors 11/11, ua_own_policy2_vectors 5/5. Each negative fails at the exact rule line, or gives a root
  the co-signer's view does not accept (Q/L/S/now/path mismatches).
- The Python model of every input and view: `model.py` (`melt()`). The witness vectors are in
  `tests/suite_ark_reserve.py`.

## Common to all three

- **Public signal.** One signal, `root = SHA256(leaf0 || value as 32-byte BE)` with the top 3 bits cleared.
  - `leaf0 = outputs_hash(blind view)`. The blind view is a tx with one 0-sat output whose spk is
    `OP_RETURN OP_PUSHDATA2 <len u16le> <data>`, so `outputs_hash = SHA256(SHA256(u64be 0) || SHA256(SHA256(spk)))`.
  - `value = Cpol` for stages 2/3, and 0 for ownership.
  - Simplicity verifier: `GROTH_BINDING_JET=outputs_hash`, `GROTH_PIN_SIBLINGS=<Cpol hex>` (or 64 zeros for ownership).
- `Cpol = Poseidon(meltCap, velCap, windowLen, minOut, vaultHi, vaultLo, saltP)`.
  - It has 7 inputs. The reserve key is not among them: the co-signer writes Kreq/Kres itself.
  - `vault` is the vault's VTXO output key (x-only, 32 bytes, as hi/lo 128-bit halves).
- **Blind Schnorr core** (`ArkSign`, as `integration/l2/circuit/ark_policy.circom`):
  - `Com = Poseidon(mHi, mLo, beta[4], rho)`;
  - `R = R_S* + alpha*G + (sigma ? -1 : 1)*beta*K + W`;
  - `c = nf*lamS*e + beta`;
  - captaind's partial `sA*G = nf*W + e*lamA*A`.
- **The hidden txs are Bark's.** Version 3, locktime 0, one input with `Sequence::ZERO` (sha_sequences is a constant
  in the circuit), the last output P2A `(0, 51024e73)`.
  - The input side is computed in the circuit: `sha_amounts = SHA256(u64le amount)` and `sha_scriptpubkeys = SHA256(22 5120 Qx)`.
  - Stage 3 also computes `sha_prevouts = SHA256(cpTxid || u32le vout)`. Stage 3 leaves `sha_scriptpubkeys` free (input `shaSpks[2]`), as ark_policy does: computing it costs ~29k constraints and would push the circuit past 2^20, and a signature under Qx is only usable in a spend of P2TR(Qx).
- Byte order: 32-byte fields are big-endian. Field elements (Com, S, Lc, Ac) are canonical 32-byte BE. `now` is u64 BE.

## Stage 1: own_policy2 (key C = KeyAgg(U, S), BIP340, no tweak)

- **Preimage.** `pre` (156 bytes, private) = `"arkoor cosign attestation       " || vtxo_id(36) || u32le 2 ||`
  `u64le x || policy_pay(34) || u64le (bal-x) || policy_change(34)`.
- **Proven:**
  - the prefix;
  - count = 2;
  - `policy_change = 00 || 02|03 || x(C)` (VtxoPolicy::Pubkey(C)): the change goes back to the reserve's own key.
- **View data (257 bytes).** `<c><R_S*x><R_S*y><Com><Cx><lamS><0^32><MARK2><sigma u8>`.
  - `MARK2 = SHA256("simplicityos-zk/blind/ownership/v2") = e259f0f5cf4c53366e45481b47d94b0b8b512ecc6af8d2d102a99a1670734a1e`;
  - `lamS = a_S` in KeyAgg(U, S) (as l2's ownership).
- **Inputs.** `pre[156], beta[4], rho, alpha[4], nfOdd, c[4], Rs[2][4], Cx[4], lamS[4], sigma`.

## Stage 2: vtxo_reserve (key KeyAgg(C, A) + VTXO tweak)

- **Hidden tx.** `[(x, P2TR(Kreq)), (bal-x, P2TR(Kreq)), P2A]`, spending the reserve VTXO (amount bal).
- **Rules:**
  - `x <= bal`;
  - `bal-x >= liab`;
  - `x >= minOut` and `bal-x >= minOut`;
  - melt: `x <= meltCap`; sweep: `dest = vault`;
  - the window: `now >= wstart`; it rolls if `now >= wstart+windowLen`; `melted' <= velCap`;
  - `S_old = Poseidon(melted, wstart, saltS)`, `S_new = Poseidon(melted', wstart', saltS2)`;
  - `Lc = Poseidon(liab, saltL)`;
  - `Ac = Poseidon(path, x, destHi, destLo, saltA)`.
- **View data (394 bytes; spk = `6a 4d 8a 01` + data, 398 bytes).** The co-signer writes all of these fields:

  `<c><R_S*x><R_S*y><Com><Qx><lamS><lamA><Kreq><S_old><S_new><Lc><Ac><now u64be><path u8><sigma u8>`
  - `Qx` is the VTXO output key;
  - `Kreq` is the x-only checkpoint output key of C (`blindlib.Coin(...,'vtxo').kreq`);
  - `S_old` comes from its record, `S_new` from the client;
  - `Lc` is the commitment L signed; `Ac` and `path` come from the Q (path 0) or Op (path 1) signature;
  - `now` comes from its clock.
- **Inputs.** `x, bal, shaPrevouts[2], meltCap, velCap, windowLen, minOut, vault[2], saltP, melted, wstart, saltS, saltS2,`
  `liab, saltL, path, dest[2], saltA, now, beta[4], rho, alpha[4], W[2][4], nfOdd, sA[4], c[4], Rs[2][4], Qx[4], lamS[4],`
  `lamA[4], Kreq[4], sigma`.

## Stage 3: cp_reserve (key KeyAgg(C, A) + checkpoint tweak; 3a = vout 0, 3b = vout 1)

- **Hidden tx.** It spends `cpTxid:vout` (amount = value; zero fee) and pays `[(value, P2TR(outKey)), P2A]`.
- **Rules:**
  - vout 0 (payment): `Poseidon(path, value, outKeyHi, outKeyLo, saltA) == Ac`, the same Ac as stage 2. So it pays x to dest.
  - vout 1 (change): `outKey == Kres`.
  - `Cpol` is opened, so the verifier is pinned per reserve.
- **View data (291 bytes; spk = `6a 4d 23 01` + data, 295 bytes).** The co-signer writes:

  `<c><R_S*x><R_S*y><Com><Qx><lamS><lamA><Kres><Ac><vout u8><path u8><sigma u8>`
  - `Qx` is the checkpoint output key;
  - `Kres` is the reserve's own VTXO output key: `Coin(U,S,A,exit_delta,expiry,'vtxo').Qx`, with the change policy = C;
  - `vout` is the output index of the session, which the circuit binds through sha_prevouts.
  - The nonce guard is per (key, stage, vout).
- **Inputs.** `value, outKey[2], cpTxid[2], shaSpks[2], saltA, meltCap, velCap, windowLen, minOut, vault[2], saltP, beta[4], rho,`
  `alpha[4], W[2][4], nfOdd, sA[4], c[4], Rs[2][4], Qx[4], lamS[4], lamA[4], Kres[4], Ac, vout, path, sigma`.

## Wallet requirements found in shepherd-bark (for the route)

- `change_vtxo_split_factor = 1`. The default is 2, which splits change > payment into 2 outputs. The circuits take exactly one change output.
- `minOut >= 330` (P2TR_DUST). Then Bark never builds a dust-isolation output.
- The payment is output 0 and the change is output 1, in the checkpoint tx and in the attestation (`create_checkpointed_arkoor_with_vtxos`).
- **One input VTXO per melt.** A package with several reserve VTXOs gets one checkpoint per input, which the circuits don't model.
  Every reserve VTXO is under the same key, though, and each proof binds its own amount (sha_amounts). So a
  per-VTXO proof is sound: its floor `bal_i - x >= liab` is stricter than the total.
