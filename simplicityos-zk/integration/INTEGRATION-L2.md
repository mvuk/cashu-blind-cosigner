# Level 2 on a real Bark stack: blind co-signing, end to end on regtest

`run-l2-blind.sh` makes a real arkoor payment from a program coin. Every signature the shepherd co-signer
contributes to it is blind: the co-signer never receives the payment's transactions, sighashes, outputs,
destination or amount. captaind is the stock binary, and it sees everything, as it always does.
`run-l2.sh` (the earlier prototype) still runs: it only checks blind views against the engine.

## What one payment needs, and what the co-signer gets

captaind requires checkpoints for every arkoor payment. A joint program coin `C = KeyAgg(U, S)` (VTXO key
`KeyAgg(C, A)` + Bark's tweak) paying its full value therefore needs three co-signer contributions:

| # | Signature | Key | Stage | What the proof says (circuit) |
|---|---|---|---|---|
| 1 | Bark's arkoor ownership attestation, `m = SHA256("arkoor cosign attestation" ‖ vtxo id ‖ count ‖ amount ‖ destination policy)` | `C` alone (BIP340) | `ownership` | m *is* such an attestation (a 32-byte domain prefix, so no Bitcoin sighash passes as one), and c is its well-formed blinded challenge (`l2/circuit/own_policy.circom`, 652,453 constraints) |
| 2 | the VTXO → checkpoint tx | `KeyAgg(C, A)` + VTXO tweak | `vtxo` | the hidden tx is Bark-shaped (v3, payment + P2A anchor), pays the coin's **checkpoint key** (`Kreq`, which the co-signer computes itself), value ≤ cap; c is well formed; captaind's partial pins its nonce (`l2/circuit/ark_policy.circom`, 976,111 constraints) |
| 3 | the checkpoint → arkoor tx | `KeyAgg(C, A)` + checkpoint tweak | `checkpoint` | the same circuit, `Kreq = 0`: the hidden tx pays the policy's **allowed key**, value ≤ cap |

For each signature the co-signer receives only:
- the coin record (`ProgramKey`, server key, exit delta, VTXO expiry, stage);
- `Com = Poseidon(m, β, ρ)`, *before* it reveals its nonce;
- `c` and the proof envelope.

It builds the blind view itself. The view is one `OP_RETURN` with `c`, `R_S*`, `Com`, the signing key's x,
`λ_S`, `λ_A`, `Kreq` and `σ`. Its engine (the `zk-blind` tier, ceiling 60,000 WU) checks the proof against
that view.

Run receipts: `receipts/l2blind-*.json`.
- `received_scan` is the scan of every request body the co-signer process received during the payment,
  on every route (`ZK_RECV_LOG`).
- `cosigner_requests_during_payment` is the raw requests.

## What was built (all overlays on scratch copies; no captaind change)

| Piece | Where |
|---|---|
| ark-cosign wire types: `simplicityos-zk/blind/1`, `POST /v1/blind/commit {key, server, exit_delta, expiry, stage, com}` → `{session, R_S1, R_S2, S}`, `POST /v1/blind/sign {session, c, envelope}` → `{s}`, `POST /v1/blind/cancel {session}` | `overlay/cosigner/blind.rs` (served by demo-cosigner `single`) |
| Co-signer: blind view built by the OS core from the coin record; `zk-blind` engine; `s = r1 + b_S r2 + c x` | `overlay/cosigner/blind.rs`, `overlay/cosigner/zk_engine.rs`, `l2/cosigner_view.py` (public math only) |
| `zk-blind` engine (`9becba13…`): blind views → Groth16 verifier; any other view → only a claim paying the recovery script committed in the program parameters (the pre-signed recovery at funding). An ordinary `/v1` spend of a blind coin is refused | `overlay/cosigner/zk_engine.rs` |
| Wallet: `ProgramCustody` routes a blind program's `begin_musig2`/`finish_musig2` (spends) and `sign_schnorr` (ownership attestation) to the wallet helper; refusals become `CustodyRefusal`, so bark stops the action and frees the VTXO | `overlay/wallet/apply.sh` → `build/hub-84de67d/programs/src/custody.rs`, driver `[patch]` |
| Wallet helper: stage detection; the policy check before any nonce; `Com`; the blinded client nonce `(U1 + R_S* + αG + βS, U2)` sent to captaind as an ordinary BIP327 nonce; c; proof; unblinding `s_C = nf(s + α*) + e λ_U u` | `l2/blindwallet.py`, `l2/blindlib.py` (on level2-blind/nested's musig/protocol) |
| The co-signer key in the circuit | `S = σ(K + T·G)`: non-hardened BIP32 from the co-signer's root key `K`, which is pinned (`l2/circuit/ktable.circom`); `T` is public, so the prover folds `σβT` into α. Per-program keys stay exactly as shepherd derives them, and no ark-cosign change is needed. captaind's key `A` is pinned too (`atable.circom`), so the circuits are specific to this co-signer and this server |

## Nonce rules (tests/README.md findings)

- **Commit before nonce.** The client sends `Com` (binding m and β) in `/v1/blind/commit`. The co-signer
  then picks `r1, r2`, and `b_S = H(R_S1 ‖ R_S2 ‖ Com)`. The proof ties `c` to the same `Com`.
- **One open nonce per key and stage.**
  - What's implemented: a second commit for the same `C` and stage, while one is open, is refused
    (`ROS guard`; test `concurrent-nonce-refused`).
  - Why not one per key: a payment needs `vtxo` and `checkpoint` open at the same time, because bark
    collects every nonce before captaind cosigns. So a key has at most three open nonces, one per stage,
    each bound to its own committed `Com`. With commit-before-nonce, an attacker can't choose c after seeing R.
  - What to know: this is still ≥ 1 open session per stage, not strictly one per key as asked. Enforcing
    exactly one per key would need bark to sign the package's inputs one after another.
- **Persistence.** Every session id is written to `ZK_BLIND_STORE` (`build/blind-store/`) before its nonce
  leaves, and again (`used` / `cancelled` / `expired`) before anything is signed. `r1, r2` exist only in
  memory. After a restart, every known session is refused, and nothing is restored from client data
  (test `restart-open-session-refused`). A used session replayed is refused (test `used-session-replay-refused`).
- Open sessions expire after 900 s (one proof takes about 1–2 min under load, and a payment proves its signatures one after another). The wallet cancels its other open sessions when any part of a
  package is refused, and cancels a stale session for the same key and stage before it commits again.

## Can two coins share a key and a policy? (finding 3)

- **The key.** `S = root / path(program id)`, and the program id is `H(engine, CMR, parameters)`.
  - The CMR pins the policy commitment `C_pol`, and the parameters are the recovery script. Two coins with
    the same policy and the same recovery script share `S`.
  - The coin key `C = KeyAgg(U, S)` still differs per user key `U`. Bark issues a fresh `U` per program key
    index, so two coins share `C` only when the same address is paid twice.
- **The input side.** The circuits leave the input-side digests (prevouts, amounts, scripts, sequences)
  free. A proof binds the signing key (`Qx` in the view, computed by the co-signer from the coin record),
  but not which outpoint of that key is spent.
  - So for two VTXOs under the same key, either can be spent with a session the wallet opened for the
    other. Both spends satisfy the same per-transaction policy, so no policy is bypassed.
  - What can't be enforced: anything across coins or across time (velocity, cumulative caps). Those need
    the input side bound, for example the VTXO id committed in the view (the co-signer knows its coin
    record) or a nullifier per spend.
- **Different policies.** These give different program ids, so different `S` and different verifier CMRs.
  One app's proof can't be used for another app's coin (Level 1's `cashu-proof-on-payroll-coin` shows the
  same for real coins).
- **The ownership verifier.** It is one per co-signer and doesn't depend on any policy. It proves only the
  message domain. An attestation is not a spend: the spends still need the policy proofs above.

## What the co-signer still learns (honest list)

- **At funding.** Two things go through the ordinary `/v1` route when a coin is received, so the
  co-signer sees the coin's amount and the recovery address. Payments are blind, funding is not.
  - the pre-signed recovery claim, which shepherd requires for every program VTXO;
  - the VTXO status attestation, which bark's receive asks of the key.

  Making these blind needs two more statements: the claim pays the committed recovery script, and a
  status-attestation domain proof (the same shape as the ownership one). Or the claim could be committed
  at key derivation.
- **Which coin.** The coin record names `C`, and from it the VTXO and checkpoint keys. The co-signer knows
  which of its coins signed, though not what it paid (README: "linking by key", level 3).
- **Timing.** It sees three requests per payment, close together.

## Not done

- **Change outputs.** The circuits prove one payment output plus the anchor, so the coin must pay its full
  value. Change needs a circuit with more outputs.
- **FROST panels.** The route is on `single`. A panel needs the same two rounds in frost-panel, with the
  members' nonces aggregated.
- **Security review.**
  - Not reviewed by a cryptographer: FW24 inside nested MuSig2, and the ownership domain proof.
  - Phase 2 of the setup has one dev contributor.

## Blind payment API (for callers such as the mint processor)

Full details: `MINT-API.md`. In short:

- **Stack.**
  - `integration/setup.sh` once.
  - `integration/up.sh` starts it: bitcoind, postgres, stock captaind, watchmand, and the zk-off co-signer
    with the blind route. Ports 19700–19739.
  - `integration/down.sh [--wipe]` stops everything, including prunesrv.
- **Wallet binary.** `$INT/build/target/demos/debug/sdemo`, the driver with the blind custody, plus this
  environment:
  - `ZK_BLIND_ENGINE=9becba13…76b2`;
  - `ZK_BLIND_WALLET=$INT/l2/blindwallet.py`;
  - `ZK_BLIND_POLICY_DIR` (`<program id>.json` = the private policy: cap, allowed key, salt, `C`, `prunesrv_name`);
  - `ZK_BLIND_STATE_DIR`;
  - prunesrv up with `blind=<the policy's verifier text>` and `own=$INT/l2/build/own.simpl`.
- **ZK coin.** A joint program file:
  - `engine` = the zk-blind id;
  - `program_hex` = the CMR of `l2/build/blind_base.simpl` with `C` pinned;
  - `parameters_hex` = the recovery scriptPubKey.

  Fund it with `sdemo <w> receive prog.json <addr-file>` while a payer sends to that address.
- **Pay.** `sdemo <coin-wallet> send <allowed destination address> <full coin value>`.
  - Exit 0 + `{"sent_sat", "spendable_sat", "to"}` on success. The recipient's VTXO is `<txid>:0`: txid =
    sha256d of `hidden.tx_hex` in the `"stage": "checkpoint"` `result.json` under `ZK_BLIND_STATE_DIR`.
  - Exit 3 + `{"error": "... blind co-signing refused: <reason>"}` on refusal. The coin stays spendable.
  - The proof inputs come from the policy file and from bark: no arguments. A payment takes 3 proofs,
    about 3–5 min.
