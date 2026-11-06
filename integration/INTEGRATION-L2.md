# Level 2 on a real Bark stack: what runs, and what has to change

`run-l2.sh` is a **prototype**. It shows the engine half live: the regtest co-signer process
(`zk-off`, the overlaid `demo-cosigner`) judges a blind view with its own engine registry, ZK tier
engine, universal verifier with the policy commitment pinned. The signing half (a co-signer that
signs a blinded challenge, and a wallet that drives it) is not wired. Nothing below needs captaind
to change: captaind stays a stock BIP327 signer that sees `m` and the transaction, as it does today.

## What `run-l2.sh` checks (regtest, live co-signer)

| Step | Expect |
|---|---|
| `s1-blind-view-accept`: session s1's proof on its own blind view (`POST /engine/evaluate`, ZK tier id) | accept |
| `s1-stock-engine-ceiling`: the same under the stock engine id | refuse (cost bound > 40,000 WU) |
| `s1-tampered-c`: one byte of `c` changed in the blind view | refuse |
| `s1-cross-session-proof`: session s2's proof on s1's blind view | refuse |
| `n*-…`: the same four for every nested-MuSig2 session in `level2-blind/nested/build/` that has `.prog`, `.cosigner_view.json` and `.result.json` | as above |

The blind view carries one `OP_RETURN` output (`c`, nonce data and, nested, `Com`, `Qx`, `λ_S`, `λ_A`);
there is no Ark transaction, sighash, destination or amount in it.

## The route changes a real blind co-signature needs

The Level 0/1 path (what `run-l0.sh`/`run-l1.sh` run) is: wallet → `POST /v1/prepare`
(`Signing::Solo { key, request, context: Arkoor{…} }`) → the co-signer rebuilds the logical view from
the package, evaluates, returns its nonce → `POST /v1/finish` with captaind's nonce (and partial) →
the co-signer's partial. The co-signer learns the transaction there by construction. Level 2 needs:

### 1. `ark-cosign` (shepherd hub, `interfaces/ark-cosign`): a blind signing variant

- `v1::Signing::Blind { key: ProgramKey | SoloKey, coin: BlindCoin }` where `BlindCoin` is the coin
  record the co-signer already knows or can check without the spend: `U`, `A`, exit delta (→ the
  output key `Q`, `λ_S`, `λ_A`), and the VTXO id it is authorised for. No `SpendRequest`, no PSBT, no
  `SoloSpendContext`.
- Two rounds, because the blind nonce coefficient binds the user's commitment first:
  - `POST /v1/blind/commit` → `{session, R_S1, R_S2}` (fresh `r1, r2`, stored per session, never reused);
  - `POST /v1/blind/sign {session, c, Com, proof_envelope}` → `{s}` with `s = r1 + b_S r2 + c·x`,
    `b_S = H_blind/noncecoef(R_S1 ‖ R_S2 ‖ Com)`. The session is consumed before any check (as
    `/v1/finish` does today).
- One blind session **per signature**: an arkoor send needs the checkpoint input and every arkoor
  output signed, so a package is N sessions, each with its own `c`, `Com` and proof (README
  "not yet": per-checkpoint signatures).
- `/v1/info` advertises `blind: ["schnorr-fw/nested-v1"]` and the engines it can judge blind views
  with (the ZK tier id `d8af971f…`), so wallets don't try it against a co-signer that can't.

### 2. `engine-api` (shepherd hub, `interfaces/engine-api`): a blind view kind

- `ViewKind::Blind` (encoding tag 2) beside `Native`/`Logical`: `tx` is the OS core's blind view
  (`OP_RETURN OP_PUSHDATA1 n <c><R_S*><Com><Qx><λ_S><λ_A>`), one zero prevout, `message: None`.
  Engines that don't support it refuse with `Malformed` (no engine sees a half-blind view by
  accident). The prototype uses `Native` with that transaction, which the 🌸 engines accept
  unchanged because they only read the transaction bytes.
- Bump to `engine-api/2` (the README's Level 2 row), since an engine's id commits to the view
  mapping.

### 3. shepherd co-signer (`shepherd-cosigner`, `cosigner/src/authorizer.rs`, `app.rs`; and `demo-cosigner`)

- `Authorizer::authorize_blind(&BlindRequest) -> AuthorizedBlind`: check the root and program
  identity as `solo_identity` does; recompute `Q`, `λ_S`, `λ_A` from the coin record; **build the
  blind view itself** from `(c, R_S*, Com, coin)` (never accept a view from the client); evaluate with
  the registry. The program must commit to the ZK tier engine (or a pairing-jet engine): the stock
  40,000 WU engine refuses (`run-l2.sh` shows it).
- Signer: `s = r1 + b_S r2 + c·x` with S's derived key for this program (`derive(root, program)`),
  nonce state as the solo signer keeps it today. FROST panels: each member runs `authorize_blind`
  and contributes its share of `s` (the panel's nonce is the FROST aggregate of the members'
  `R_S1, R_S2`); `frost-panel` needs the same two-round shape.
- Policy: rate limits per coin record, since the co-signer can no longer read amounts.

### 4. wallet (`shepherd-programs` custody; `bark` client signing; `sdemo` driver)

- A `BlindCustody` beside `LocalVtxoCustody`: for each input it must sign, instead of
  `prepare/finish` it runs `level2-blind/nested/protocol.py`'s `User`: `blind/commit` → own nonce
  `(u1, u2)` → client nonce `(R_U1 + R_S* + αG + βS, R_U2)` sent to captaind as an ordinary BIP327
  nonce → captaind's nonce and partial `s_A` → `c`, the proof (nested_policy circuit, ~minutes,
  outside the signing session where possible) → `blind/sign` → `s_C = nf(s + α*) + e λ_U u` →
  aggregate with `s_A`.
- The client's arkoor flow must accept that captaind signs **first** (its partial is a circuit
  input that pins `W`); check that bark's arkoor/checkpoint flow lets the client hold its partial
  until after captaind's, or add a client-side wait. captaind itself is unchanged.
- `EvidenceProvider` grows a `Blind` request kind (the proof is per session, not per program).

## What is ready vs not

| Piece | State |
|---|---|
| Engine half on the live co-signer (blind view, ZK tier, pinned C) | runs here (`run-l2.sh`) |
| Flat blind Schnorr algebra + proof + unblinded BIP340 signature | `level2-blind/` (Python dev co-signer, not the shepherd co-signer) |
| Nested MuSig2 beside stock captaind | `level2-blind/nested/` (being built in parallel; `run-l2.sh` picks its sessions up when present) |
| Routes, view kind, authorizer, wallet custody above | **not built** |
| Cryptographer review of FW24 inside nested MuSig2 | not done (DESIGN.md §6) |
