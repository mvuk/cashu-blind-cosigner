# 15: A universal blind ZK co-signer for Bark

_2026-11-05. Design research only: no repo outside this folder was changed, and
nothing was committed._

**Tags**
- **[M] measured:** run on this Mac.
- **[R] read:** in code, docs or papers. File references are relative to
  `~/asia-talks/source/` or `~/asia-talks/repos/shepherd/plugins/` unless they
  say otherwise.
- **[I] inferred:** reasoned, not tested.

**Constraint:** Bark client side only. That covers the wallet, shepherd-bark,
the shepherd co-signer, the ark-cosign protocol, cosigner-topology and FROST,
and the SimplicityOS engine and its extensions. captaind stays stock.

**Goal:** one lightweight co-signing service that any shepherd app can use. It
checks a ZK proof and signs, and it learns as little as possible:
- not which app it is serving (a Cashu mint, custody, escrow and so on);
- ideally not the transaction;
- at most, not even which coin.

## Short answer

| Level | Hidden from the co-signer | Still visible to it | Verdict |
|---|---|---|---|
| **L1 app-blind** | which app, its policy, its parameters and state | the full tx (amounts, scripts, coin graph), timing, which coin | 🟢 about 2–3 weeks on top of the FEASIBILITY roadmap. **No engine, protocol or captaind change.** |
| **L2 tx-blind** | the transaction, the sighash and the final signature (unlinkable) | which coin (it signs with a per-coin key), timing, the kind of operation | 🟡 the algebra works with a non-blind captaind in the same MuSig2 aggregate ([M], below). It needs a FW24-style NIZK per signature (about 0.7–1M BN254 constraints), 3–4 proofs per Ark spend, new ark-cosign routes, and **a cryptographer's sign-off on a composition nobody has published** (blind partial inside nested MuSig2). About 2–4 months. |
| **L3 coin-blind** | the coin, its key and its program id as well | that someone used the service, timing, request size | 🔴 for now. Key derivation moves into the circuit (3–4 variable-base secp256k1 multiplications, +4–6M constraints). Stateful policies need nullifiers. Research grade. |

**Recommended path:** ship L1. Build L2 behind a feature flag once a
cryptographer has reviewed §6.Q1–Q4. Treat L3 as research, possibly with a
secp256k1-native proof system instead of Groth16.

---

## 1. How the keys fit together today ([R])

### 1.1 Two modes

From `matthewvuk_shepherd/interfaces/ark-cosign/PROTOCOL.md` §1, `program.rs`,
`nested.rs`, and `matthewvuk_shepherd-cosigner/README.md`.

| Mode | VTXO key | Off-chain spend key (what captaind co-signs) | Signers |
|---|---|---|---|
| joint | `C = KeyAgg(U, S)` | `Q = KeyAgg(C, A)`, then an x-only taproot tweak of the spent output | user U, co-signer S, server A |
| solo | `C = S'` | `KeyAgg(S', A)` | co-signer S', server A |

### 1.2 How the co-signer's key is derived

The co-signer's key is **neither a tweak by CMR nor a FROST share by default.**
It is a BIP32 non-hardened child of the co-signer's root:
- `S = root / program_derivation_path(Program::id)`, normalised to an even point;
- the path is `SAPI` followed by the 256 bits of the id spread over 9 child
  indices (`program.rs:131-143`);
- `Program::id = tagged("Sapio/Emulation/Program/v1", engine ‖ len ‖ program ‖ len ‖ parameters)`.

For SimplicityOS 🌸, the parts of the id are:
- `program` is the 32-byte **CMR**;
- `parameters` "salt the program id only". The Simplicity program never sees
  them (`shepherd-simplicityos/README.md`, `src/lib.rs`).

So the CMR reaches the key through the id, and a non-hardened derivation is an
**additive tweak**: `S = root_pub + t·G`, where anyone holding the root xpub and
the id can compute `t`. This fact is what L3 builds on.

### 1.3 Nesting

The nesting is two-level MuSig2 (BIP327 coefficients at each level), and it is
unreviewed (the `nested.rs` header).

The co-signer's partial signature is:

`s_S = ±(r1 + b·r2) + c · (a_S · a_C · g) · x_S`

where:
- `b = H_noncecoef(aggnonce, Q, m)`;
- `c = H_BIP340(R_eff, Q, m)`;
- `a_S` and `a_C` are the inner and outer KeyAgg coefficients;
- `g` is the parity of Q.

The user adds the two inner nonces together and **presents the sum to captaind
as one ordinary client nonce** (`Session::group_nonce`: "Present this as the
client's ordinary public nonce to the outer server"). captaind therefore sees
plain two-party MuSig2 between `C` and `A`.

**FROST:** a FROST ❄️ panel stands in for S. Each member returns
`±(k1_i + b·k2_i) + e·factor·λ_i·x_i`, using the **root MuSig2 `b`** in place of
FROST's own per-member binding factors (`matthewvuk_shepherd-frost/frost-federation-core/src/nested.rs`
header, also unreviewed).

### 1.4 What the co-signer receives

From `cosigner/src/view.rs` and PROTOCOL §2–3.

- **Joint spends:** a **Native** view. This is the full PSBT actually being
  signed, with:
  - every prevout;
  - the internal key and the leaf;
  - `message` = the sighash, checked against the PSBT.

  The ProgramKey request also carries the **`user_pubkey` U and the full
  `Program`** (CMR and parameters). At spend time the `SMPL\x01` envelope
  carries the **whole pruned redeem program and its witness**.
- **Solo arkoor, ownership and hArk forfeit:** a **Logical** view.
  - It is the checkpoint collapse: one VTXO input and its destinations, with
    version `ARKL`.
  - nLockTime is stamped with the co-signer's tip height.
  - Records come with it: `Intent{operation, vtxo_id}`, `Expiry`, and
    `Round{round_txid, unlock_hash}`.
- **Order:** the program is evaluated **before a nonce is released**.

### 1.5 What it signs per Ark operation

From `matthewvuk_shepherd-frost/docs/SIGNING-POLICY.md` §2, which follows bark's
own call sites.

| Operation | Signatures by the VTXO key (each one involves S) | Count |
|---|---|---|
| arkoor send, k outputs | BIP340 `ArkoorCosign{input, outputs}` attestation; MuSig2 checkpoint tx; MuSig2 spend of each checkpoint output | 2 + k |
| Lightning send | as arkoor, with a `ServerHtlcSend` output | 2 + k |
| Lightning receive | BIP340 anti-DoS; arkoor claim (attestation + txs) | 3 or more |
| refresh (round) | BIP340 `RoundAttempt`; MuSig2 hArk leaf of the new VTXO (if it is a program coin); MuSig2 hArk forfeit | 3 |
| offboard | BIP340 `OffboardRequest`; MuSig2 offboard forfeit (VTXO + connector) | 2 |
| board | MuSig2 board exit tx | 1 |
| unilateral exit | BIP340 exit claim (pre-signed at creation, solo `claim`) | 1 |
| attestations | BIP340 `Message` / `VtxoStatus` | 1 |

**Notes on these rows:**
- **Sighashes:** every MuSig2 signature is a BIP341 key-path signature with
  `SIGHASH_DEFAULT`.
- **One-round forfeit:** the solo hArk forfeit (`/v1/forfeit`) uses a
  **deterministic nonce bound to the message and the server nonce**.
- **Hidden-proof spends:** an arkoor spend of a program coin with one output
  needs **3 co-signer signatures**, and a refresh needs **3**.

---

## 2. Level 1: app-blind (the co-signer sees the tx, not the app)

### 2.1 Construction ([I], built from the [R] facts above)

**The Groth16 key problem.** A Groth16 verifying key is per circuit. If each app
had its own circuit, the verifier constants (and so the CMR family) would name
the app. So L1 needs **one universal circuit with one verifying key**, behind
one Simplicity verifier `V_u`.

**The coin's program** is `Prog_coin = comp(const P, V_u)` plus a generic
refresh branch (§2.3). Here:
- `P = SHA256(policy_id ‖ policy_params ‖ state ‖ salt)`;
- the salt is fresh for each coin.

`V_u` is FEASIBILITY Option A, the interpreted simple-groth16 verifier. It takes
a binding root whose leaves are:
- leaf 0: `vh`, the logical-payment hash, as FEASIBILITY §1.3 already does;
- leaf 1: `P`;
- further leaves as needed: the clock and the next state.

**What the co-signer sees:**
- a CMR that is different for every coin, because P is salted;
- at spend time, a redeem program it can split into "32 random-looking bytes
  composed with the universal verifier".

Every ZK coin of every app shares one anonymity set: "uses `V_u`". The program
itself still binds the proof to P, so a proof made for app A can't be used on a
coin of app B.

**The universal circuit.** It proves:

    ∃ policy, params, state, salt:
      P == H(policy_id ‖ params ‖ state ‖ salt)  ∧  Policy_{policy_id}(params, state, vh, …) = accept

There are two ways to build it:

| Option | How | Cost | Verdict |
|---|---|---|---|
| **U1. Template union** (recommended) | One circuit holds every supported policy family: spend limit, rate window, allow-list Merkle, k-of-n, vesting schedule, reserve ≥ liabilities. `policy_id` is a one-hot selector over them. | Sum of the templates, about 50–200k constraints [I]. Prover 1–3 s with snarkjs, under 1 s with rapidsnark (FEASIBILITY §1.6) | 🟢 |
| **U2. Recursive** | The outer circuit verifies an inner proof whose VK hash is committed in P, so apps can bring their own circuits. | BN254-in-BN254 needs an emulated pairing, about 1–3M+ constraints (gnark emulated; circom-pairing is larger) [I]. Alternatively a cycle or folding scheme (Nova over BN254/Grumpkin) wrapped once in Groth16 | 🟡 later |

**Changing the policy set.** Adding a template means a new VK, which means a new
`V_u` and a new anonymity set. So versions should be batched, and the old `V_u`
kept registered.

### 2.2 What still leaks at L1

| What | Why it's visible | Mitigation |
|---|---|---|
| The tx: amounts, output scripts, fees, number of outputs | Native view / logical view (§1.4) | none at L1; this is what L2 hides |
| Operation kind (arkoor, Lightning send with an HTLC output, offboard, refresh) | Signing label and tx shape | none. A `ServerHtlcSend` output shows a Lightning payer; a mint's melts look like LN sends |
| Which coins, and the coin graph | `vtxo_id` records and prevouts. An arkoor output to another ZK coin is recognisable when that coin later asks to be signed (the co-signer saw `C2 = KeyAgg(U2, S2)`) | Fresh U and salt per coin. This hides the app, not the graph |
| Volume pattern per app | Amount distributions (a mint reserve is large and has many melts) | Out of scope; denominations or splitting help |
| Timing, IP, request size | Transport | Tor, jittered submission. The pruned proof is a fixed size (about 52 KB [M], FEASIBILITY §1.2) |
| That the coin is a ZK coin at all | `V_u` is recognisable | Make `V_u` the default program for every shepherd coin (expensive), or accept it |
| U, the user's key | It is in `ProgramKey` | Per-coin U (the wallet already derives these) |

**What L1 hides:** the app, the policy, its thresholds and parameters, its state
(for example a mint's liabilities), approver identities (with the k-of-n
template) and the reason a spend is allowed. This matches FEASIBILITY §1.7.

### 2.3 Refresh and round signing when the co-signer doesn't know the app

**No proof per refresh.** `Prog_coin` gets a second Simplicity `case` branch,
`REFRESH`. It is the **same code for every app** and is pure Simplicity, with no
proof. It accepts only the `RoundAttempt` ownership view (logical: one input and
the requested new VTXOs) when:
1. every destination output is exactly the input's `script_pubkey`, meaning the
   same `C`; and
2. the total value ≥ input − a fee cap, which is a constant inside `V_u`'s
   wrapper so it is the same for all apps.

Pruning reveals only that the generic `REFRESH` branch was taken, and the
co-signer already knows the operation is a refresh. The cost is a few SHA
jets, under 1k WU [I].

**The other two refresh signatures:**
- **hArk leaf:** PROTOCOL §2.2 already says "no evaluation: the leaf only creates
  S's own output".
- **Forfeit:** joint forfeits use a native view of the forfeit tx, and that tx
  shows the server's forfeit output, not the new VTXO. Forfeits are authorised
  because they "spend an input of a round attestation it approved", from the
  signer's memory (SIGNING-POLICY §3). So the program needs no proof for them.

**Two gaps to confirm:**
- that the shepherd co-signer (not only bark-frost) applies the round-attestation
  memory rule to joint forfeits [I: confirm in `authorizer.rs`];
- that a refresh keeps the same `C`. If a refresh rotates U, the branch must
  accept `C' = KeyAgg(U', S)` with the same `S`. That needs the KeyAgg
  arithmetic in Simplicity (about 2 `scalar_multiply` jets, cheap), or a
  rotation leaf proven in the circuit [I].

**Stateful apps** (RECUR: rate limits, a reserve's state):
- the next state goes into `P'`, and the change output must pay to the coin
  derived from `comp(const P', V_u)`;
- Simplicity can't cheaply recompute the CMR, then the BIP32 derivation, then
  KeyAgg for the change key. So the co-signer checks the change output key
  natively before it evaluates: a small authorizer rule, "output j's key equals
  the derive(P') given in the request" [I];
- this reveals P' (still a salted hash) and links the two coins, which the
  co-signer could see from the graph anyway.

### 2.4 Security risks at L1
- **Soundness becomes the whole defence.** A circuit bug or a leaked Groth16
  toxic waste turns the co-signer into an oracle for "any spend of any ZK coin".
  The Ark server's signature is not a policy check. Mitigations:
  - an MPC phase-2 ceremony, or fflonk/PLONK on a universal powers-of-tau
    setup (about 2.5× the verify cost, FEASIBILITY §1.6);
  - the template-union circuit kept small and audited.
- **Salt loss.** Without the salt and policy the user can't prove anything, and
  the coin is stuck until the pre-signed exit (which still works). The salt has
  to be in wallet backup and recovery.
- **Groth16 malleability.** Proofs can be re-randomised. That is harmless at L1
  because the proof binds `vh` and P, not a session.
- **CPU.** About 68 ms per signature, interpreted [M, FEASIBILITY], for every
  panel member.

### 2.5 Components and files (L1)

| Component | Where | Effort |
|---|---|---|
| Logical-payment binding mode | simple-groth16 fork, `groth/core/binding.py` (FEASIBILITY step 1) | 1 day |
| Universal template-union circuit (circom), with P in leaf 1 | this folder → `circuits/universal/` | 1–2 weeks |
| `comp(const P, V_u)` authoring and the `REFRESH` branch | `shepherd-simplicityos/simplicity-ark/author-btc` | 2–3 days |
| Bitcoin pruner | vendored `rust-simplicity-btc` (FEASIBILITY step 2) | 1–2 days |
| Ceiling tier recognised by the **`V_u` sub-CMR**, not the coin CMR (the coin CMR is unique per coin) | `simplicity-ark/src/lib.rs:52` and `src/btc_engine.rs`, or a cosigner-side tier | 0.5–1 day |
| Change-key rule for stateful apps | `shepherd-cosigner/cosigner/src/authorizer.rs` | 2–3 days |
| Client prover (salt and P store, `vh` → proof → envelope) | shepherd-bark / shepherd program runtime | 3–5 days |
| ark-cosign protocol, captaind | **no change** | – |

**Verdict 🟢.** About 2–3 weeks of engineering. The cryptography is standard:
Groth16 plus a hash commitment.

---

## 3. Level 2: tx-blind (blind Schnorr co-signing)

### 3.1 Literature survey ([R]: papers, abstracts and threads; details marked where unverified)

**The foundation and the attack**
- **Classic blind Schnorr** (Chaum–Pedersen lineage):
  - **Protocol:** the signer sends `R`. The user sets `R' = R + αG + βX` and
    `c' = H(R', X, m)`, and sends `c = c' + β`. The signer returns
    `s = r + c·x`. The user outputs `(R', s + α)`, which is a **standard
    Schnorr/BIP340 signature**.
  - **ROS attack** (Benhamouda, Lepoint, Loss, Orrù, Raykova, Eurocrypt 2021,
    "On the (in)security of ROS"): with ℓ > log₂ p ≈ 256 *concurrent* sessions,
    a user forges ℓ+1 signatures in polynomial time.
  - **The consequence for us:** a ZK proof of *policy on m* alone does not help,
    because the forged signatures are on messages the user picks afterwards. Any
    blind co-signer that serves concurrent sessions must prove that **the
    challenge itself is well formed**.
- **Clause blind Schnorr** (Fuchsbauer, Plouviez, Seurin, Eurocrypt 2020): the
  output is standard Schnorr, and security rests on modified ROS (mROS).
  - Polynomial ROS doesn't apply, but a sub-exponential, Wagner-style attack
    keeps concrete security below 128 bits for large session counts
    [I: check exact figures].
  - It gives the signer **no policy check**, so it can't serve as our co-signer.

**The candidate**
- **Fuchsbauer & Wolf, "Concurrently Secure Blind Schnorr Signatures"**
  (Eurocrypt 2024; ePrint 2022/1676, major revision). Per the abstract [R]:
  - it is concurrently secure;
  - it issues **standard Schnorr signatures** that are "compatible with standard
    Schnorr implementations over 256-bit elliptic curves";
  - it uses a generic **NIZK + PKE**, assuming only that Schnorr is unforgeable;
  - it introduces **predicate blind signatures**, where the signer fixes a
    predicate the hidden message must meet;
  - it benchmarks "blindly signing Bitcoin transactions only when they meet
    certain conditions".

  **This is exactly our shape:** the ROS defence and the policy check are *the
  same proof.* In shape, the user encrypts its blinding data under a CRS key
  (for extraction) and proves the challenge was computed correctly and
  predicate(m) holds [I: check the exact relation and PKE in the paper].

**Threshold and multi-signer schemes**
- **Snowblind** (Crites, Komlo, Maller, Tessaro, Zhu, CRYPTO 2023; ePrint
  2023/1228): threshold blind signatures in pairing-free groups.
  - Signatures are **one group element and two scalars**, so they are **not
    BIP340** and useless on-chain for us.
  - Its ideas are relevant to the FROST-panel variant.
  - It builds on Tessaro–Zhu (Eurocrypt 2022), which is also not plain Schnorr.
- **Blind multi-signatures:**
  - formalised by Karantaidou, Renawi, Baldimtsi, Kamarinakis, Katz, Loss
    (CCS 2024, ePrint 2024/1406), with BLS and DL variants in the AGM;
  - **BMuSig2** (Bisht, Varshini, Sethi, Francis, Kabaleeshwaran; ePrint
    2026/1888; AsiaCCS 2026) is a two-round, concurrently secure blind
    *MuSig2* with standard Schnorr output. It builds on MuSig2 and an NIZK+PKE
    blind scheme.
  - **Not covered by either (as far as the abstracts show):** a *mixed*
    aggregate where one signer (captaind) signs openly and another (our
    co-signer) signs blind, *nested* inside another aggregate.
- **bitcoin-dev, 2023:** Tom Trevethan proposed a blinded two-party MuSig2 for
  statechains. Jonas Nick answered that blind MuSig was, as far as he knew,
  still an open research problem. This was before BMuSig2.
- **Predicate blind signatures** come from FW24 (above). More generally,
  partially blind signatures (Abe–Okamoto lineage) let the signer see some
  public info; the record kind (arkoor/forfeit) can be public.

### 3.2 It composes with a non-blind captaind ([M] algebra, [I] security)

Run: `experiments/blind_nested_musig2.py` (pure Python secp256k1, BIP327-style
coefficients, no taproot tweak). Result: **20/20 valid BIP340 signatures in each
variant** [M].

**Setup:**
- the true key is `Q = KeyAgg(KeyAgg(U, S), A)`;
- the co-signer publishes `(R_S1, R_S2)` and learns nothing else;
- the user picks `α, β`.

**Variant "shared-b":**
- The user presents to captaind the client nonce
  `(R_U1 + R_S1 + αG + βS, R_U2 + R_S2)`. To captaind this is an ordinary nonce.
- captaind computes `b` and `c` normally, and its partial verifies normally.
- The co-signer receives `(sign n, b, e' = c·λ_S + n·β)`, never `m`, `c`, `Q` or
  `R`, and returns `s_S = n(r1 + b·r2) + e'·x_S`.
- The user adds `n·α`. The final signature verifies.
- **Leak:** the co-signer's `b` equals captaind's `b`, so a **co-signer that
  colludes with the server can link** the session to the transaction.

**Variant "private-b" (preferred):**
- The co-signer's coefficient is `b_S = H(R_S1, R_S2, Com)`, where `Com` is a
  commitment the proof opens.
- The user folds `R_S1 + b_S·R_S2 + αG + βS` into its **first** nonce slot only.
- The co-signer sees `(n, b_S, e')`, and none of them appears in captaind's
  transcript.
- In effect the co-signer runs a single-nonce, FW24-style blind Schnorr for the
  key `λ_S·S`, and captaind runs MuSig2 unchanged.

**What this means for the design:**
1. **It is compatible.** The server sees `m`, the co-signer doesn't, and
   captaind needs no change, because the blinding rides inside the user-side
   group nonce. The existing nested code already treats `group_nonce` as "the
   client's ordinary nonce".
2. The blinding sits at the inner level of the nesting (the user-side key
   `C = KeyAgg(U, S)`). captaind's outer MuSig2 is untouched.
3. **One invariant has to change:** "evaluate before any nonce" (PROTOCOL §1)
   becomes "verify the proof before releasing the *partial*".
4. **Nonces are a DoS surface.** The co-signer now hands out nonces to anyone.
   That is safe under FW24's concurrency proof, but sessions are capped at 256,
   so it needs privacy-preserving anti-DoS: blind tokens, or proof of work.
5. **The one-round solo forfeit can't be used.** Its nonce is deterministic in
   `m`, so blind mode falls back to two rounds.
6. **FROST panel:** every member gets the same `(b_S, e')` and returns
   `±(k1_i + b_S·k2_i) + e'·λ_i·x_i`. The algebra is linear, so it works, but
   the members would use no per-member binding factor tied to `m`. Its security
   is unknown (§6.Q4).

### 3.3 The statement to prove per signature (BN254 circuit)

**Public inputs:** `R_S* = R_S1 + b_S·R_S2` (the co-signer computes it), `S`,
`e'`, `n`, `Com`, `ct` (the PKE ciphertext), and a session id. All of these go
under one SHA binding root, so the Simplicity verifier pays about 14.5k mWU per
level and no extra public inputs [R, FEASIBILITY §1.3].

**Private witness:** `tx` (and the parent txs needed for the checkpoint chain),
`m`, `α`, `β`, `R_rest` (the user's and the server's nonces), `Q` and its
derivation data, the policy witness, and the PKE randomness.

**Checks:**
1. `m = BIP341_SigHash_DEFAULT(tx, prevouts, input_index)`. This needs:
   - `sha_prevouts`, `sha_amounts`, `sha_scriptpubkeys`, `sha_sequences`,
     `sha_outputs`: about 6 SHA blocks for a 1-input, 2-output tx;
   - TapSighash over the 175-byte SigMsg: 3 blocks with the tag midstate
     precomputed.
2. Chain binding. A stage-2 arkoor tx's prevout txid must equal
   `txid(checkpoint tx)`, which is a double SHA over about 120 bytes: 3 blocks.
   Every stage's proof opens the same `Com`, so one logical payment can't be
   mixed with another.
3. `R' = R_S* + αG + βS + R_rest`, and `x(R')` gives the BIP340-normalised
   `R_eff`.
   - `αG` is a fixed-base multiplication.
   - `βS` is fixed-base when S is a long-lived key (L2 per-coin S: a public
     input, so variable-base; see the costs).
   - The rest are additions.
4. `c = H_BIP340(x(R'), x(Q), m)`: 2 blocks with the midstate.
   Then `e' = c·λ_S + n·β mod n_secp`, as non-native arithmetic modulo the
   secp256k1 group order.
5. `Policy(P-opening, vh(tx), state)`: 10–60k constraints (FEASIBILITY §1.8).
6. `ct = Enc_pk(α, β, m)`, or whatever FW24's extractor needs [I]. An ElGamal
   over BabyJubJub, chunked, is about 10–50k.

**Constraint estimates.** Sources: [R] circom-ecdsa (0xPARC, secp256k1):
`pubkeygen` (fixed-base `kG`) 95,444; `verify` 1,508,136, which is 2
BigMultModP + 1 PrivToPub + 1 variable `ScalarMult` + 1 add, so a variable-base
multiplication is about 1.3M. SHA-256: about 29–30k per block (circomlib).

| Part | Lean (S fixed or public, `R_S*` precomputed) | Naive (b·R2 and βS variable in circuit) |
|---|---|---|
| SHA blocks: sighash 9, chain 3, challenge 2, `Com`/binding 3 | about 17 × 30k ≈ 0.5M | 0.5M |
| secp256k1 point operations | 2 fixed-base (≈ 0.2M) + adds (≈ 0.05M) | 2 variable + 1 fixed ≈ 2.7M |
| mod-n arithmetic, range checks | ≈ 0.03M | ≈ 0.03M |
| policy | 0.01–0.06M | same |
| PKE | 0.01–0.05M | same |
| **Total per signature** | **≈ 0.8–0.9M** [I] | **≈ 3.3M** [I] |

**Prover time (inferred, FEASIBILITY §1.6 scaling):**
- **lean:** about 4–5 s with rapidsnark, 40–60 s with snarkjs;
- **per arkoor spend** (3 proofs, which can run in parallel): about 5–15 s of
  wall time on a laptop with rapidsnark;
- **per refresh:** 3 proofs, though the leaf and forfeit circuits are simpler,
  with no policy;
- **the deadline:** sessions currently live 120 s (`/v1/info` limits), so
  snarkjs at 3–4 proofs is marginal, and rapidsnark or GPU is required.

**Verify time:**
- a Groth16 verify is constant: about 68 ms interpreted or about 1 ms native
  [M, FEASIBILITY];
- L2 has no ArkView to bind to, so the cheaper route is **Option D, a native
  arkworks verifier engine**;
- alternatively, the session transcript can be encoded into a synthetic `ARKL`
  logical view, so the existing `outputs_hash` binding of `V_u` works unchanged
  [I, hacky].

**Alternative proof system.** A secp256k1-native system makes the EC part almost
free. Spartan or Bulletproofs over **secq256k1** (Personae Labs' Spartan-ecdsa
reports an ECDSA verify in about 8k constraints [R, from memory; verify]). Its
verifier is not Groth16, so it would be a native engine (Option D). The
SHA-256 cost is unchanged.

### 3.4 What leaks at L2
- **Which coin, unless L3 is done.** The co-signer must sign with
  `S = root/path(Program::id)`, so it learns the program id (and the CMR) when
  the coin is set up. In private-b, `λ_S` is hidden inside `e'`, but the key it
  uses still names the coin.
- **The operation kind.** It is public in a partially blind sense, and each
  label needs a different circuit (or a selector).
- **Count and timing:** 2+k signatures for an arkoor spend, 3 for a refresh, so
  k (the number of outputs) leaks unless it is padded.
- **Collusion with the server:**
  - shared-b links through `b`;
  - private-b leaves timing as the only link, so batch or delay.
- **Recovery claim:** the pre-signed exit claim is also a signature. It needs
  either a fixed-shape proof (cheap: about 0.6M), or it can stay non-blind,
  because the exit's shape is public anyway.

### 3.5 Security risks at L2
- **New, unpublished crypto composition.** FW24 inside nested MuSig2, with a
  non-blind outer signer, a private `b_S` and an optional FROST panel underneath
  (§6). The current nested MuSig2 and FROST-in-MuSig2 are themselves unreviewed
  (repo headers).
- **No second line of defence.** A soundness bug, a setup compromise or a broken
  extraction makes the co-signer a blind oracle. Unlike L1, the operator can't
  even audit what it signed afterwards.
- **Proof malleability.** The session id, `R_S1`, `R_S2` and `b_S` must be in
  the public inputs so that a proof can't be replayed into another session.
- **Nonce DoS** (see §3.2).

### 3.6 Components and files (L2)

| Component | Repo / file | Effort |
|---|---|---|
| Blind signing routes `/v1/blind/{prepare,finish}`: prepare returns `R_S1, R_S2`; finish takes `{b_S, e', n, Com, ct, proof}` and returns `s_S` | `matthewvuk_shepherd/interfaces/ark-cosign/PROTOCOL.md`, `src/v1.rs` (new `Signing::Blind`) | 1 week |
| Client-side blind session (the private-b algebra, unblinding, partial check) | `interfaces/ark-cosign/src/nested.rs` (new `BlindMember`) | 1 week |
| Blind authorizer path (no ArkView), proof-verifier engine, session and nullifier store | `shepherd-cosigner/cosigner/src/{authorizer,app,single}.rs` + a new native verifier engine (or `V_u` over a synthetic view) | 2 weeks |
| Topology `blind_prepare` / `blind_finish`; FROST member support | `interfaces/cosigner-topology/src/lib.rs`, `shepherd-frost/panel`, `frost-federation-core/src/nested.rs` | 1–2 weeks |
| Wallet: route each label (Arkoor, Forfeit, Round, Offboard, Exit claim, attestations) through the blind client | shepherd-bark `VtxoCustody` / program runtime | 2 weeks |
| Circuits: BIP341 sighash, BIP340 challenge, blinding, PKE, checkpoint-chain linking; one circuit per label family | this folder → `circuits/l2-*` | 4–6 weeks |
| A cryptographer's review of the composition | external | weeks; gating |
| captaind | **no change** ([M] algebra) | – |

**Verdict 🟡.** It is feasible and server-compatible, but it rests on new crypto.
About 2–4 months, plus review.

---

## 4. Level 3: coin-blind and beyond

### 4.1 A single co-signer key with hidden per-coin tweaks
- The coin key is already `S_coin = X + t·G` with `t` computable by the user
  (non-hardened BIP32, §1.2).
- So the co-signer can sign **only with its root key `x`**, and the user adds
  `e·t` while unblinding ([I]; the same algebra as §3.2 with one more linear
  term).
- The co-signer then learns no program id, CMR, U or coin, only that someone
  used the service.

### 4.2 The cost: the proof must now show where the key came from
1. `t = derive(chaincode, Program::id(P-commitment))`: HMAC-SHA512 × 10 BIP32
   levels, about 40 SHA-512 blocks (about 2–3M constraints). **Or** simplify by
   a new key-derivation rule `t = H(P)`. That breaks frozen program keys, so it
   would be a new engine or key family.
2. `S_coin = X + tG`: fixed-base, about 0.1M.
3. `C = a_U·U + a_S·S_coin` and `Q = a_C·C + a_A·A`, then the taproot tweak:
   - 3–4 variable-base multiplications, about 4–5M;
   - plus KeyAgg hashes (about 6 blocks).
4. A **nullifier** `nf = H(coin secret, state epoch)`, published so the co-signer
   can stop the same state being signed twice for stateful policies (rate
   limits, RECUR). Double-spends of the coin itself are already stopped by
   captaind.

**Total:** about 5–8M constraints per signature [I]. That is 30–60 s with
rapidsnark per signature, and 3–4 signatures per spend. It doesn't fit the
120 s session today. A secp-native proof system (secq256k1) would cut items 2–3
to tens of thousands of constraints.

### 4.3 Other L3 ideas
- **Rerandomizable keys / signatures with re-randomizable keys** (Fleischhacker
  et al., PKC 2016). Additive tweaks are what BIP32 does, and their exact
  security is analysed by Das, Erwig, Faust, Loss, Riahi (CCS 2021).
- **A rotating epoch key** `X_e` shared by all users. It is cheaper than hiding
  the coin (no in-circuit KeyAgg if the coin's key is `X_e`-based and
  registered), but the coin keys then rotate, which forces refresh churn [I].
- **Hiding the operation kind:** one uniform circuit with a selector, padded
  output counts, and constant-rate dummy sessions.

### 4.4 What leaks at L3
- timing and network origin;
- the count of signatures per spend (2+k) and their rhythm;
- server collusion through timing alone.

The anonymity set is every user of the service.

### 4.5 Risks at L3
- The circuit becomes very large, with a large audit surface.
- Nullifier state on the co-signer becomes critical: losing it allows replay of
  stateful policies.
- The frozen key derivation would have to change, or be proved in-circuit at
  heavy cost.

**Verdict 🔴** for now. It is research grade. Revisit with a secp-native SNARK
or a folding scheme.

---

## 5. Recommended staged plan

| Stage | What | Effort | Gate |
|---|---|---|---|
| 0 | FEASIBILITY steps 1–5: binding mode, pruner, prover tool, ceiling tier, `groth16-gate` demo | about 1 week | regtest demo |
| 1 | **L1:** universal template-union circuit + `comp(const P, V_u)` + generic `REFRESH` branch + change-key rule; migrate the Cashu reserve's L check (FEASIBILITY Part 2) as the first template | 2–3 weeks | demo: two apps (mint reserve, custody limit) indistinguishable to the co-signer by program; refresh with no proof |
| 2 | L1 hardening: MPC ceremony or fflonk; salt in backup; Tor transport; padded proofs | 1–2 weeks | external circuit review |
| 3 | **L2 spike** (in this folder): extend `blind_nested_musig2.py` into a Rust prototype on `nested.rs`; a lean L2 circuit for **one** label (arkoor checkpoint) measured with rapidsnark | 2–3 weeks | **a cryptographer reviews §6.Q1–Q5 before going further** |
| 4 | L2 full: all labels, ark-cosign `Signing::Blind`, topology plus FROST, wallet routing | 6–10 weeks | signet run against stock captaind |
| 5 | L3 research: secq256k1 proof system or folding; a hidden-tweak key rule; nullifiers | open | papers |

---

## 6. Open cryptographic questions (for a cryptographer)

**Q1. FW24 inside nested MuSig2.** Is Fuchsbauer–Wolf's concurrent security kept
when:
- the blinded nonce `R'` also contains points whose discrete logs the user
  doesn't know (captaind's nonces `R_A`, through `R_rest`); and
- the signer's partial is weighted by a KeyAgg coefficient `λ_S` that it never
  sees (only `e' = c·λ_S + nβ`)?

**Q2. Private nonce coefficient.** Is `b_S = H(R_S1, R_S2, Com)`, used only by
the blind co-signer while captaind uses the root `b`, secure? Or should the
co-signer use one nonce, as plain FW24 does, now that the NIZK proves the
challenge is well formed? Does that leave any Drijvers / ROS-style attack on
*captaind's* MuSig2 security? (captaind sees ordinary MuSig2, and the user side
is adversarial anyway.)

**Q3. Extraction.** Which PKE and NIZK combination is cheapest in a BN254 Groth16
circuit while keeping FW24's proof? Is Groth16 knowledge soundness enough, or is
simulation extractability needed (Groth16 is malleable)? If so, which SE variant?

**Q4. Blind FROST under nesting.** Panel members share `(b_S, e')`, with no
per-member binding factor tied to `m`. Is that secure? See Snowblind for how the
threshold-blind setting needs different structure, and BMuSig2 and Karantaidou
et al. for the multi-signer blind case.

**Q5. Linking across stages.** Each of the 2+k signatures for one arkoor spend
carries its own proof that opens the same hidden `Com`:
- Is that enough to stop mix-and-match between payments?
- Does a common `Com` across a spend's sessions itself link them for the
  co-signer? (It does, by design, within one spend.)

**Q6. Partial blindness.** Should the operation label be public info in a
partially blind scheme (Abe–Okamoto style), and does FW24's predicate framework
cover that directly?

**Q7. L3 related keys.** Blind signing with an additive hidden tweak, `X + tG`,
where `t` is bound to a policy commitment inside the proof. Is unforgeability
kept (compare Das et al. CCS 2021 on BIP32 tweaks)? Can a rule `t = H(P)` replace
in-circuit BIP32?

**Q8. Setup trust.** Groth16 toxic waste makes the co-signer a universal signing
oracle. How does that risk compare with the alternatives: fflonk/PLONK on
Perpetual Powers of Tau, or a transparent system (Spartan over secq256k1)?

**Q9. Clause blind Schnorr plus a policy proof as a cheaper fallback.** Concrete
mROS security at our session counts. Is it worth having any construction that
does not prove the challenge is well formed?

### People and papers
- **Georg Fuchsbauer, Mathias Wolf** (TU Wien): *Concurrently Secure Blind
  Schnorr Signatures*, Eurocrypt 2024, ePrint 2022/1676. Fuchsbauer, Plouviez,
  Seurin: *Blind Schnorr Signatures and Signed ElGamal Encryption in the AGM*,
  Eurocrypt 2020.
- **Fabrice Benhamouda, Tancrède Lepoint, Julian Loss, Michele Orrù, Mariana
  Raykova**: *On the (in)security of ROS*, Eurocrypt 2021.
- **Jonas Nick, Tim Ruffing, Yannick Seurin** (MuSig2, BIP327). Jonas Nick also
  wrote the 2023 bitcoin-dev reply on blind MuSig being an open problem. Tim
  Ruffing is a good contact on nested MuSig2.
- **Elizabeth Crites, Chelsea Komlo, Mary Maller, Stefano Tessaro, Chenzhi Zhu**:
  *Snowblind*, CRYPTO 2023, ePrint 2023/1228. Komlo is also a FROST author.
- **Ioanna Karantaidou, Omar Renawi, Foteini Baldimtsi, Nikolaos Kamarinakis,
  Jonathan Katz, Julian Loss**: *Blind Multisignatures for Anonymous Tokens with
  Decentralized Issuance*, CCS 2024, ePrint 2024/1406.
- **Kanchan Bisht, Keerthi Aiswarya Varshini, Shivam Sethi, Maria Francis,
  R. Kabaleeshwaran**: *BMuSig2: Schnorr-Compatible Blind Multi-Signatures*,
  ePrint 2026/1888, AsiaCCS 2026.
- **Poulami Das, Andreas Erwig, Sebastian Faust, Julian Loss, Siavash Riahi**:
  *The Exact Security of BIP32 Wallets*, CCS 2021.
- **Benedikt Wagner, Julian Loss, Michael Reichle, Michael Klooß**: recent
  pairing-free blind signatures, useful as reviewers.
- **Tom Trevethan**: blinded MuSig2 for statechains (Mercury), bitcoin-dev 2023;
  the closest deployed practice.
- **Personae Labs**: Spartan-ecdsa / secq256k1, for the L3 proof-system
  alternative.
- **Andrew Poelstra, Russell O'Connor**: Simplicity, for the jet and
  verifier-engine questions.

---

## Sources

**Local [R]:**
- `matthewvuk_shepherd/README.md`
- `matthewvuk_shepherd/interfaces/ark-cosign/{PROTOCOL.md, src/program.rs, src/nested.rs}`
- `matthewvuk_shepherd/interfaces/engine-api/src/lib.rs`
- `matthewvuk_shepherd-cosigner/{README.md, cosigner/src/view.rs}`
- `matthewvuk_shepherd-frost/{frost-federation-core/src/nested.rs, docs/SIGNING-POLICY.md}`
- `shepherd-simplicityos/{README.md, src/lib.rs, src/btc_engine.rs}`
- `~/simplicityos-zk/FEASIBILITY.md`

**Experiment [M]:** `experiments/blind_nested_musig2.py`. Algebra check only, not
secure code. 20/20 valid BIP340 signatures in each variant, and it reports which
values the co-signer shares with captaind.

**Web [R]:**
- https://eprint.iacr.org/2022/1676
- https://eprint.iacr.org/2026/1888
- https://eprint.iacr.org/2023/1228
- https://eprint.iacr.org/2024/1406
- https://github.com/0xPARC/circom-ecdsa (constraint table)
- bitcoin-dev, 2023, "blinded 2-of-2 MuSig2" thread (via mirror.b10c.me)
