# Bark + SimplicityOS + simple-groth16: feasibility

_2026-11-05. Research only: nothing changed in any repo. **Measured** means run on this
Mac. **Read** means read in code or docs. **Inferred** means reasoned, not tested._

## Short answer

**Feasible, and it needs no change to the Ark server.** The `simple-groth16` toy verifier,
rebuilt for the Bitcoin environment, runs inside a copy of SimplicityOS's C engine
(binding stubbed):

- **Valid proof:** accepted, in about 68 ms.
- **Tampering:** rejected.
- **At today's 40k WU ceiling:** refused before running.

What's left is engineering, about a week for a first demo:
1. bind the proof to the Ark payment;
2. raise the cost ceiling for registered programs;
3. a Bitcoin-environment pruner;
4. a client-side prover tool.

The constraint throughout: **Bark client side only.** That means the Bark wallet,
shepherd-bark, the shepherd co-signer, and the SimplicityOS engine and its extensions.
captaind stays stock.

---

# Part 1: In general

## 1.1 Why the stack fits

- **No chain weight.** SimplicityOS runs the program **in the co-signer, off-chain**,
  before it signs. captaind only sees an ordinary signature on the coin's key (read:
  `matthewvuk_shepherd/README.md:5,13-18`). On Liquid, a Groth16 spend has to fit the
  transaction's weight budget. Here the only cost is co-signer CPU.
- **The budget is ours.** The ceiling is a shepherd constant, not a consensus rule:
  - `COST_CEILING_MWU = 40_000_000` (`simplicity-ark/src/lib.rs:52`), so
    `BUDGET_WU = 40,000` (`btc.rs:19`);
  - libsimplicity's hard cap is `BUDGET_MAX = 4,000,050 WU` (`btc/Csrc/limitations.h:9`).

  That leaves about 100 times headroom with no C changes.
- **The jets exist.** The generated verifier uses 25 jets: `fe_*`/`scalar_*` (secp256k1
  field arithmetic), SHA-256, `eq`/`lt`, bitwise and `verify`, plus one `sig_all_hash`.
  All of them exist in the Bitcoin jet set our engine uses (read). The jet bit encodings
  are the same in both environments. Jet CMRs differ, so the program gets a different
  CMR on Bitcoin.

## 1.2 Measured results (toy multiplier circuit, `examples/multiplier`)

| | Result |
|---|---|
| Static cost bound, Bitcoin jets | **48,957,000 mWU** (Elements: 48,646,928) |
| At the 40,000 WU ceiling | refused, error -34 (over budget) |
| At 49,000 / 60,000 / 4,000,050 WU | accepted, **about 68 ms** to execute |
| Engine's bound search (22 probes) | about 414 ms extra; one probe would remove it |
| One witness bit flipped | rejected, error -38 (jet failed) |
| Elements CMR given as the commitment | rejected, error -32 |
| Pruned program + witness | 34,179 + 18,432 bytes (about 52 KB); co-signer request limit is 2 MiB |
| Bitcoin CMR | `13aded7c16bb189929297ea88bc9bbd88ba9a65aabde7cfbc6b84728d48b9cc3` |
| Same proof, native arkworks (ark-groth16 0.5) | **0.93 ms** |
| Program authoring (parse 2.8 MB text) | 126 s, once per verifying key |

**Not yet done:**
- a run with a **real** Bitcoin binding, which needs a fresh snarkjs proof (circom and
  snarkjs aren't installed here);
- a Bitcoin-environment pruner. The test pruned an Elements copy and fed its bytes to the
  C engine.

The tools and files are in `experiments/g16port/`:
- `btcexec`: runs the shepherd C engine;
- `btccmr`: computes the Bitcoin CMR and cost;
- `arkverify`: native verification;
- `harness/src/bin/prune.rs`;
- `stub.*`: the program with the binding stubbed.

## 1.3 Binding a proof to an Ark spend

On Liquid, `simple-groth16` puts `sig_all_hash` in leaf 0 of the public-values Merkle
root, so a proof can't be replayed or redirected. On Ark, `sig_all_hash` is the wrong
anchor:
- the co-signer stamps its tip height into the view's nLockTime
  (`shepherd-cosigner/cosigner/src/view.rs:16-21,80-86`), so a prover can't predict it;
- txids change on refresh and across checkpoint stages.

**Bind to the logical payment instead.** This is the hash RECUR programs already
recompute: `sha(sha(values) ‖ sha(spks))` (`cashu_reserve.rs:63-77`). The Bitcoin
`outputs_hash` is built the same way (`bitcoin/env.c:150-164`). The change is one mode in
`groth/core/binding.py`: compare leaf 0 with `vh` (a witness value checked against
`outputs_hash`) instead of calling `jet_sig_all_hash`. This is inferred and needs the
end-to-end run.

The other public values (the reserve after the spend, the clock, old and new state
hashes) go in further SHA leaves that the program recomputes. Each Merkle level costs the
program about 14.5k mWU. An extra *unbound* public input would cost about 6.2–6.6M mWU.

## 1.4 Three ways to run the verifier

| Option | Static cost | Co-signer CPU | Effort | Notes |
|---|---|---|---|---|
| **A. Interpreted Simplicity** (as measured) | 48,957 WU, so a ceiling of about 55k is needed | 68 ms | about 1 week | Plain Simplicity; combines with every other condition |
| **B. BN254 field-multiplication jet** | about 8–15k WU (inferred) | 10–20 ms (inferred) | weeks: rewrite the generator's field backend | An emulated F_p mul costs 13,241 mWU vs about 800 for `fe_multiply` |
| **C. Whole pairing-check / Groth16 jet** | about 0.7–2k WU (inferred) | about 1 ms | 1–2 weeks: C jet, tables, pricing | Programs that use it are valid only in our engine |
| **D. Native arkworks engine** (an engine-api engine; program = hash of the verifying key) | priced directly | 0.93 ms (measured) | 3–5 days | Doesn't combine with Simplicity conditions unless joined at the engine layer |

**What a jet changes (read):**
- Jets are compiled into libsimplicity C: `primitiveEnumJet.inc`, `decodeBitcoinJets.inc`,
  `primitiveJetNode.inc`, `bitcoinJets.c`. They also go in the vendored
  rust-simplicity-btc tables.
- Programs that don't use a new jet keep their CMRs.
- The **engine ID commits to the jet set** (`btc_engine.rs:12-15`), and program IDs
  commit to the engine ID (`engine-api/src/lib.rs:119-128`). So a new jet means a new
  engine ID, and the old engine stays registered for existing coins.

**Recommendation:** A first, because it stays plain Simplicity. C later as the speed-up.

## 1.5 The ceiling

- **Raising it:** one constant. The engine ID doesn't include the ceiling
  (`btc_engine.rs:14-15`), so existing program keys are unaffected. The advertised cost
  descriptor changes (`cosigner/src/cosigner.rs:59-66`).
- **The trade-off is co-signer CPU.** Every co-signer, and every FROST panel member,
  re-runs the program. The static bound is still checked before running, so a higher
  ceiling isn't unbounded.
- **Better:** tiers by registered program hash (CMR):
  - default 40M;
  - a ZK tier of about 55–60M (Groth16);
  - about 125M (fflonk, no per-circuit setup);
  - about 500M (SHRINCS stateless, measured at about 482.5k WU).

  Alternatively, a separate high-ceiling engine ID.

## 1.6 The proving side (client)

- **Circuits:** circom (SHA-256 Merkle binding), or Noir via `noir-cli`.
- **Setup:** Groth16 needs a per-circuit phase-2 ceremony. fflonk needs only powers of
  tau, at about 2.5 times the verify cost (123M mWU).
- **Prover time (inferred):** about 1–3 s under 100k constraints. About 1M constraints
  takes 30–60 s with snarkjs, about 5 s with rapidsnark.
- **Hashes:**
  - SHA-256 costs about 59k constraints per node;
  - Poseidon(2) costs about 240.

  Use SHA-256 only for values the program recomputes, such as the binding root. Use
  Poseidon for large private trees, and bind a Poseidon root with a signature or an
  equality check.
- **Client tool** (in shepherd-bark or a SimplicityOS extension):
  1. compute `vh` from the logical view;
  2. run the prover;
  3. run `groth16_snarkjs.py witness`;
  4. prune;
  5. build the `SMPL\x01` envelope (commitment = the SimplicityBtc ID and the Bitcoin CMR).

## 1.7 What ZK can hide, and what it can't

**Always visible** to the co-signer and the Ark server:
- output amounts and scripts;
- the logical payment;
- which circuit is used (the CMR / verifying key).

**ZK can hide only why a spend is allowed:** who approved, which rule applied, what data
justified it, and how coins link together.

The co-signer becomes a blind enforcer. It can still refuse to sign (liveness), but it
learns much less to censor on, or to leak if it's compromised.

**Where ZK adds nothing:** checks the co-signer can do natively are cheaper than a
proof. That covers SHA-256, BIP340 and secp256k1 jets, signed records, and commit-reveal.
A proof pays off only when (a) something should be hidden from the co-signer, or (b) the
data is large, or (c) a proof replaces a trusted signer or oracle.

## 1.8 Map of uses (all shepherd apps)

Circuit sizes are inferred.

**A. Who: hidden identities**

| Use | Statement | Builds on | Circuit |
|---|---|---|---|
| Anonymous k-of-n approval | k distinct members of committed set M signed `vh`; per-(epoch, view) nullifier | multisig-kofn, frost-escrow, custody-policy | about 25k for k=3 (Poseidon path + EdDSA) |
| Hidden heirs | an heir in committed set M claims after inactivity | inheritance | about 8k |
| Anonymous delegate | an authorised delegate refreshed, without revealing which | delegated-refresh | about 8k |
| Hidden allow-list | the payee is a member of committed list L | custody-policy | about 3k |
| Weighted anonymous vote | Σ weights of approvers ≥ threshold | multisig-kofn, frost-treasury-receive | about 10k per voter |

**B. Why: hidden policy and terms**

| Use | Statement | Builds on | Circuit |
|---|---|---|---|
| Hidden-policy co-signer | `vh` satisfies policy T committed as H(T); new state = f(old state, `vh`) | custody-policy, split-payment, paying-agent-waterfall | 10–60k |
| Hidden strike or trigger | settlement is correct for a committed strike or trigger | tradfi-european-option, storm-parametric | about 10k |
| Hidden margin level | the liquidation condition holds for a committed threshold | btc-term-loan, tradfi-repo-margin | about 10k |
| Hidden vesting | the amount ≤ a committed unlock schedule at time t | subscription-pull, vault-clawback | about 10k |

**C. Credentials**

| Use | Statement | Builds on | Circuit |
|---|---|---|---|
| Credential from issuer I | holds a valid credential with a predicate (age, jurisdiction) | preauth-hold, subscription-pull | about 10k |
| zk-email / DKIM receipt | an email signed by a domain contains X | escrow-oracle | 1–3M (RSA-2048 + SHA) |
| TLS-notarised balance | a balance elsewhere is ≥ N | btc-term-loan | 1–3M |

**D. Oracle data: only the predicate revealed**
- Parametric trigger: the signed reading is above X, and the reading stays hidden.
- Private DLC outcome bucket.
- An oracle-free index from DKIM or TLS sources.

Builds on: storm-parametric, dlc-numeric, storm-*.

**E. Unlinkability across coins (strongest fit for Ark)**
- **Per-user rate limit (RLN-style nullifiers):** a user's total across *all* their coins
  per epoch is ≤ cap, and the co-signer can't link the coins.
- **One-use vouchers and credentials.**
- **Ecash-style exit by nullifier.**

**F. Off-chain computation and sealed data**
- Sealed-bid auction: the winner is the max of the committed bids, and losing bids stay
  hidden (about 0.4k per bid). Builds on swap-offer and bark-simplicity-auctions.
- Pay-for-a-proof: a generalised pow-bounty or htlc-claim, "I know x with C(x)=1".
  The proof is bound to the payee, so it can't be front-run.
- Game outcomes: coinflip and card games with hidden state.

**Ranked by value against effort:**
1. **Pay-for-a-proof.** Almost a straight port; this is the smoke test.
2. **Anonymous k-of-n approval.** One circuit reused across multisig, custody, escrow and heirs.
3. **Hidden-policy custody.**
4. **Per-user rate limit across coins.**
5. **Oracle-free index from DKIM or TLS.** The most valuable and the most work.

## 1.9 Limits and risks

- **The L1 exit can't check a proof.** Bitcoin has no Simplicity. A proof governs only
  co-signed spends, and the pre-signed recovery claim is whatever it encodes.
- **The code is unaudited.** simple-groth16 is research code. BN254 isn't post-quantum.
- **CPU per signature.** 68 ms interpreted, times every panel member. The bound search
  (about 414 ms) should become one probe.
- **Setup.** Each Groth16 circuit needs a ceremony; fflonk avoids it at higher cost.
- **Tooling gaps:**
  - vendored rust-simplicity-btc can't execute Bitcoin jets, so it can't prune
    (`bitcoin.rs:6443`);
  - SimplicityHL `--target bitcoin` is still an open upstream PR (#436).
- **Authoring time.** 126 s to parse each verifier; acceptable, since it happens once
  per key.

---

# Part 2: Cashu mints

The base is `~/cashu-simplicityos` (deck slides "Bark + SimplicityOS + Cashu"). The reserve
is a RECUR program coin:
- **melt:** the quote key Q signs; ≤ 200k per melt, 300k per hour;
- **sweep:** the operator signs; goes to the cold vault; liabilities record from L
  ≤ 600 s old; the reserve left ≥ liabilities;
- **recover:** the pre-signed exit.

Regtest status: M0–M3 pass with 1 key and with 2-of-3, 3-of-5 and 11-of-15 FROST panels.

## 2.1 What ZK can and can't do for the mint

| Gap | ZK fit | Verdict |
|---|---|---|
| L is trusted (it reads the mint's own DB) | prove the liabilities sum-trees are well-formed and the reserve ≥ outstanding | **Yes**, after the native step below |
| Printing ecash (issuance isn't tied to deposits) | none: blind signing is invisible, and ecash printed outside the tree never appears | **No.** The sound fix is an issuance key share held by the co-signer, and that needs CDK work, outside client-only scope |
| Melt quotes (Q) | batching N quote checks into one proof | **Not worth it** below about 900 melts; native BIP340 is about 50k mWU each |
| Hiding the mint's volumes from the co-signer | the liabilities proof reveals only "covered" | **Yes** |
| Token-holder exit | redeem by nullifier without revealing which token | **Possible**, but limited by the L1 exit (1.9) |

## 2.2 Designs, in order

**0. Native first, no ZK.**
- The program checks the mint's BIP340-signed epoch manifest (draft NUT #388 shape, but
  in a binary encoding).
- The RECUR state carries the last epoch root.
- The program checks an O(log N) SHA-256 append-only proof.

The co-signer then refuses rollback and equivocation. This is days of work, and it
should ship before any circuit.

**1. Liabilities proof, replacing L.**
- **Statement:**
  - R_I and R_S are well-formed sum-trees of the epoch delta;
  - every amount is a valid denomination, with no negatives or overflow;
  - each root appends to the previous epoch's;
  - outstanding = ΣI − ΣS;
  - the reserve left ≥ outstanding.
- **Public:** `vh` (leaf 0); the reserve left (a program leaf); the old and new roots.
- **Private:** the delta's leaves and the MMR frontier.
- **Circuit:** about 0.7M constraints for 1,000 operations with Poseidon (inferred). SHA
  isn't practical at about 120k per leaf.
- **Clash:** NUT #388 uses a SHA-256 sum-MMR, so the manifest would also need a
  Poseidon root.
- **Removes:** trust that L reads the DB honestly, and malformed trees.
- **Leaves:** omission. A mint can leave issuance out of the tree, and only users
  checking their receipts would catch it.

**2. Deposit counter, no ZK.**
- RECUR state carries the cumulative deposits D, and the program sees deposit VTXO
  amounts. Then ΣI ≤ D and ΣS ≤ ΣI.
- This narrows printing but doesn't close it.

**3. Hidden volumes.** Design 1 already hides per-keyset volumes from the co-signer.

**4. Oracle-free melt evidence (later).** Prove a Lightning payment or an off-Ark
settlement from a signed source.

## 2.3 Mint prerequisites (client-side, independent of ZK)

1. A real Q inside cdk-mintd: sign the accepted melt quote, with its fee, just before
   `make_payment` (`melt_saga/mod.rs:813-835`). Build on CDK PR #2386.
2. Separate L, K and operator signers, run as services.
3. A refresh path in the program, plus a refresh loop.
4. A signet run against Second's public Ark server.

Note that item 1 is a CDK change on the mint's side, not on the Ark server.

---

# Part 3: Other app families (short)

- **Custody and treasury:** hidden policy, anonymous approvers, a per-user limit across
  coins.
- **Escrow and arbitration:** an anonymous arbiter panel, and a DKIM or TLS receipt as
  evidence.
- **Inheritance:** hidden heirs.
- **Lending and derivatives:** hidden margin and strike, and a balance proven elsewhere
  as collateral.
- **Auctions and markets:** sealed bids (`bark-simplicity-auctions` is a stub today).
- **Bounties:** pay-for-a-proof.

---

# Part 4: BlockstreamResearch work

**Adopt:**
1. **Bump our pins:**
   - libsimplicity (upstream is 4 commits ahead, Bitcoin jet tests);
   - rust-simplicity (#385 Bitcoin txEnv, #403 a pruning fix that may remove our SHRINCS
     workaround; #405 duplicates our vendored tables);
   - SimplicityHL 0.9.0, then `--target bitcoin` (#436).
2. **simplicityhl-std:** checked u64/u256 arithmetic and secp helpers. These are
   core-only, so they work in the Bitcoin environment.
3. **The custom-jet hook pattern from simplicity-unchained**, as the extension point for
   co-signer-only jets. Simplicity Unchained is a basic version of our co-signer: it has
   no tx environment, no static cost bound and no FROST.
4. **The Rocq pipeline from simplicity-native-multisig**, as the template for proving
   `cashu_reserve` properties (4–8 weeks).

**Contribute back:**
- a BN254 / pairing jet proposal, with simple-groth16's cost breakdown (about 78.5% is
  the Miller loop);
- Bitcoin-environment Groth16 and SHRINCS cost measurements;
- the SHRINCS stateless interop bug (3 of 24);
- test vectors for #405;
- an Ark co-signer use case for the CFG-2 Bitcoin roadmap.

**People (commit authors):**
- Andrew Poelstra, Russell O'Connor, Byron Hambly (delta1), stringhandler, Tommy Volk
  (rust-simplicity / simplicity);
- LesterEvSe (SimplicityHL);
- Ivan Lele (simplicity-unchained, price-oracle);
- Kyryl R (native-multisig);
- Kurbatov Dmytrii (SHRINCS);
- Oleh Komendant (std);
- Artem Chystiakov (smplx).

**Not a fit (they need Liquid assets or on-chain UTXOs):** price-oracle's Tick and
Verifier UTXOs, smplx, simplicity-lending, humid. Take message formats only.

---

# Part 5: Roadmap

| Step | What | Effort |
|---|---|---|
| 1 | Generator fork: logical-payment binding mode in `groth/core/binding.py` | about 1 day |
| 2 | Bitcoin pruner: route core jets in vendored rust-simplicity-btc to simplicity-sys | 1–2 days |
| 3 | Client prover tool (`vh` → proof → witness → prune → envelope) | 2–3 days |
| 4 | Engine: ZK ceiling tier per CMR; one-probe bound check | about 0.5 day |
| 5 | `groth16-gate` demo in shepherd-demos (accept, tampered, wrong payment, over 40k) on regtest | about 1 day |
| 6 | Anonymous k-of-n circuit + demo | 1–2 weeks |
| 7 | Mint: native epoch-root check, then the liabilities proof | 1 week + 2–3 weeks |
| 8 | Hidden-policy custody; per-user rate limit | 2–3 weeks each |
| 9 | Speed: whole pairing-check jet (new engine ID) | 1–2 weeks |

Before step 5: install circom 2.2.2, snarkjs 0.7.6 and Node 22.

# Sources

**Local:**
- `~/simple-groth16`
- `~/cashu-simplicityos` (DEMOS.md, FINDINGS.md, RESTRICTIONS.md)
- `~/asia-talks/repos/shepherd/plugins/shepherd-simplicityos`
- `~/asia-talks/source/matthewvuk_shepherd-*`
- `~/asia-talks/upstream/cashubtc_*`
- `experiments/g16port/`

**Upstream:**
- https://github.com/BlockstreamResearch/simple-groth16
- https://github.com/BlockstreamResearch/simplicity-unchained
- https://github.com/BlockstreamResearch/shrincs-simplicity-verifier
- https://github.com/BlockstreamResearch/simplicityhl-std
- https://github.com/BlockstreamResearch/simplicity-native-multisig

**Cashu:**
- https://github.com/cashubtc/nuts/pull/388
- https://github.com/cashubtc/cdk/pull/2386
- https://gist.github.com/callebtc/ed5228d1d8cbaade0104db5d1cf63939
