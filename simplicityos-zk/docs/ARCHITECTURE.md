# Architecture at a glance (pass 1: low resolution)

_2026-11-06. How the code is actually wired today, not a plan. Status labels: **[built]** runs and is
tested · **[in progress]** being built now · **[dev shortcut]** a temporary stand-in · **[planned]**.
Later passes will zoom into each box: file by file, message by message._

It follows Christian Lewe's SimplicityOS architecture (shepherd `OS-DESIGN.md`): one OS core, swappable
engine cartridges, the libsimplicity kernel underneath. Only the Bark client side changes; captaind is the
stock binary.

## 1. The whole system

```mermaid
flowchart LR
  subgraph CLIENT["Bark client side (ours)"]
    W["Bark wallet + wallet driver<br/>sdemo · ProgramCustody overlay<br/>[built]"]
    BW["blind wallet helper<br/>integration/l2/blindwallet.py<br/>blinds · proves · unblinds<br/>[built]"]
    P["prover<br/>circom witness + rapidsnark / snarkjs<br/>[built]"]
    MINT["Cashu mint<br/>cdk-mintd + zk_arkoor_processor.py<br/>[built: dev backend] · Ark [in progress]"]
  end

  subgraph COS["Co-signer (shepherd, overlaid)"]
    CORE["OS core<br/>builds the view / blind view<br/>nonce store · signs only on accept<br/>[built]"]
    ROUTE["blind route<br/>/v1/blind/commit · /sign · /cancel<br/>overlay/cosigner/blind.rs<br/>[built]"]
    ENG["engines<br/>🌸 ZK tier d8af971f (L0/L1)<br/>zk-blind 9becba13 (L2)<br/>[built]"]
    KER["libsimplicity (C)<br/>Bitcoin jets · static cost bound<br/>Groth16 verifier program<br/>[built]"]
  end

  ARK["Ark server captaind<br/>STOCK, unchanged"]
  BTC["bitcoind regtest"]

  MINT -- "BLINDPAY pay/receive" --> W
  W --> BW --> P
  BW -- "Com, c, proof" --> ROUTE
  ROUTE --> CORE --> ENG --> KER
  ROUTE -- "s (blind partial)" --> BW
  W -- "ordinary MuSig2: sees m" --> ARK
  ARK --> BTC
```

The co-signer gets `Com`, `c` and a proof, never the transaction. captaind still sees every transaction,
as it always has.

## 2. One blind payment (Level 2), in order

```mermaid
sequenceDiagram
  participant U as Wallet (user)
  participant C as Co-signer (OS core + engine)
  participant A as captaind (stock)
  U->>C: commit(Com)  — statement commitment first
  C-->>U: nonce R  (one open per key and stage, persisted, 900 s)
  U->>A: ordinary MuSig2 round (A sees m, signs its partial)
  Note over U: blind: R' = R + αG + βX, c = λ·e + β<br/>prove: hidden tx meets the hidden policy,<br/>c is well formed, A's partial is honest
  U->>C: sign(c, proof envelope)
  Note over C: builds the blind view itself (OP_RETURN c ‖ R ‖ …)<br/>burns the nonce · engine runs the Groth16 verifier<br/>with the policy commitment C pinned
  C-->>U: s (blind partial)  — or refuse
  Note over U: unblind, aggregate → BIP340 signature<br/>on the real transaction (libsecp256k1 checks)
```

An arkoor payment needs three of these: Bark's ownership attestation, coin → checkpoint, and
checkpoint → recipient.

## 3. From circuit to co-signer verdict (the build pipeline)

```mermaid
flowchart LR
  CIR["circom circuit<br/>level*/circuit/*.circom"] --> SET["Groth16 setup<br/>PSE ppot 2^18 / 2^20<br/>+ phase 2 (dev / beacon)"]
  SET --> VK["verifying key"]
  VK --> GEN["simple-groth16 generator (fork)<br/>vendor/simple-groth16<br/>GROTH_BINDING_JET=outputs_hash<br/>GROTH_PIN_SIBLINGS=C"]
  GEN --> PROG["verifier program (.simpl)<br/>one per policy commitment C"]
  PROG --> PRUNE["Bitcoin pruner<br/>tools/btcprune · prunesrv"]
  PRUNE --> ENV["SMPL envelope<br/>program + witness"]
  ENV --> RUN["engine run<br/>libsimplicity, 60k WU tier<br/>(tools/gateexec standalone)"]
  RUN --> V{"accept / refuse"}
```

Measured: the verifier costs 48,958,857 mWU and runs in about 35 ms (about 1 ms with the native
cartridge `tools/zk-engine`).

## 4. What each level adds

```mermaid
flowchart TB
  L0["Level 0 · groth16-gate<br/>a proof bound to the payment<br/>regtest 15/15 · [built]"]
  L1["Level 1 · app-blind<br/>one universal policy circuit, policy salted and pinned<br/>regtest 19/19 · FROST 2-of-3 26/26 · [built]"]
  L2["Level 2 · blind signing<br/>co-signer never sees the transaction<br/>nested MuSig2 · regtest 17/17 · [built]"]
  RES["Blind Cashu reserve<br/>melt cap · velocity window · sweep + solvency floor<br/>level2-reserve 17/17 · M1 24/24 on regtest (on-chain dev backend) · on Ark VTXOs [in progress]"]
  M23["CDK mint in front (M2/M3)<br/>25/25 on regtest (on-chain dev backend) · on Ark [in progress]"]
  L0 --> L1 --> L2 --> RES --> M23
```

## 5. The Cashu mint path (M2/M3), as it is being wired

```mermaid
flowchart LR
  ALICE["ark-cashu wallet (alice)"] -- "mint / melt" --> MINTD["cdk-mintd<br/>gRPC processor backend"]
  MINTD -- "gRPC" --> PROC["zk_arkoor_processor.py<br/>MakePayment → pending → Paid/Failed<br/>[built]"]
  PROC -- "blindpay.sh pay / receive / liabilities" --> BP["BLINDPAY<br/>integration-mint/BLINDPAY.md"]
  BP -- "default: Ark route (being switched now)" --> W2["wallet driver → blind route → co-signer"]
  BP -. "onchain-dev fallback [dev shortcut]" .-> DEV["cosignerd.py → regtest L1 tx"]
  PROC -- "liabilities = issued − redeemed" --> DB[("mint DB<br/>keyset_amounts")]
```

## 6. Where things live

| Path | What |
|---|---|
| `stage0-gate/`, `level1-universal/`, `level2-blind/` (`nested/`, `frost/`), `level2-reserve/` | circuits and protocols, level by level |
| `vendor/simple-groth16/` | BlockstreamResearch's generator, forked (binding jet, pinned commitment) |
| `vendor/rust-simplicity-btcexec/`, `vendor/circom-ecdsa/` | Bitcoin-executing rust-simplicity; secp256k1 circuits |
| `tools/` | `btcprune`, `gateexec`, `bip340verify`, `rapidsnark`, `zk-engine`, `jet-plan` |
| `integration/` | real Bark regtest: co-signer overlay (`overlay/cosigner/blind.rs`, `zk_engine.rs`), wallet custody overlay, `run-l0/l1/l2-blind.sh` |
| `integration-frost/` | the same on FROST panels (not in the mint's first version) |
| `integration-mint/` | the blind reserve and the CDK mint (`BLINDPAY`, `m2m3/`) |
| `tests/` | the ZK test suite (`run.py`, `SCOPE.md`, `security/`, `reproduce.sh`) |
| `deck/` | the slides (a separate session) |

## Next passes (later, once things settle)

- Zoom into the co-signer: the request-by-request handling in `blind.rs` and `zk_engine.rs`, and the nonce
  store.
- Zoom into the wallet: `ProgramCustody` routing, and the `blindwallet.py` steps.
- Each circuit's constraint groups, as a diagram per circuit.
- The mint: every CDK call in M2/M3, with the matching co-signer requests.
