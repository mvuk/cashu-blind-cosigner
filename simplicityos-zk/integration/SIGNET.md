# Signet readiness (notes for later: nothing here has been run on signet)

The final validation runs on signet against **Second's public Ark server**: `ark.signet.2nd.dev`, with
chain data from `esplora.signet.2nd.dev`. There is no local signet node and no local captaind. Only the
client side runs locally: the wallet driver (`sdemo`), the zk-off co-signer, and the proof tooling.

Today's runs were regtest only. No signet command was run and `~/cashu-simplicityos/.signet/` was not
opened.

## What carries over unchanged

- **The co-signer.** `build/target/demos/release/demo-cosigner single --engines simplicityos-zk` doesn't
  depend on the chain. It runs locally, as on regtest. `cell.sh zk-off up` only needs `HARNESS_RUN` and a
  port. Its ZK tier engine id `d8af971f…` and the stock id `5040a12d…` are the same on every network.
- **The proofs and the binding.** The co-signer judges the logical view of a solo-key arkoor spend. That
  view is the same shape on signet: one input, the destinations, version `ARKL`, no anchor.
  `lib/zkprove.py` binds to `outputs_hash([(amount, destination VTXO script)])`. The destination script
  comes from `sdemo <w> address-script <ark address>`, which reads the server's key and exit delta from
  the server itself, so Second's values are picked up automatically.
- **prunesrv, the Groth16 keys and the pinned programs.** They run locally and don't depend on the chain.

## What to switch

| What | Regtest (today) | Signet |
|---|---|---|
| Ark server | `ARK_URL=http://127.0.0.1:19704` (harness env, local captaind) | `ARK_URL=https://ark.signet.2nd.dev` |
| Chain data | `BTC_RPC_URL/USER/PASS` (local bitcoind) | `ESPLORA_URL=https://esplora.signet.2nd.dev` (the driver then ignores the RPC settings) |
| Network | default regtest | `SDEMO_NETWORK=signet` |
| Driver binary | cashu-simplicityos' regtest `sdemo` (built 2026-11-02, **without** the switches) | a driver built from the overlaid source, with the `SDEMO_NETWORK`/`ESPLORA_URL`/rustls patches: the signet build in `~/cashu-simplicityos/.signet/` (its notes), or build `build/shepherd/plugins/shepherd-demos/harness/driver`, which already has the patches, into `build/target/demos` (under `.heavy.lock`) |
| Stack | `./up.sh` (bitcoind, postgres, captaind, watchmand, co-signer) | **co-signer only**: `cell.sh zk-off up` with `HARNESS_RUN` set; never `quickstart/up.sh` |
| Funding | `fund` (bitcoind wallet) + `board` + `mine` | the funded signet wallet (alice in `~/cashu-simplicityos/.signet/`) pays the solo keys by arkoor. Don't use `fund`/`mine`/`hbtc` |
| Wallet dirs | `build/runs/<run>/wallets/` | keep signet wallets apart from regtest ones (a `RUN_DIR` under `build/signet/`), and reuse alice's wallet dir read-only as the funder |

`run-l0.sh` and `run-l1.sh` call the harness helpers `fund`, `board` and `btc_address`, which need the
regtest bitcoind (`hbtc`). A signet variant has to:

1. skip `lib/common.sh`'s harness `env.sh` stack check, and set `ARK_URL`, `ESPLORA_URL`,
   `SDEMO_NETWORK=signet`, `SDEMO=<signet driver>`, `COSIGNER_URL`;
2. take the funder as alice's existing signet wallet (`FUNDER_DIR`), instead of `wallet funder; fund; board`;
3. take the recovery `PAYOUT` address from a signet wallet (`sd <w> onchain-address`), not from `btc_address`.

Everything after funding (`position`, `fundpos`, `attempt`, `zkprove.py`, `views.py`, `blindscan.py`) is
unchanged.

## Signet-specific cautions (check before spending)

- **Fees.** The regtest captaind runs with zero fees (`harness/up.sh`). If Second's server takes an arkoor
  fee, the destination amount is less than the coin. The proof has to be made for the amount the
  logical view will actually carry. Read it from a dry run's refusal: `views.jsonl` holds the view even
  when the co-signer refuses. Or read it from the server's fee schedule (`sdemo info`). Then pass that
  amount to `zkprove.py`.
- **Coins that can't be spent cooperatively.** Two steps lock funds in a solo key that the co-signer will
  never sign for:
  - L0's `stock` coin (the 40,000 WU ceiling refusal);
  - L1's `payover` coin (60,000 sats against a 50,000 cap, and the circuit only proves one output).

  On regtest that doesn't matter. On signet, either:
  - fund them with the smallest amount Second's server allows;
  - show the ceiling without a coin, through the co-signer's `POST /engine/evaluate` with the stock id
    (as `run-l2.sh` does);
  - plan to recover them by the pre-signed claim, a unilateral exit after the exit delta, which costs
    on-chain signet fees.
- **Amounts.** L0 needs `L0_AMOUNT` (default 50,000). L1 needs 150,000 + 40,000 + 60,000. Alice has about
  599k signet sats (cashu-simplicityos notes). Lower the amounts if fees or minimum VTXO sizes require it.
- **Timeouts.** `fundpos` waits up to 120 s for the arkoor payment to land (`receive --timeout 120`).
  Proving happens before `send`, outside any signing session: L0 takes about 13 s, L1 about 15 s plus
  `.heavy.lock` waits. So the server's session lifetime isn't at risk.
- **Public data.** On signet, the logical view's destination and amount sit in public transactions
  anyway. Only the policy secrets (salt, allow-digest) have to stay out of what the co-signer sees.
  `blindscan.py` checks exactly that.

## Order for the signet run (when asked)

1. `./setup.sh` (no network needed), then start only the co-signer: `cell.sh zk-off up`.
2. Prune servers: `prunesrv_up gate=…` for L0; `l1-policy` for both apps, then `prunesrv_up` with the two
   pinned texts.
3. Fund the solo keys from alice by arkoor, prove, then run the attempts in the same order as regtest:
   refusals first, then the valid spend.
4. Copy the receipts to `receipts/signet-*.json`, and stop the co-signer and prunesrv (`./down.sh` stops
   both; it touches no remote service).
