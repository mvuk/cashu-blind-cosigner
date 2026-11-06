# Blind payments from a ZK coin: the API for a mint processor (regtest)

How a payment processor (e.g. the CDK mint's arkoor processor in `integration-mint/`) makes a Level 2
blind payment. Reference implementation: `run-l2-blind.sh`, sections 1, 2 and 5. Read-only consumers: call
these scripts and binaries; don't edit `integration/`.

## Start and stop

```sh
~/simplicityos-zk/integration/setup.sh   # once: scratch copies, overlays, co-signer + driver builds (takes .heavy.lock)
~/simplicityos-zk/integration/up.sh      # bitcoind, postgres, STOCK captaind, watchmand, the zk-off co-signer (ports 19700-19739)
~/simplicityos-zk/integration/down.sh    # stops all of it, and prunesrv. Add --wipe to delete chain/wallet state
```

The scripts re-exec themselves inside the integration nix shell.
- In your own scripts, run `nix develop path:$HOME/simplicityos-zk/integration/nixenv`, then `. integration/env.sh`.
- `env.sh` gives: `ARK_URL`, `COSIGNER_URL` (http://127.0.0.1:19739), `HARNESS`, `hbtc`, `ZK`, `INT`, and the
  co-signer settings (`ZK_BLIND_STORE`, `ZK_RECV_LOG`, `ZK_BLIND_OWN_CMR`).
- The integration scripts serialise through `build/run.lock` (lib/runlock.sh). Take it too if you share
  the stack.

The Level 2 circuits are already set up for this stack, in `l2/build/` (`ap.zkey`, `op.zkey`, the vks).
They pin the co-signer's root key and this captaind's key. After `down.sh --wipe` the server key changes:
rerun `l2/gen_tables.py <K> <A>`, `l2/setup.sh` and `l2/setup_own.sh` (about 10 min each, under the lock).

## Environment for the wallet (set before every `sdemo` call that spends a ZK coin)

| Variable | Value |
|---|---|
| `SDEMO` | `$INT/build/target/demos/debug/sdemo` (the driver with the blind custody; **not** cashu-simplicityos' sdemo) |
| `ZK_BLIND_ENGINE` | `9becba1343657a92b38c5e179d920b7dacdb298ce7a0490351a38de9d3fd76b2` (zk-blind tier; or read it from `demo-cosigner engines --engines simplicityos-zk`) |
| `ZK_BLIND_WALLET` | `$INT/l2/blindwallet.py` |
| `ZK_BLIND_POLICY_DIR` | a directory holding `<program id>.json` per ZK coin program (the private policy, below) |
| `ZK_BLIND_STATE_DIR` | a writable directory: session state, and per signature `<handle>/result.json` |
| `PRUNESRV_PORT` | `19738`; prunesrv must be running with programs `blind` (this policy's verifier) and `own` (`. lib/prunesrv.sh; prunesrv_up blind=<policy>.simpl own=$INT/l2/build/own.simpl`; parsing takes 2–4 min) |

## Make a ZK coin (once per policy)

Inputs: the cap (sats), the allowed destination (an Ark address, whose VTXO key is the only one payments may
go to) and a recovery L1 address. Steps, as in `run-l2-blind.sh` section 1:

1. `ALLOW_SPK=$($SDEMO <dest-wallet> address-script <ark address> | jq -r .vtxo_script_hex)`. The allowed
   key is `ALLOW_SPK[4:]`, the 32-byte x-only key.
2. Write the policy `{cap, allow_key, salt, C}` with `C = Poseidon(cap, keyHi, keyLo, salt)`
   (`l2/blindlib.py: policy_commitment`; salt random mod the BN254 field).
3. The verifier text: `l2/build/blind_base.simpl` with its pinned constant `(const 0x00…01)` replaced by
   `(const 0x<C>)`. Load it into prunesrv as `blind`; `echo "cmr blind" | nc 127.0.0.1 19738` gives the CMR.
4. Program file (`prog.json`):
   ```json
   {"cosigner": "$COSIGNER_URL", "engine": "$ZK_BLIND_ENGINE", "program_hex": "<CMR>",
    "parameters_hex": "<recovery address scriptPubKey hex>", "recovery": {"address": "<recovery address>"},
    "claim_witness_hex": "00", "evidence": {"hex": "00"}}
   ```
   Joint mode is the default; don't set `"mode": "solo"`.
5. Program id = `sha256(t‖t‖engine‖len32le(cmr)‖cmr‖len32le(params)‖params)`, `t = sha256("Sapio/Emulation/Program/v1")`.
   Write the policy again as `$ZK_BLIND_POLICY_DIR/<program id>.json`, adding `"prunesrv_name": "blind"`.

## Fund it

```sh
$SDEMO <coin-wallet> receive prog.json <addr-file> --timeout 120 &    # writes the coin's Ark address to <addr-file>
$SDEMO <payer-wallet> send "$(cat <addr-file>)" <amount>              # any arkoor payment into it
```

At funding, the co-signer pre-signs the recovery claim and a status attestation through the ordinary route.
It sees the coin's amount at this point (INTEGRATION-L2.md, "What the co-signer still learns").

## Make a blind payment: the call

```sh
$SDEMO <coin-wallet> send <destination ark address> <amount>
```

| | |
|---|---|
| **destination** | must be the policy's allowed key (an address of the allowed wallet). Anything else: the wallet refuses before asking the co-signer (`no proof possible`), exit 3 |
| **amount** | the coin's **full value** (`$SDEMO <coin-wallet> balance`); the circuit proves one payment output, no change. Must be ≤ cap |
| **proof inputs** | none on the command line: the wallet helper reads the policy (cap, allowed key, salt) from `ZK_BLIND_POLICY_DIR` and takes m, the transaction and captaind's nonce and partial from bark |
| **success** | exit 0, stdout `{"sent_sat": N, "spendable_sat": 0, "to": "<address>"}`. The recipient's VTXO is `<txid>:0`. txid = double-SHA256 of `hidden.tx_hex` in `$ZK_BLIND_STATE_DIR/<handle>/result.json` for `"stage": "checkpoint"` (the checkpoint → recipient arkoor tx), byte-reversed for display |
| **refusal** | exit 3, stdout `{"error": "... signer refused the request: blind co-signing refused: <reason>"}`. Bark stops the action and frees the coin (`spendable` unchanged). Reasons: `no proof possible …` (outside the policy), `co-signer: proof refused …`, `co-signer: ROS guard …` (another nonce open for this key and stage), `co-signer: session expired` |
| **time** | 3 proofs per payment (ownership attestation, checkpoint input, checkpoint output), about 40–80 s each, under `~/simplicityos-zk/.heavy.lock`. A payment takes about 3–5 min |
| **evidence of blindness** | every co-signer request body is in `$ZK_RECV_LOG`; `l2/recvscan.py $ZK_RECV_LOG <since> $ZK_BLIND_STATE_DIR/*/result.json` checks it |

The co-signer's blind route: `POST /v1/blind/commit`, `POST /v1/blind/sign`, `POST /v1/blind/cancel`
(INTEGRATION-L2.md). The wallet helper drives it; a processor never calls it directly.

## Limits a mint should know

- **One destination key per policy.** A melt to arbitrary users needs a policy with an allow-list, or a
  gateway key as the destination (the Level 1 `cashu_melt` app pays a Lightning gateway).
- **Full-value payments only.** Split the reserve into coins of the sizes you pay out, or pay a gateway.
- **One payment per coin at a time.** Nonces are limited to one open per key and stage.
