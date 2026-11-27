# cashu-reserve on SaplingOS 🌱

The same reserve and the same 15 vectors as the SimplicityOS 🌸 program
(`../simplicity/`, `simplicity-runner/src/demos/cashu_reserve.rs`). Here the
rules are a Rust program compiled to inline WASM (`saplingos/wasm-v2`). The
shepherd co-signer runs it through the SaplingOS engine before it signs. The
program was forked from custody-policy's SaplingOS program, which already had
a velocity window and a cold-vault sweep.

| File | What it is |
|---|---|
| `predicate.rs` | the program (`#![no_std]`, uses `sapling-runner/guest/common.rs`) |
| `cashu-reserve.wasm` | its build: 49,051 bytes, sha256 `8896b891…`, rustc 1.98.1, `OPT` = 3 |
| `binding.rs` | how a vector becomes parameters and witness bytes (sapling-runner) |
| `extra-vectors.json` | the 15 vectors, copied unchanged from the SimplicityOS run |
| `requests.json` | the engine calls behind each vector, for `harness/oracle.sh` |

## Where each rule lives

Every rule is in the program, as on SimplicityOS:

| Path | Checks |
|---|---|
| melt | Q signs `tagged('CashuReserve/melt/v1', mint_id ‖ sha256(view) ‖ sha256(quote_id))`; x ≤ 200k |
| sweep | Op signs `tagged('CashuReserve/sweep/v1', mint_id ‖ sha256(view))`; the payout goes to the cold vault; L's liabilities record is at most 600 s old and the reserve left behind covers it |
| both | K's clock record; 0 < x < balance; the window rolls after 3600 s; melted in the window ≤ 300k; the change pays the reserve in its next state |
| recover | the pre-signed recovery claim to the treasury (co-signer, no program) |

**The next state.** The velocity counter and window start are in the
program's parameters, so each state has its own key. The program derives the
next state's key itself (RECUR, public BIP32 from the co-signer's root xpub,
`guest/common.rs`) and checks that the change pays it. That's the ~46M fuel
on every vector that reaches the end. The ~104k-fuel refusals stop at a
signature or cap check first.

## Results

| Cell | Offline (`sapling-runner`) | Live (`harness/oracle.sh`) |
|---|---|---|
| `sapling-off` (one co-signer) | **PASS 15/15** (3 accept, 12 refuse) | **PASS 15/15**, 0 disagree |
| `sapling-on` (2-of-3 FROST panel) | **PASS 15/15** | **PASS 15/15**, all three members asked, 0 disagree |

Receipts: `receipts/m1-cashu-reserve-saplingos/` in cashu-simplicityos.

```sh
# the wasm (rustc 1.98.1 with the wasm32 target; byte-reproducible)
sapling-runner/guest/build.sh --check cashu-reserve
# offline, both cells
cd sapling-runner && cargo test --release --test oracle cashu_reserve
cargo run --release --bin sapling-oracle -- cashu-reserve --receipts DATE
# live cells
harness/oracle.sh cashu-reserve sapling-off
harness/oracle.sh cashu-reserve sapling-on
```

## What's honest to say

- **CR-15 (replay of an old state)** works differently here. On SimplicityOS
  the state is a witness that the program checks against its key. Here the
  state *is* the key: a coin under `melted=150k` can only run with
  `melted=150k`. The replay can't claim `melted=0`, so all it can do is name
  the old successor, and the program refuses that.
- **ORACLE, not REGTEST.** There's no `sapling/e2e.sh` for this demo yet, so
  M2/M3 with the mint still run on SimplicityOS only.
