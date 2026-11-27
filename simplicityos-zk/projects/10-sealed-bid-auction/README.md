# 10 · Sealed-bid auction

_First look, 2026-11-05. **Measured** = run on this Mac (M5). **Read** = read in code or docs. **Inferred** = reasoned, not tested._

## 1. Goal, what is hidden

**Goal.** Bidders commit to sealed bids. Settlement proves the winner holds the highest committed bid
and that the seller is paid that bid. Losing bids are never revealed.

**Hidden from the co-signer, the Ark server and the public:**
- losing bid amounts;
- which deposit coin belongs to which losing commitment;
- salts.

**Visible, unavoidably (read, FEASIBILITY §1.7; inferred):**
- **The price `p`:** it is the seller's output amount.
- **The winner's change script.**
- **All deposit coins and their amounts.**

**Not hidden from the auctioneer/prover (inferred):** this skeleton has one prover who knows every bid.
Bidders send bids to the auctioneer encrypted. Hiding bids from the auctioneer too needs MPC or
threshold decryption, which is out of scope.

**Bid escrow leakage, and the mitigation (inferred).** If each bidder locks a coin equal to their bid,
the Ark server sees every bid as a VTXO amount. Mitigation:
- **uniform deposit coins.** Every bidder locks the same D under a deposit program, and D is the
  auction's public bid ceiling.
- **Remaining leaks:** D itself (an upper bound), the number of bidders, and coin timing.
- **Cost:** capital lockup of D per bidder. Variant: k uniform denomination coins, which leaks
  ⌈bid/denom⌉ unless everyone posts the same k.

## 2. Statement

**Board.**
- Each bid commits as `c_j = Poseidon(bid_j, salt_j, bidder_j)`.
- `C_bids = Poseidon chain(h_0 = Poseidon(auction_id, seller), c_0..c_{N−1})`.
- The auctioneer posts `C_bids` at close and signs it BIP340; the program checks that signature natively.
- Each bidder checks that their own `c_j` is on the board, and complains or refuses otherwise.

**Settlement.** It spends the winner's deposit coin (value D) to `[(p, seller), (D − p, bidder_w)]`,
with:
- `p = bid_w ≥ bid_j` for all j;
- strictly greater for j < w (the lowest index wins a tie);
- every `bid_j ≤ D`.

First price. Vickrey adds about N comparators plus a second argmax (inferred).

| | |
|---|---|
| **Public** | `vh` (leaf 0, recomputed in-circuit from the two outputs), `C_bids` (leaf 1) |
| **Private** | all N bids, salts, bidder script hashes, auction_id, seller, w, change |

**Deposit program (Simplicity, native):** three paths.
- **(a) settle:** the proof, plus output 1's script hash = this coin's owner (constant).
- **(b) refund:** to the owner after `t_close + grace`.
- **(c) the pre-signed L1 claim** to the owner.

Losers simply refund. Their coins never touch the proof, so nothing marks them as losers beyond
"not spent to the seller".

## 3. What must be written

| Part | What | Where |
|---|---|---|
| (a) circuit | `Auction(N)` (done, skeleton) + `VhFromOutputs(2)` | `circuits/auction.circom`, `circuits/vh.circom` |
| (b) Simplicity | deposit program (settle / refund / claim) wrapping the verifier; BIP340 check of the auctioneer's `C_bids` record; leaf 1 = `C_bids` from that record | new `shepherd-demos/demos/zk-sealed-auction/simplicity/`; `~/asia-talks/source/matthewvuk_bark-simplicity-auctions` (a stub today) |
| (c) client prover | auctioneer: decrypt bids → argmax → witness → proof → envelope. Bidder: commit + encrypt the bid to the auctioneer | shared prover tool + an auction CLI |
| (d) engine / co-signer | shared ZK ceiling tier only | `simplicity-ark` (shared) |
| (e) wallet / app | deposit-coin creation (uniform D), the board check, a refund trigger | shepherd-bark / auctions repo |
| (f) out of scope | MPC to hide bids from the auctioneer; captaind unchanged |

## 4. Demo vectors (measured as witness accept/reject; `vectors/`)

N = 8, D = 100,000. Bids: [40,000, 72,000, 15,000, 81,000, 66,000, **81,500**, 50,000, 10].

| Vector | Result |
|---|---|
| `accept`: w = 5 pays 81,500 to the seller, 18,500 change | witness OK |
| `reject_not_max`: the runner-up (81,000) claims | rejected |
| `reject_underpay`: the winner pays 81,000 | rejected |
| `reject_redirect`: change goes to a stranger | rejected |
| `reject_board`: a bid is swapped after close | rejected |

## 5. Constraint counts (measured)

| Circuit | Constraints |
|---|---|
| `auction_core_main` (N = 8) | **155,079** |
| `auction_bound_main` (+ SHA Merkle root of [vh, C_bids]) | **215,125** |
| `board_main` (the C_bids Poseidon board alone, helper) | 4,557 |

The in-circuit `vh` for two outputs is 5 SHA blocks, about 147k (inferred). The auction logic is
about 1k per bid (Poseidon commitment plus 4 comparators), so about 8k for N = 8. FEASIBILITY's
"0.4k per bid" counts comparisons only.

**Prove: not run** (over 2^16). Inferred: about 3–5 s with snarkjs.

```
cd ~/simplicityos-zk && nix develop -c projects/10-sealed-bid-auction/build.sh
```

## 6. Dependencies

- Shared `groth16-gate` (steps 1–5).
- `VhFromOutputs`, shared with 09.
- A swap-offer-style "pay the maker at least X" native check (read: `demos/swap-offer`).
- The `bark-simplicity-auctions` stub repo.

## 7. Effort, risks, verdict

- **Effort (inferred):** about 1.5–2 weeks after `groth16-gate`. That covers the circuit, the deposit
  program with 3 paths, the auctioneer and bidder CLIs, and e2e with 8 deposit coins.
- **Risks / open questions:**
  - **The auctioneer sees all bids.** The ZK hides bids from the co-signer, the Ark server and other
    bidders, not from the auctioneer.
  - **Capital lockup** of D per bidder. D also leaks the bid ceiling.
  - **Board censorship.** The auctioneer can omit a commitment. Mitigation: bidders get a signed
    receipt of inclusion, or the board is a RECUR coin that bidders append to. The append needs a
    native SHA chain, and the circuit then pays N SHA blocks, +235k for N = 8 (inferred).
  - **A non-revealing winner or auctioneer** blocks settlement. Refund after the timeout covers
    funds, but not the seller's lost sale. Add a seller penalty or bond (inferred).
  - **A single-input settle** keeps it within normal co-signed arkoor spends. A multi-input "settle
    all deposits in one tx" variant would be heavier and was not checked against Bark.
- **Verdict: 🟡.** The cryptography is easy and measured. The economics (uniform deposits) and the
  trusted auctioneer are the real limits, and the price is always public.
