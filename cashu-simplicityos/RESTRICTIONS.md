# Ways to restrict a mint's reserve

Every restriction a SimplicityOS 🌸 program can put on a Cashu mint's Bark
reserve, grouped by what it limits. C-numbers match `shepherd-demos/CASHU.md`;
R-numbers are new here.

**Today** says what can be enforced with the code as it stands
(see `FINDINGS.md`):
- 🌸 runs in this repo's demo, on regtest, through a real CDK mint or the
  `cashu-reserve` scenario (`DEMOS.md`);
- ✅ works on a solo program key;
- 🟡 needs the plumbing listed in FINDINGS §5;
- 🔴 needs new protocol or CDK work.

Facts from outside the transaction (quotes, counters, the clock) reach the
program as **signed records** in the witness, checked with the BIP340 jet.

## A. Where the money may go

| # | Restriction | The program checks | Signed input | Today |
|---|---|---|---|---|
| C1 | **Melt-only** | the HTLC output's payment hash and amount match an accepted melt quote; everything else is change to the reserve | melt-quote record | 🌸 on Ark (RECUR); 🟡 over Lightning |
| R1 | **Lightning only** | outputs are one server HTLC plus reserve change; no arkoor to other keys, no offboard | none | 🟡 (change-key blocker) |
| C5 | **Allow-listed sweeps** | offboards only to the mint's cold address; top-ups only to named LSPs | none | 🌸 (cold vault) |
| R2 | **Change back home** | every non-payment output pays the reserve's own program script | none | 🌸 (RECUR successor) |
| R3 | **No arkoor out** | refuse arkoor transfers to any key that isn't the server HTLC or the reserve | none | 🌸 |
| R4 | **On-chain melts to the quoted address** | an offboard pays exactly the address in an accepted on-chain melt quote | melt-quote record | 🟡 |

## B. How much

| # | Restriction | The program checks | Signed input | Today |
|---|---|---|---|---|
| R5 | **Per-spend cap** | the HTLC or offboard value is at most X | none | 🌸 (200k per melt) |
| R6 | **Fee bound** | HTLC value minus the quote amount is at most the quote's fee reserve | melt-quote record | 🌸 amount bound to the quote; fee 0 in the demo |
| R7 | **Dust and minimum** | refuse outputs below a floor (stops fee-burning drains) | none | ✅ |

## C. How fast

| # | Restriction | The program checks | Signed input | Today |
|---|---|---|---|---|
| C2 | **Velocity cap** | at most X sat leaves the reserve per epoch | epoch counter | 🌸 (300k per hour) |
| R8 | **Count cap** | at most N melts per epoch | epoch counter | 🟡 |
| C3 | **Delay for large withdrawals, with auditor clawback** | spends above Y wait N blocks; an auditor key can cancel in that window | height or clock | 🟡 (`vault-clawback` runs on regtest) |
| R9 | **Short HTLC expiry** | the HTLC expiry is within a bound, so failed melts return quickly | none | 🟡 (needs the HTLC parameters) |

## D. Solvency

| # | Restriction | The program checks | Signed input | Today |
|---|---|---|---|---|
| C4 | **Solvency floor** | the reserve left after the spend is at least the attested liabilities | liabilities checkpoint + PoR | 🌸 on sweeps, L reads the mint's `keyset_amounts`; 🔴 for an outside attestor |
| R10 | **Floor from the co-signer's own counter** | liabilities = deposits the co-signer saw land minus melts it co-signed | none (state kept by the co-signer) | 🟡 |
| R11 | **Issuance bound to the restrictions** | an outside party's share is needed for every blind signature, and it signs only against landed deposits | its own counter | 🔴 (needs `K_fed + K_out` in CDK) |

## E. Housekeeping that must stay allowed

Without these, the reserve can't be kept alive.

| # | Allow | Why | Today |
|---|---|---|---|
| R12 | **Refresh (round forfeit + leaf)** to the same program script | VTXOs expire | 🟡 (processor has no refresh loop) |
| R13 | **Lightning revocation** back to the reserve | failed melts | 🟡 |
| R14 | **Deposit sweep** from the hot receive key into the reserve | solo keys refuse Lightning receives | 🟡 |
| C7 | **Board straight into the program coin** (payjoin `board_psbt`) | on-chain mint quotes | ✅ (`payjoin-into-program`) |

## F. Liveness and emergencies

| # | Restriction | The program checks | Signed input | Today |
|---|---|---|---|---|
| C6 | **Dead-man redemption** | every refresh carries a pre-signed claim to the redemption path | none (Bitcoin proves silence) | 🟡 |
| R18 | **Pre-signed exit to a committed address** | the reserve's recovery claim pays only the committed L1 script | none | 🌸 (exits with co-signer and server stopped) |
| R15 | **Circuit breaker** | a signed pause record stops every spend except housekeeping | pause record | 🟡 |
| C9 | **Post-quantum break-glass** | an emergency spend only with a SHRINCS signature | SHRINCS sig | 🟡 (engine level only) |

## G. Who decides

| # | Restriction | The program checks | Signed input | Today |
|---|---|---|---|---|
| C8 | **Roster rotation** | coins move to a new roster key only through an accepted rotation record | rotation record | 🟡 |
| R16 | **Policy migration** | a move to a new CMR only through a signed, delayed upgrade | upgrade record + height | 🟡 |
| R17 | **FROST panel as the co-signer** | k of n co-signers each run the same program | none | 🌸 (2-of-3 panel, every milestone) |

## H. Between mints

| # | Restriction | The program checks | Signed input | Today |
|---|---|---|---|---|
| C10 | **Inter-mint settlement** | reserves swap only atomically (HTLC or escrow) | preimage / arbiter record | 🟡 |
| C11 | **Liquidity line** | lending only with collateral and margin rules | price / balance records | 🟡 |

## What no program can stop

Whoever can blind-sign ecash can print it and then melt it, and the melt looks
valid. Spending restrictions shrink an operator's power from "move the reserve
anywhere, silently" to "print ecash and lie in public". Closing that last gap
takes R11: an issuance key the operators don't fully hold.
