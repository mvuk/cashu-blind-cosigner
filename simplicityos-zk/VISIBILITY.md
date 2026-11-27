# What the co-signer can see

| | Can the co-signer see the program code? | Can the co-signer see the VTXOs and their amounts? | Does the co-signer know payment destinations and amounts? | Can the co-signer link signatures to payments? |
|---|---|---|---|---|
| **SimplicityOS today** | **Yes**: the full Simplicity program, every rule, the witness | **Yes**: the full Ark view (transaction, prevouts, values) | **Yes** | **Yes**: it saw every transaction it signed |
| **Blind co-signing with simple-groth16 ZK** | **No**: one universal verifier for every app, plus a salted commitment | **No**: it sees a blind view (`OP_RETURN c ‖ R`), not the transaction | **No** | **No**: the blinding makes every pairing equally consistent |
