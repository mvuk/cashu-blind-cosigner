#!/usr/bin/env python3
"""Demo vectors for 11.  gen.py nf <file> | gen.py <nullifier> <outdir>.
Range {"acct":"00451207","balance":"000012500000"} = 125,000.00 USD in cents; N = 10,000,000 (100k USD)."""
import hashlib, json, sys
ACCT, EPOCH, N = 451207, 20397, 10_000_000
def rng(bal, acct=ACCT): return f'{{"acct":"{acct:08d}","balance":"{bal:012d}"}}'.encode()
BL = bytes(range(16))
def limbs(d): x = int.from_bytes(d, 'big'); return [str(x >> 128), str(x & (2**128 - 1))]
VH = hashlib.sha256(b'loan drawdown view').digest()   # stand-in vh; the circuit only carries it
def inp(r, nf, n=N, H=None):
    H = H or hashlib.sha256(r + BL).digest()
    return {"vh": limbs(VH), "H": limbs(H), "N": str(n), "epoch": str(EPOCH), "nullifier": nf,
            "range": [str(b) for b in r], "blinder": [str(b) for b in BL]}
if __name__ == '__main__':
    if sys.argv[1] == 'nf': json.dump({"acct": str(ACCT), "epoch": str(EPOCH)}, open(sys.argv[2], 'w')); sys.exit()
    nf, out = sys.argv[1], sys.argv[2]
    good = rng(12_500_000)
    vecs = {"accept": inp(good, nf),
            "reject_below": inp(rng(9_999_999), nf),                                   # balance < N
            "reject_forged": inp(rng(99_000_000), nf, H=hashlib.sha256(good + BL).digest()),  # edit the plaintext, keep the notarised H
            "reject_nullifier": inp(good, "12345")}                                    # fresh nullifier to dodge reuse
    for k, v in vecs.items(): json.dump(v, open(f'{out}/{k}.json', 'w'), indent=1)
