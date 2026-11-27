#!/usr/bin/env python3
"""Inputs for pay_for_proof: vh of a synthetic logical view, limbs, and the expected root.
vh = sha(sha(u64be(v_i)...) || sha(sha(spk_i)...))  (bitcoin/env.c outputs_hash; cashu_reserve.rs view).
Usage: vectors.py <H-decimal> <x-decimal> <payee-tag> > input.json
The payee spk here is a synthetic P2TR (0x5120 || sha256(tag)); a real run uses the live VTXO script."""
import hashlib, json, sys
sha = lambda b: hashlib.sha256(b).digest()
MASK = 2**253 - 1

def vh_of(outs):
    vals = sha(b''.join(v.to_bytes(8, 'big') for v, _ in outs))
    spks = sha(b''.join(sha(s) for _, s in outs))
    return sha(vals + spks)

def spk(tag): return b'\x51\x20' + sha(tag.encode())

H, x, payee = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
vh = vh_of([(21000, spk(payee))])
leaf0, leaf1 = vh, H.to_bytes(32, 'big')
root = int.from_bytes(sha(leaf0 + leaf1), 'big') & MASK
v = int.from_bytes(vh, 'big')
json.dump({"x": str(x), "H": str(H), "vh": [str(v >> 128), str(v & (2**128 - 1))], "_vhm": str(v & MASK),
           "_expected_root": str(root), "_vh_hex": vh.hex()}, sys.stdout)
