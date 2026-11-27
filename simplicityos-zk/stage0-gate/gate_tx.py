#!/usr/bin/env python3
"""The level-0 gate transaction and the value a proof binds to: Bitcoin `outputs_hash`
(libsimplicity bitcoin/env.c): SHA-256( SHA-256(u64be value ...) || SHA-256(SHA-256(spk) ...) ).

    gate_tx.py <name>   writes build/<name>.tx.json  {"tx": hex, "outputs": [[value, spk_hex]], "outputs_hash": hex}

Names: 'pay' (the payment the proof is made for) and 'redirect' (same input, paid elsewhere).
"""
import hashlib, json, os, sys

def sha(b): return hashlib.sha256(b).digest()

OUTPUTS = {
    # P2TR to a fixed x-only key (the claimant), 21,000 sat
    'pay': [(21_000, bytes.fromhex('5120' + '79' * 32))],
    'redirect': [(21_000, bytes.fromhex('5120' + 'ee' * 32))],
}

def outputs_hash(outs):
    vals = sha(b''.join(v.to_bytes(8, 'big') for v, _ in outs))
    spks = sha(b''.join(sha(s) for _, s in outs))
    return sha(vals + spks)

def varint(n): assert n < 0xfd; return bytes([n])

def tx_bytes(outs):
    # version 2, one null-outpoint input, no witness, lock time 0 (the engine supplies prevouts separately)
    t = (2).to_bytes(4, 'little') + varint(1) + bytes(32) + (0xffffffff).to_bytes(4, 'little') + varint(0) + (0xffffffff).to_bytes(4, 'little')
    t += varint(len(outs)) + b''.join(v.to_bytes(8, 'little') + varint(len(s)) + s for v, s in outs)
    return t + (0).to_bytes(4, 'little')

if __name__ == '__main__':
    name = sys.argv[1]
    outs = OUTPUTS[name]
    os.makedirs('build', exist_ok=True)
    h = outputs_hash(outs)
    json.dump({'tx': tx_bytes(outs).hex(), 'outputs': [[v, s.hex()] for v, s in outs], 'outputs_hash': h.hex()},
              open(f'build/{name}.tx.json', 'w'), indent=1)
    print(name, h.hex())
