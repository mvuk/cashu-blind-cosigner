#!/usr/bin/env python3
"""Level 2 on the live regtest co-signer: POST a blind view to its engine (POST /engine/evaluate, the
engine-api/1 replay route demo-cosigner serves next to /v1/*) and print the verdict.

  l2eval.py URL ENGINE_ID CMR VIEW_TX_HEX ENVELOPE_PREFIX     (ENVELOPE_PREFIX.prog / .wit)

The view is what the OS core would build for a blind request: a Native ArkView whose transaction is the
blind view (one OP_RETURN output carrying the blinded challenge and nonce data), one zero prevout. No
Ark transaction, sighash, destination or amount is in it."""
import json, sys, urllib.request

def put_bytes(b): return len(b).to_bytes(4, 'little') + b

def ark_view(tx: bytes) -> bytes:
    out = b'EAV1' + bytes([1, 0]) + (0).to_bytes(4, 'little') + put_bytes(tx)
    out += (1).to_bytes(4, 'little') + (0).to_bytes(8, 'little') + put_bytes(b'')   # one prevout (0, empty)
    out += b'\x00'                      # leaf: none
    out += bytes(32)                    # internal key (not read by the verifier)
    out += b'\x00'                      # message: none (the co-signer never learns m)
    out += (0).to_bytes(4, 'little')    # records: none
    out += b'\x00'                      # trailer: none
    return out

url, engine, cmr, txh, prefix = sys.argv[1:6]
p, w = open(prefix + '.prog', 'rb').read(), open(prefix + '.wit', 'rb').read()
env = b'SMPL\x01' + len(p).to_bytes(4, 'little') + p + w
req = {'engine': engine, 'program_hex': cmr, 'parameters_hex': '', 'view_hex': ark_view(bytes.fromhex(txh)).hex(), 'witness_hex': env.hex()}
r = urllib.request.urlopen(urllib.request.Request(url.rstrip('/') + '/engine/evaluate', data=json.dumps(req).encode(),
                                                  headers={'content-type': 'application/json'}), timeout=120)
print(json.dumps(json.loads(r.read())))
