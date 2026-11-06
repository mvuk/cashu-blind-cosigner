#!/usr/bin/env python3
"""Blindness scan (tests/run.py's check 1) over what the co-signer received in a real regtest spend:
the envelope (pruned program + witness) and the transaction of every view its engine judged.
  blindscan.py POLICY.json ENVELOPE.hex VIEWS.json   -> {"hits": [...], "blind": bool}
Secrets: the policy salt and the allow-digest limbs (256/128-bit), raw BE/LE and SHA-256, searched at
every BIT offset (Simplicity witnesses are bit streams). The cap is 64-bit (too low-entropy to scan); the
destination spk is in the transaction at level 1 by design (level 2 hides it)."""
import hashlib, json, sys
pol = json.load(open(sys.argv[1]))
env = bytes.fromhex(open(sys.argv[2]).read().strip())
views = json.load(open(sys.argv[3]))
plen = int.from_bytes(env[5:9], 'little')
hay = {'program': env[9:9 + plen], 'witness': env[9 + plen:]}
for i, v in enumerate(views):
    hay[f'view{i}_outputs'] = b''.join(o[0].to_bytes(8, 'little') + bytes.fromhex(o[1]) for o in v['outputs'])
bits = lambda b: ''.join(f'{x:08b}' for x in b)
H = {k: bits(v) for k, v in hay.items()}
secrets = {}
for name, val, n in (('salt', pol['salt'], 32), ('allow_hi', pol['allow_hi'], 16), ('allow_lo', pol['allow_lo'], 16)):
    be = val.to_bytes(n, 'big')
    secrets[f'{name}:be'] = be; secrets[f'{name}:le'] = be[::-1]; secrets[f'{name}:sha256'] = hashlib.sha256(be).digest()
hits = [{'secret': s, 'found_in': f, 'bit_offset': h.index(bits(v))} for s, v in secrets.items() for f, h in H.items() if bits(v) in h]
print(json.dumps({'searched': sorted(secrets), 'in': {k: len(v) for k, v in hay.items()}, 'hits': hits, 'blind': not hits}))
