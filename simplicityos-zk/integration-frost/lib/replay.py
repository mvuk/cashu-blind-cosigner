#!/usr/bin/env python3
"""integration-frost/lib/replay.py: ask the panel members the coordinator did NOT ask (it stops once t refused)
to judge the same view, on their OWN engine (POST /engine/evaluate, the engine-api/1 replay route each member
serves beside /commit and /sign). The view is the transaction an asked member's ZK engine judged (its dump),
as a Native view with one zero prevout (the gate reads only the outputs); the witness is the same envelope.
  replay.py VIEWS_DIR MARK_JSON FROM_MEMBER ENGINE_ID CMR ENVELOPE_HEX_FILE i=URL [i=URL ...]
Prints {"<i>": verdict, ...}."""
import json, os, sys, urllib.request

def put_bytes(b): return len(b).to_bytes(4, 'little') + b

def ark_view(tx):   # as integration/lib/l2eval.py encodes it
    out = b'EAV1' + bytes([1, 0]) + (0).to_bytes(4, 'little') + put_bytes(tx)
    out += (1).to_bytes(4, 'little') + (0).to_bytes(8, 'little') + put_bytes(b'')
    return out + b'\x00' + bytes(32) + b'\x00' + (0).to_bytes(4, 'little') + b'\x00'

views, mark, frm, engine, cmr, envf = sys.argv[1:7]
b = json.loads(mark).get(frm, [0, 0])[1]
lines = open(os.path.join(views, f'member-{frm}', 'views.jsonl')).read().splitlines()[b:]
tx = bytes.fromhex(json.loads(lines[0])['tx_hex'])
env = open(envf).read().strip()
out = {}
for a in sys.argv[7:]:
    i, url = a.split('=', 1)
    req = {'engine': engine, 'program_hex': cmr, 'parameters_hex': '', 'view_hex': ark_view(tx).hex(), 'witness_hex': env}
    try:
        r = urllib.request.urlopen(urllib.request.Request(url.rstrip('/') + '/engine/evaluate', data=json.dumps(req).encode(),
                                                          headers={'content-type': 'application/json'}), timeout=120)
        out[i] = json.loads(r.read())
    except Exception as e:
        out[i] = {'verdict': 'unreachable', 'reason': str(e)}
print(json.dumps(out))
