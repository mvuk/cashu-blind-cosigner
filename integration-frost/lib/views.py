#!/usr/bin/env python3
"""Summarize the views the ZK tier engine judged (ZK_VIEW_DUMP/views.jsonl lines on stdin):
kind, the transaction's outputs and outputs_hash, input/prevout, verdict. One JSON list on stdout.
  views.py [--expect-vh HEX]   also report whether each view's outputs_hash equals HEX"""
import hashlib, json, sys

def sha(b): return hashlib.sha256(b).digest()

def parse_outputs(tx):
    i = 4
    seg = tx[4] == 0 and tx[5] == 1
    if seg: i += 2
    def vi():
        nonlocal i
        n = tx[i]; i += 1
        if n < 0xfd: return n
        k = {0xfd: 2, 0xfe: 4, 0xff: 8}[n]; v = int.from_bytes(tx[i:i + k], 'little'); i += k; return v
    nin = vi(); ins = []
    for _ in range(nin):
        prev = tx[i:i + 36]; i += 36; l = vi(); i += l; seq = int.from_bytes(tx[i:i + 4], 'little'); i += 4
        ins.append({'prevout': prev[:32][::-1].hex() + ':' + str(int.from_bytes(prev[32:], 'little')), 'sequence': seq})
    nout = vi(); outs = []
    for _ in range(nout):
        v = int.from_bytes(tx[i:i + 8], 'little'); i += 8; l = vi(); outs.append((v, tx[i:i + l])); i += l
    return int.from_bytes(tx[:4], 'little'), ins, outs

def outputs_hash(outs):
    return sha(sha(b''.join(v.to_bytes(8, 'big') for v, _ in outs)) + sha(b''.join(sha(s) for _, s in outs)))

expect = sys.argv[sys.argv.index('--expect-vh') + 1] if '--expect-vh' in sys.argv else None
res = []
for line in sys.stdin:
    if not line.strip(): continue
    d = json.loads(line)
    ver, ins, outs = parse_outputs(bytes.fromhex(d['tx_hex']))
    vh = outputs_hash(outs).hex()
    r = {'kind': d['kind'], 'tx_version': hex(ver), 'inputs': ins, 'outputs': [[v, s.hex()] for v, s in outs], 'outputs_hash': vh,
         'cmr': d['cmr'], 'witness_bytes': d['witness_bytes'], 'witness_sha256': d['witness_sha256'], 'verdict': d['verdict'], 'ms': round(d['ms'], 1)}
    if expect: r['outputs_hash_matches_proof'] = (vh == expect)
    res.append(r)
print(json.dumps(res))
