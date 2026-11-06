#!/usr/bin/env python3
"""blindscan: did the reserve co-signer ever RECEIVE a melt amount, destination, balance, liabilities, window state,
transaction or sighash? Scans every request body it logged (build/cosigner-received.jsonl) since a time, against
the hidden values the mint side kept (build/reserve/work/*/hidden.json, which never leave the mint).

    blindscan.py [SINCE_UNIX]   -> one JSON line {"blind": true|false, ...}
"""
import glob, json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
B = os.path.join(HERE, 'build')
since = float(sys.argv[1]) if len(sys.argv) > 1 else 0

allreqs = [r for r in map(json.loads, open(os.path.join(B, 'cosigner-received.jsonl'))) if r['at'] >= since]
# the pre-signed recovery claim is NOT blind by design (it names the coin and its whole value): reported apart
NONBLIND = ('/v1/reserve/recovery',)
reqs = [r for r in allreqs if r['path'] not in NONBLIND]
bodies = [bytes.fromhex(r['body_hex']) for r in reqs]
texts = [b.decode('latin1').lower() for b in bodies]
hid = []
for f in glob.glob(os.path.join(B, '*', 'work', '*', 'hidden.json')):
    if os.path.getmtime(f) >= since:
        hid.append(json.load(open(f)))
needles = {}
for h in hid:
    for k in ('x', 'bal', 'liab', 'melted'):
        v = int(h[k])
        if v == 0: continue
        needles[f'{k}={v}:u64le'] = v.to_bytes(8, 'little').hex()
        needles[f'{k}={v}:u64be'] = v.to_bytes(8, 'big').hex()
        for ctx in (f': {v},', f': {v}}}', f'"{v}"', f':{v},'):
            needles[f'{k}={v}:json{ctx!r}'] = ctx
    needles[f'wstart={h["wstart"]}:json'] = f'"{h["wstart"]}"'
    needles[f'wstart={h["wstart"]}:u64be'] = int(h['wstart']).to_bytes(8, 'big').hex()
    needles[f'dest={h["dest"][:12]}'] = h['dest']
    needles[f'sighash={h["m"][:12]}'] = h['m']
    for v, spk in h['outs']:
        needles[f'output_spk={spk[:12]}'] = spk
        needles[f'output={v}:{spk[:8]}'] = v.to_bytes(8, 'little').hex() + '%02x' % (len(spk) // 2) + spk
hits = {}
for name, n in needles.items():
    n = n.lower()
    for i, (t, b) in enumerate(zip(texts, bodies)):
        if n in t or n in b.hex():
            hits.setdefault(name, []).append(reqs[i]['path'])
# a melt amount may legitimately equal a public value only by accident; report everything
print(json.dumps({'blind': not hits, 'requests_scanned': len(reqs), 'bytes_scanned': sum(map(len, bodies)),
                  'routes': sorted({r['path'].split('?')[0] for r in reqs}), 'hidden_spends_checked': len(hid),
                  'needles': len(needles), 'hits': hits,
                  'non_blind_requests': [r['path'] for r in allreqs if r['path'] in NONBLIND]}))
