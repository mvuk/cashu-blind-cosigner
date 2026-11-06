#!/usr/bin/env python3
"""blindscan_m2m3.py <run_dir>: scan everything the co-signer process received during an M2/M3 run
(<run_dir>/cosigner-received.jsonl, cut from integration-mint/build/cosigner-received.jsonl) for the
secrets of the run: melt/sweep amounts, destinations (addresses and x-only keys), liabilities, the window
state, reserve balances and the payment transactions (txids, both byte orders).

Each secret is searched in every encoding we could think of: decimal (as a JSON token), 8-byte LE/BE hex,
32-byte BE hex (field element), address string, x-only key hex, txid hex. Prints one JSON object.
"""
import json, os, re, subprocess, sys

run = sys.argv[1]
recv = os.path.join(run, 'cosigner-received.jsonl')
journal = os.path.join(run, 'state', 'processor-journal.jsonl')
facts = {}
for l in open(os.path.join(run, 'facts.jsonl')):
    if l.strip():
        facts.update(json.loads(l))
J = [json.loads(l) for l in open(journal)] if os.path.exists(journal) else []

secrets = {}  # label -> list of strings to search


def num(label, v):
    v = int(v)
    if v <= 0:
        return
    secrets.setdefault(label, set()).update({
        f'"{v}"', f': {v},', f': {v}}}', f':{v},', f':{v}}}', f'[{v},', f', {v}]', f',{v}]',
        v.to_bytes(8, 'little').hex(), v.to_bytes(8, 'big').hex(), '%064x' % v})


def s(label, v):
    if v:
        secrets.setdefault(label, set()).add(str(v).lower())


amounts = set()
for e in J:
    if e.get('event', '').startswith('melt'):
        amounts.add(e['amount'])
        if e.get('dest'):
            s('melt destination', e['dest'])
        for k in ('db_liab', 'liab'):
            if e.get(k) is not None:
                num('liabilities', e[k])
        if e.get('txid'):
            s('payment txid', e['txid']); s('payment txid', bytes.fromhex(e['txid'])[::-1].hex())
for a in amounts | {40000, 50000}:
    num('melt/sweep amount', a)
for b in (400000, 300000, 150000, 110000, 260000):
    num('reserve balance / change', b)
for w in (100000, 250000):
    num('window state (melted in window)', w)
for k in ('bob_address', 'evil_address'):
    s('melt destination', facts.get(k))
# destination x-only keys (bech32m decode via bitcoind)
for addr in [facts.get('bob_address'), facts.get('evil_address')]:
    if not addr:
        continue
    try:
        o = subprocess.run([sys.executable, os.path.join(os.path.dirname(__file__), 'btc.py'), 'spk', addr],
                           capture_output=True, text=True).stdout
        spk = json.loads(o).get('spk', '')
        if spk.startswith('5120'):
            s('destination x-only key', spk[4:])
    except Exception:  # noqa: BLE001
        pass
# txids of the sweep/drain attempts, if any appeared
for k in ('m2_drain', 'm3_sweep'):
    t = facts.get(k)
    if isinstance(t, dict) and t.get('txid'):
        s('payment txid', t['txid'])

RID = open(os.path.join(run, 'reserve.name')).read().strip() if os.path.exists(os.path.join(run, 'reserve.name')) else None


def rid_of(d):
    """The reserve a request is for: the body's "reserve", or ?reserve= on a GET; sessions map back via commit."""
    try:
        b = json.loads(bytes.fromhex(d.get('body_hex', '')) or b'{}')
    except ValueError:
        b = {}
    if 'reserve=' in d.get('path', ''):
        return d['path'].split('reserve=')[1].split('&')[0], b
    return b.get('reserve'), b


raw = [l for l in open(recv)] if os.path.exists(recv) else []
lines, others = [], 0
# every request is scanned; ones that name another reserve (M1 running beside us) are counted, not attributed to us.
# sign/cancel name only a session: they are scanned with ours (stricter, not looser).
for l in raw:
    try:
        d = json.loads(l)
    except ValueError:
        d = {}
    r, _ = rid_of(d)
    if RID and r and r != RID:
        others += 1
        continue
    lines.append(l)
routes, hits = {}, []
for i, l in enumerate(lines):
    try:
        d = json.loads(l)
    except ValueError:
        d = {}
    route = (d.get('path') or d.get('route') or '?').split('?')[0]
    routes[route] = routes.get(route, 0) + 1
    body = d.get('body_hex', '')
    try:
        body = bytes.fromhex(body).decode('utf-8', 'replace')
    except ValueError:
        pass
    low = (str(d.get('path', '')) + ' ' + body).lower()
    for label, needles in secrets.items():
        for n in needles:
            if n.lower() in low:
                hits.append({'line': i, 'route': route, 'secret': label, 'match': n[:80]})
blind_routes = [r for r in routes if 'recovery' not in r and 'register' not in r]
blind_hits = [h for h in hits if 'recovery' not in h['route'] and 'register' not in h['route']]
print(json.dumps({'reserve': RID, 'requests': len(lines), 'other_reserves_requests': others, 'routes': routes, 'secrets_searched': {k: len(v) for k, v in secrets.items()},
                  'hits': hits[:50], 'hits_total': len(hits), 'hits_on_spend_routes': len(blind_hits),
                  'blind': bool(lines) and not blind_hits}, indent=1))
