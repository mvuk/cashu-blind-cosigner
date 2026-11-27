#!/usr/bin/env python3
"""Scan EVERYTHING the co-signer process received (ZK_RECV_LOG: every HTTP request, every route, verbatim)
during a payment for the payment's transaction, sighash, outputs and amount.
  recvscan.py RECV_LOG SINCE_EPOCH RESULT_JSON... [--also NAME=HEX ...]
Each result.json is a blind session's wallet-side record (the hidden tx, m, value, output key, prevout).
Searched, in every request body, as raw bytes and as hex text (lower/upper) and, for the amount, as
decimal JSON number, u64 LE/BE: the unsigned tx, its txid (both byte orders), m, the output key and the
output script, the payment amount."""
import hashlib, json, re, sys
log, since = sys.argv[1], float(sys.argv[2])
results, also = [], {}
for a in sys.argv[3:]:
    if a.startswith('--also'): continue
    if '=' in a and not a.endswith('.json'):
        k, v = a.split('=', 1); also[k] = bytes.fromhex(v)
    else:
        results.append(json.load(open(a)))
reqs = [json.loads(l) for l in open(log) if l.strip()]
reqs = [r for r in reqs if r['at'] >= since]
needles = dict(also)
amounts = set()
for r in results:
    h = r['hidden']; st = r['stage']
    if st == 'ownership':
        pre = bytes.fromhex(h['preimage'])
        needles['ownership:message_m'] = bytes.fromhex(h['m'])
        needles['ownership:attestation_preimage'] = pre
        needles['ownership:outputs_part'] = pre[68:]          # count, amount, destination policy
        needles['ownership:destination_policy'] = pre[80:]
        needles['ownership:vtxo_id'] = pre[32:68]
        needles['ownership:amount_u64le'] = int(h['value']).to_bytes(8, 'little')
        amounts.add(int(h['value']))
        continue
    tx = bytes.fromhex(h['tx_hex'])
    txid = hashlib.sha256(hashlib.sha256(tx).digest()).digest()
    needles[f'{st}:tx'] = tx
    needles[f'{st}:txid'] = txid; needles[f'{st}:txid_rev'] = txid[::-1]
    needles[f'{st}:sighash_m'] = bytes.fromhex(h['m'])
    needles[f'{st}:output_key'] = bytes.fromhex(h['outKey'])
    needles[f'{st}:output_spk'] = b'\x51\x20' + bytes.fromhex(h['outKey'])
    needles[f'{st}:amount_u64le'] = int(h['value']).to_bytes(8, 'little')
    needles[f'{st}:amount_u64be'] = int(h['value']).to_bytes(8, 'big')
    amounts.add(int(h['value']))
hits = []
for r in reqs:
    body = bytes.fromhex(r['body_hex'])
    text = body.decode('utf-8', 'replace')
    for name, n in needles.items():
        for form, hay, needle in (('raw', body, n), ('hex', text.lower().encode(), n.hex().encode())):
            if needle and needle in hay:
                hits.append({'request': r['path'], 'secret': name, 'form': form})
    for a in amounts:
        if re.search(r'(?<![0-9a-fA-F])%d(?![0-9a-fA-F])' % a, text):
            hits.append({'request': r['path'], 'secret': f'amount {a}', 'form': 'decimal'})
print(json.dumps({'requests_scanned': len(reqs), 'routes': sorted({r['path'] for r in reqs}),
                  'bytes_scanned': sum(len(r['body_hex']) // 2 for r in reqs), 'searched': sorted(needles) + [f'amount {a} (decimal)' for a in amounts],
                  'hits': hits, 'blind': not hits}))
