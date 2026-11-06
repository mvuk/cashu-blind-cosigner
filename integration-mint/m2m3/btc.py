#!/usr/bin/env python3
"""m2m3/btc.py: M1's regtest bitcoind (127.0.0.1:19800, demos/demos). newaddress | balance <addr> (sats, scantxoutset)."""
import base64, json, sys, urllib.request, urllib.error


def rpc(method, *params, wallet=None):
    url = 'http://127.0.0.1:19800/' + (f'wallet/{wallet}' if wallet else '')
    req = urllib.request.Request(url, data=json.dumps({'jsonrpc': '1.0', 'id': 'm2m3', 'method': method, 'params': list(params)}).encode(),
                                 headers={'content-type': 'application/json', 'authorization': 'Basic ' + base64.b64encode(b'demos:demos').decode()})
    try:
        r = json.loads(urllib.request.urlopen(req, timeout=120).read())
    except urllib.error.HTTPError as e:
        r = json.loads(e.read())
    if r.get('error'):
        raise SystemExit(json.dumps({'error': r['error']}))
    return r['result']


if sys.argv[1] == 'newaddress':
    print(json.dumps({'address': rpc('getnewaddress', 'm2m3', 'bech32m', wallet='miner')}))
elif sys.argv[1] == 'balance':
    r = rpc('scantxoutset', 'start', [f'addr({sys.argv[2]})'])
    print(json.dumps({'balance_sat': round(r['total_amount'] * 1e8)}))
elif sys.argv[1] == 'spk':
    print(json.dumps({'spk': rpc('validateaddress', sys.argv[2]).get('scriptPubKey', '')}))
elif sys.argv[1] == 'utxos':
    r = rpc('scantxoutset', 'start', [f'addr({sys.argv[2]})'])
    print(json.dumps({'values': sorted(round(u['amount'] * 1e8) for u in r['unspents'])}))
elif sys.argv[1] == 'outvalue':   # the on-chain value of an unspent outpoint (0 if spent or unknown)
    if ':' not in sys.argv[2]:
        print(json.dumps({'value_sat': 0})); raise SystemExit
    t, v = sys.argv[2].split(':')
    o = rpc('gettxout', t, int(v))
    print(json.dumps({'value_sat': round(o['value'] * 1e8) if o else 0}))
elif sys.argv[1] == 'stray':   # unspent coins of <sats> at <addr> that no reserve under integration-mint/build/ holds
    import glob, os
    held = set()
    for f in glob.glob(os.path.expanduser('~/simplicityos-zk/integration-mint/build/*/reserve.json')):
        try:
            held.add(json.load(open(f)).get('outpoint'))
        except Exception:
            pass
    r = rpc('scantxoutset', 'start', [f'addr({sys.argv[2]})'])
    print(json.dumps({'stray': [f"{u['txid']}:{u['vout']}" for u in r['unspents']
                                if round(u['amount'] * 1e8) == int(sys.argv[3]) and f"{u['txid']}:{u['vout']}" not in held]}))
