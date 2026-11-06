#!/usr/bin/env python3
"""Talk to the co-signer's blind route directly (for the nonce-rule tests).
  rawblind.py commit URL KEY_JSON SERVER EXIT_DELTA EXPIRY STAGE   -> response JSON (or {"error"})
  rawblind.py sign URL SESSION                                     -> response JSON (c = 1, a dummy envelope)"""
import json, os, sys, urllib.request
def post(url, path, body):
    req = urllib.request.Request(url.rstrip('/') + path, data=json.dumps(body).encode(), headers={'content-type': 'application/json'})
    try:
        return json.loads(urllib.request.urlopen(req, timeout=60).read())
    except urllib.error.HTTPError as e:
        return {'http': e.code, **json.loads(e.read() or b'{}')}
a = sys.argv[1:]
if a[0] == 'commit':
    print(json.dumps(post(a[1], '/v1/blind/commit', {'protocol': 'simplicityos-zk/blind/1', 'key': json.load(open(a[2])), 'server': a[3],
          'exit_delta': int(a[4]), 'expiry': int(a[5]), 'stage': a[6], 'com': os.urandom(32).hex()})))
else:
    print(json.dumps(post(a[1], '/v1/blind/sign', {'protocol': 'simplicityos-zk/blind/1', 'session': a[2], 'c': '00' * 31 + '01', 'envelope': '534d504c01'})))
