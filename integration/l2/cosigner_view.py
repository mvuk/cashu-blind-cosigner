#!/usr/bin/env python3
"""Co-signer side, public math only: from the coin record and (c, R_S1, R_S2, Com) build the blind view the
engine judges. Run by the overlaid demo-cosigner's blind route (ZK_BLIND_VIEW_HELPER). No secrets in or out.
    cosigner_view.py '{"U","S","A","exit_delta","expiry","stage","c","R_S1","R_S2","com","sigma"}'
    -> {"tx", "outputs_hash", "b_S", "Qx"}"""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from blindlib import Coin, OwnCoin, blind_view, blind_view_own, lift33, blind_noncecoef, add, mul
q = json.loads(sys.argv[1])
U, S, A = (lift33(bytes.fromhex(q[k])) for k in ('U', 'S', 'A'))
coin = OwnCoin(U, S) if q['stage'] == 'ownership' else Coin(U, S, A, int(q['exit_delta']), int(q['expiry']), q['stage'])
R1, R2 = lift33(bytes.fromhex(q['R_S1'])), lift33(bytes.fromhex(q['R_S2']))
com = int(q['com'], 16)
bS = blind_noncecoef(R1, R2, com)
Rs = add(R1, mul(bS, R2))
v = (blind_view_own if q['stage'] == 'ownership' else blind_view)(int(q['c'], 16), Rs, com, coin, int(q['sigma']))
print(json.dumps({'tx': v['tx'], 'outputs_hash': v['outputs_hash'], 'b_S': '%064x' % bS, 'Qx': coin.Qx.hex()}))
