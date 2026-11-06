#!/usr/bin/env python3
"""Dev check of blindlib + circuit/ark_policy.circom (dev K and A, dev/build): both stages of an arkoor
package, simulated captaind (stock BIP327), the unblinded signature checked with BIP340, and the circuit
input written to dev/<stage>.input.json for witness generation."""
import json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
from blindlib import *                                                 # noqa
from musig import partial_sign, fresh_nonce, KeyAggCtx
from blind import bip340_verify

k, a = [int(x) for x in open(os.path.join(HERE, 'dev', 'keys.txt')).read().split()]
K, A = mul(k, G), mul(a, G)
u = rnd(); U = mul(u, G)
for stage in ('vtxo', 'checkpoint'):
    T = rnd(); P0 = add(K, mul(T, G)); sigma = 0 if even(P0) else 1
    S = P0 if sigma == 0 else neg(P0); x = (k + T) % N if sigma == 0 else (N - (k + T) % N) % N
    assert mul(x, G) == S
    coin = Coin(U, S, A, 12, 300, stage)
    allow = sha(b'employee')
    out_key = coin.kreq if stage == 'vtxo' else allow
    tx = (3).to_bytes(4, 'little') + b'\x01' + os.urandom(36) + b'\x00' + bytes(4) + b'\x02'
    tx += (40000).to_bytes(8, 'little') + b'\x22\x51\x20' + out_key + bytes(8) + b'\x04' + P2A + bytes(4)
    m, parts = sighash_parts(tx, [(40000, coin.spk)])
    pol = {'cap': 50000, 'allow_key': allow.hex(), 'salt': rnd() % R_FIELD}
    C = policy_commitment(pol['cap'], allow, pol['salt'])
    beta, rho = rnd(), rnd() % R_FIELD
    com = commitment(m, beta, rho)
    r1, r2 = rnd(), rnd(); RS1, RS2 = mul(r1, G), mul(r2, G)
    st = user_prepare(coin, RS1, RS2, m, beta, rho, com)
    # captaind: stock BIP327 for [C, A] with the coin's tweak
    ctx = KeyAggCtx([coin.C, A]).xonly_tweak(coin.tweak)
    sec, pub = fresh_nonce(); agg = nonce_agg([st['client_nonce'], pub])
    sA = partial_sign(sec, a, ctx, agg, m)
    c = user_blind(coin, st, pub, sA)
    s = (r1 + blind_noncecoef(RS1, RS2, com) * r2 + c * x) % N
    sC = user_unblind(coin, st, s, u)
    sig = partial_sig_agg([sC, sA], coin.outer, st['agg'], m)
    ok = bip340_verify(coin.Qx, m, sig)
    inp = circuit_input(parts, pol, st, coin, sigma, T)
    view = blind_view(c, st['Rs'], com, coin, sigma)
    json.dump(inp, open(os.path.join(HERE, 'dev', f'{stage}.input.json'), 'w'))
    print(stage, 'sigma', sigma, 'bip340', ok, 'view vh', view['outputs_hash'][:16], 'C', '%064x' % C)
