#!/usr/bin/env python3
"""One nested level-2 session up to the proof: the co-signer's nonces, a hidden payment spending the Bark coin
(output key Q = tweaked KeyAgg(KeyAgg(U,S),A)), the user's blinding, captaind's stock MuSig2 nonce and partial,
the blinded challenge and the circuit input. Writes build/<name>.{input,leaves,session}.json.

    session.py <name> <app>     app: cashu_melt | payroll | payroll_over
"""
import json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from protocol import *                                            # noqa: F401,F403
from protocol import BlindCoSigner, ArkServer, User, limbs, R_FIELD, ser
from blind import sha, bip341_sighash, mul, G, N, xb

APPS = {
    'cashu_melt':   dict(cap=200_000, key=sha(b'lightning-gateway'), pay=150_000, salt=b'cashu salt'),
    'payroll':      dict(cap=50_000,  key=sha(b'employee-7'),        pay=40_000,  salt=b'payroll salt'),
    'payroll_over': dict(cap=50_000,  key=sha(b'employee-7'),        pay=60_000,  salt=b'payroll salt'),
}
COIN_VALUE = 200_000


def s4(v): return [str(x) for x in limbs(v)]
def hilo(b): v = int.from_bytes(b, 'big'); return [str(v >> 128), str(v & (2**128 - 1))]
def pt(p): return [s4(p[0]), s4(p[1])]


def make(name, app):
    from protocol import poseidon
    a = APPS[app]
    co, srv, user = BlindCoSigner(), ArkServer(), User()
    coin = co.coin(user.U, srv.A)
    outs = [(a['pay'], bytes.fromhex('5120') + a['key'])]
    m = bip341_sighash(COIN_VALUE, coin.spk, outs)             # the hidden tx spends the Bark coin
    RS1, RS2 = co.commit(name)                                 # 1. co-signer nonces (it keeps r1, r2)
    st = user.prepare(coin, RS1, RS2, m)                       # 2. Com, b_S, blinded client nonce
    pub, sA = srv.cosign(coin.C, coin.tweak, st['client_nonce'], m)   # 3. stock captaind: sees m
    c = user.blind(coin, st, pub, sA)                          # 4. blinded challenge
    salt = int.from_bytes(sha(a['salt']), 'big') % R_FIELD
    kh, kl = hilo(a['key'])
    C = poseidon([a['cap'], int(kh), int(kl), salt])
    outpoint = bytes(32) + b'\xff\xff\xff\xff'
    inp = {
        'value': str(a['pay']), 'key': [kh, kl], 'locktime': '0',
        'shaPrevouts': hilo(sha(outpoint)), 'shaAmounts': hilo(sha(COIN_VALUE.to_bytes(8, 'little'))),
        'shaSpks': hilo(sha(bytes([len(coin.spk)]) + coin.spk)), 'shaSeqs': hilo(sha((0xffffffff).to_bytes(4, 'little'))),
        'cap': str(a['cap']), 'salt': str(salt),
        'beta': s4(st['beta']), 'rho': str(st['rho']), 'alpha': s4(st['alpha_star']), 'W': pt(st['W']),
        'nfOdd': '0' if st['nf'] == 1 else '1', 'sA': s4(sA),
        'c': s4(c), 'Rs': pt(st['Rs']), 'Qx': s4(int.from_bytes(coin.Qx, 'big')),
        'lamS': s4(coin.lam['S']), 'lamA': s4(coin.lam['A']),
    }
    view = co.view(name, c, st['com'], coin)[0]
    os.makedirs(os.path.join(HERE, 'build'), exist_ok=True)
    b = lambda f: os.path.join(HERE, 'build', f)
    json.dump(inp, open(b(f'{name}.input.json'), 'w'))
    json.dump({'sighash': view['outputs_hash'], 'values': [str(C)]}, open(b(f'{name}.leaves.json'), 'w'))
    r1, r2 = co.sessions[name][:2]
    j = lambda p: [p[0], p[1]]
    json.dump({'app': app, 'm': m.hex(), 'outputs': [[o[0], o[1].hex()] for o in outs], 'C': '%064x' % C,
               # the coin (public)
               'U': j(user.U), 'S': j(co.S), 'A': j(srv.A), 'Qx': coin.Qx.hex(), 'tweak': '%064x' % coin.tweak,
               # what the co-signer gets at sign time
               'c': c, 'com': st['com'], 'R_S1': j(RS1), 'R_S2': j(RS2),
               # the user's private state
               'beta': st['beta'], 'rho': st['rho'], 'alpha': st['alpha'], 'alpha_star': st['alpha_star'],
               'u1': st['u1'], 'u2': st['u2'], 'nf': st['nf'], 'e': st['e'], 'R': j(st['R']), 'W': j(st['W']),
               'Rs': j(st['Rs']), 'agg': [j(st['agg'][0]), j(st['agg'][1])], 'sA': sA,
               'client_nonce': [j(st['client_nonce'][0]), j(st['client_nonce'][1])],
               'server_nonce': [j(pub[0]), j(pub[1])],
               # demo plumbing: the co-signer's nonce secrets, and what captaind saw
               'cosigner_r': [r1, r2], 'server_saw': srv.seen[-1]},
              open(b(f'{name}.session.json'), 'w'), indent=1)
    print(f'{name}: app={app} C={C:064x} Q={coin.Qx.hex()} view outputs_hash={view["outputs_hash"]}')


if __name__ == '__main__':
    make(sys.argv[1], sys.argv[2])
