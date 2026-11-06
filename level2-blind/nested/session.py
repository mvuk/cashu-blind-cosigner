#!/usr/bin/env python3
"""One nested level-2 session up to the proof: the co-signer's nonces, a hidden payment spending the Bark coin
(output key Q = tweaked KeyAgg(KeyAgg(U,S),A)), the user's blinding, captaind's stock MuSig2 nonce and partial,
the blinded challenge and the circuit input. Writes build/<name>.{input,leaves,session}.json.

    session.py <name> <app>     app: cashu_melt | payroll | payroll_over

Order (commit-before-nonce): the user's Com goes to the co-signer BEFORE it draws R_S1, R_S2. The co-signer's nonce
secrets stay in its own store (../build/cosigner_state/, ../nonce_store.py), never in the session file, and the
store refuses a second open session for the key: run cosign.py <name> (or `cosign.py <name> --abort`) first.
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
COSIGNER_STATE = os.path.join(os.path.dirname(HERE), 'build', 'cosigner_state')   # the co-signer's own


def s4(v): return [str(x) for x in limbs(v)]
def hilo(b): v = int.from_bytes(b, 'big'); return [str(v >> 128), str(v & (2**128 - 1))]
def pt(p): return [s4(p[0]), s4(p[1])]


def make(name, app, state_dir=COSIGNER_STATE):
    from protocol import poseidon, blind_view_tx
    a = APPS[app]
    co, srv, user = BlindCoSigner(state_dir=state_dir), ArkServer(), User()
    coin = co.coin(user.U, srv.A)
    outs = [(a['pay'], bytes.fromhex('5120') + a['key'])]
    m = bip341_sighash(COIN_VALUE, coin.spk, outs)             # the hidden tx spends the Bark coin
    st = user.commit_statement(m)                              # 1. Com (m, β, ρ) BEFORE any nonce
    RS1, RS2 = co.commit(name, st['com'])                      # 2. co-signer nonces (r1, r2 stay in its store)
    st = user.prepare(coin, RS1, RS2, st)                      # 3. b_S, blinded client nonce
    pub, sA = srv.cosign(coin.C, coin.tweak, st['client_nonce'], m)   # 4. stock captaind: sees m
    c = user.blind(coin, st, pub, sA)                          # 5. blinded challenge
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
    view = blind_view_tx(c, st['Rs'], st['com'], coin)         # the user computes the view the co-signer will build
    os.makedirs(os.path.join(HERE, 'build'), exist_ok=True)
    b = lambda f: os.path.join(HERE, 'build', f)
    json.dump(inp, open(b(f'{name}.input.json'), 'w'))
    json.dump({'sighash': view['outputs_hash'], 'values': [str(C)]}, open(b(f'{name}.leaves.json'), 'w'))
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
               # what captaind saw (for the tests). The co-signer's nonce secrets are NOT here.
               'server_saw': srv.seen[-1]},
              open(b(f'{name}.session.json'), 'w'), indent=1)
    print(f'{name}: app={app} C={C:064x} Q={coin.Qx.hex()} view outputs_hash={view["outputs_hash"]}')


if __name__ == '__main__':
    make(sys.argv[1], sys.argv[2])
