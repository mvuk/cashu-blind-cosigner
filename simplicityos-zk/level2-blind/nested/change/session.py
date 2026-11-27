#!/usr/bin/env python3
"""One nested level-2 session WITH CHANGE, up to the proof (circuit/nested_change.circom): the hidden tx spends the
Bark coin (output key Q) with two outputs, `pay` to the policy's key and `change` back to the coin's own script
P2TR(Q). Same protocol as ../session.py: commit-before-nonce (Com first), the co-signer's nonce secrets in its own
store (../../build/cosigner_state/, one open session per key), stock captaind, blinded challenge.
Writes build/<name>.{input,leaves,session}.json (the USER's files).

    session.py <name> <spend>     spend: cashu_melt | payroll | payroll_over (pay over the cap: no witness)
"""
import json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
NESTED = os.path.dirname(HERE)
sys.path.insert(0, NESTED)
from protocol import BlindCoSigner, ArkServer, User, limbs, R_FIELD, poseidon, blind_view_tx   # noqa: E402
from blind import sha, bip341_sighash                                                          # noqa: E402

COIN_VALUE = 200_000
COSIGNER_STATE = os.path.join(os.path.dirname(NESTED), 'build', 'cosigner_state')   # the co-signer's own store
SPENDS = {   # policy as ../session.py's APPS (same C); pay + change = COIN_VALUE
    'cashu_melt':   dict(cap=200_000, key=sha(b'lightning-gateway'), pay=150_000, salt=b'cashu salt'),
    'payroll':      dict(cap=50_000,  key=sha(b'employee-7'),        pay=40_000,  salt=b'payroll salt'),
    'payroll_over': dict(cap=50_000,  key=sha(b'employee-7'),        pay=60_000,  salt=b'payroll salt'),
}


def s4(v): return [str(x) for x in limbs(v)]
def hilo(b): v = int.from_bytes(b, 'big'); return [str(v >> 128), str(v & (2**128 - 1))]
def pt(p): return [s4(p[0]), s4(p[1])]


def outputs(a, coin, pay=None, change=None):
    pay = a['pay'] if pay is None else pay
    change = COIN_VALUE - pay if change is None else change
    return [(pay, bytes.fromhex('5120') + a['key']), (change, coin.spk)]


def circuit_input(a, coin, st, c, outs, in_value=COIN_VALUE, salt=None, locktime=0,
                  outpoint=bytes(32) + b'\xff\xff\xff\xff', sequence=0xffffffff):
    salt = int.from_bytes(sha(a['salt']), 'big') % R_FIELD if salt is None else salt
    return {
        'pay': str(outs[0][0]), 'key': hilo(outs[0][1][2:]), 'change': str(outs[1][0]), 'inValue': str(in_value),
        'locktime': str(locktime), 'shaPrevouts': hilo(sha(outpoint)), 'shaSeqs': hilo(sha(sequence.to_bytes(4, 'little'))),
        'cap': str(a['cap']), 'salt': str(salt),
        'beta': s4(st['beta']), 'rho': str(st['rho']), 'alpha': s4(st['alpha_star']), 'W': pt(st['W']),
        'nfOdd': '0' if st['nf'] == 1 else '1', 'sA': s4(st['sA']),
        'c': s4(c), 'Rs': pt(st['Rs']), 'Qx': s4(int.from_bytes(coin.Qx, 'big')),
        'lamS': s4(coin.lam['S']), 'lamA': s4(coin.lam['A']),
    }


def run_session(name, a, outs, co, srv=None, user=None, m=None):
    """The protocol, the co-signer `co` being whatever store it was built with. Returns everything."""
    srv, user = srv or ArkServer(), user or User()
    coin = co.coin(user.U, srv.A)
    m = m or bip341_sighash(COIN_VALUE, coin.spk, outs)          # the hidden tx: spends the coin, pays + change
    st = user.commit_statement(m)                                # 1. Com (m, β, ρ) BEFORE any nonce
    RS1, RS2 = co.commit(name, st['com'])                        # 2. co-signer nonces (r1, r2 stay in its store)
    st = user.prepare(coin, RS1, RS2, st)                        # 3. b_S, blinded client nonce
    pub, sA = srv.cosign(coin.C, coin.tweak, st['client_nonce'], m)   # 4. stock captaind: sees m
    c = user.blind(coin, st, pub, sA)                            # 5. blinded challenge
    return dict(coin=coin, m=m, st=st, c=c, RS=(RS1, RS2), server_nonce=pub, sA=sA, srv=srv, user=user)


def make(name, spend, state_dir=COSIGNER_STATE):
    a = SPENDS[spend]
    co = BlindCoSigner(state_dir=state_dir)
    srv, user = ArkServer(), User()
    coin = co.coin(user.U, srv.A)
    outs = outputs(a, coin)
    r = run_session(name, a, outs, co, srv, user)
    st, c, m = r['st'], r['c'], r['m']
    salt = int.from_bytes(sha(a['salt']), 'big') % R_FIELD
    kh, kl = hilo(a['key'])
    C = poseidon([a['cap'], int(kh), int(kl), salt])
    inp = circuit_input(a, coin, st, c, outs)
    view = blind_view_tx(c, st['Rs'], st['com'], coin)          # the view the co-signer will build itself
    os.makedirs(os.path.join(HERE, 'build'), exist_ok=True)
    b = lambda f: os.path.join(HERE, 'build', f)
    json.dump(inp, open(b(f'{name}.input.json'), 'w'))
    json.dump({'sighash': view['outputs_hash'], 'values': [str(C)]}, open(b(f'{name}.leaves.json'), 'w'))
    j = lambda p: [p[0], p[1]]
    json.dump({'app': spend, 'm': m.hex(), 'outputs': [[o[0], o[1].hex()] for o in outs], 'coin_value': COIN_VALUE,
               'C': '%064x' % C, 'U': j(user.U), 'S': j(co.S), 'A': j(srv.A), 'Qx': coin.Qx.hex(), 'tweak': '%064x' % coin.tweak,
               'c': c, 'com': st['com'], 'R_S1': j(r['RS'][0]), 'R_S2': j(r['RS'][1]),
               'beta': st['beta'], 'rho': st['rho'], 'alpha': st['alpha'], 'alpha_star': st['alpha_star'],
               'u1': st['u1'], 'u2': st['u2'], 'nf': st['nf'], 'e': st['e'], 'R': j(st['R']), 'W': j(st['W']),
               'Rs': j(st['Rs']), 'agg': [j(st['agg'][0]), j(st['agg'][1])], 'sA': r['sA'],
               'client_nonce': [j(st['client_nonce'][0]), j(st['client_nonce'][1])],
               'server_nonce': [j(r['server_nonce'][0]), j(r['server_nonce'][1])],
               'server_saw': srv.seen[-1]},           # the co-signer's nonce secrets are NOT here
              open(b(f'{name}.session.json'), 'w'), indent=1)
    print(f'{name}: spend={spend} pay={outs[0][0]} change={outs[1][0]} C={C:064x} Q={coin.Qx.hex()} view={view["outputs_hash"]}')


if __name__ == '__main__':
    make(sys.argv[1], sys.argv[2])
