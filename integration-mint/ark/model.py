#!/usr/bin/env python3
"""Python model of one reserve melt/sweep on Ark (regtest), for the witness tests of circuit/*.circom.

It builds the exact transactions bark builds (shepherd-bark lib/src/arkoor/mod.rs, checkpoint mode,
change_vtxo_split_factor = 1, no dust isolation since minOut >= 330) and runs every blind session with
integration/l2's own code (blindlib: Coin, user_prepare/user_blind/user_unblind), captaind simulated as a stock
BIP327 signer with the DEV keys of integration/l2/dev/keys.txt (the dev circuits pin the dev K and A):

  1  ownership attestation  m = SHA256(prefix || vtxo id || u32le 2 || (u64le amt || policy) x 2), key C
  2  VTXO -> checkpoint     outputs [(x, Kreq), (bal - x, Kreq), P2A]           key KeyAgg(C, A) + VTXO tweak
  3a checkpoint:0 -> arkoor [(x, dest), P2A]                                    key KeyAgg(C, A) + checkpoint tweak
  3b checkpoint:1 -> arkoor [(bal - x, Kres), P2A]   Kres = the reserve's own VTXO key (change policy = C)

Every session's unblinded signature is checked with BIP340 on the real sighash, so the model is the protocol.
Each circuit input comes with `root`: what the co-signer's verifier accepts, i.e. Merkle(outputs_hash of the
view the CO-SIGNER builds from its own record, Cpol). Fields of `view` can be overridden to model the co-signer
holding different values than the wallet claims.

NOT secure code. Regtest only.
"""
import hashlib, hmac, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
ZK = os.path.dirname(os.path.dirname(HERE))
L2 = os.path.join(ZK, 'integration', 'l2')
for p in (L2, os.path.join(ZK, 'level2-blind', 'nested'), os.path.join(ZK, 'level2-blind')):
    if p not in sys.path:
        sys.path.insert(0, p)
import blind, musig, protocol, blindlib                                            # noqa: E402
from blindlib import Coin, OwnCoin, user_prepare, user_blind, user_unblind, P2A, hilo, s4, pt, OWN_PREFIX   # noqa: E402
from blind import G, N, add, mul, neg, xb, sha, tagged, bip340_verify          # noqa: E402
from musig import KeyAggCtx, ser, even, h_int, delayed_sign, tapleaf_hash, nonce_agg, partial_sign, partial_sig_agg  # noqa: E402
from protocol import poseidon, commitment, blind_noncecoef, R_FIELD               # noqa: E402

OWN_MARK2 = hashlib.sha256(b'simplicityos-zk/blind/ownership/v2').digest()
EXIT_DELTA, EXPIRY = 12, 300


class Rng:
    def __init__(self, label):
        self.key, self.i = sha(b'simplicityos-zk ark-reserve/' + label.encode()), 0

    def __call__(self):
        while True:
            self.i += 1
            v = int.from_bytes(hmac.new(self.key, self.i.to_bytes(8, 'big'), 'sha256').digest(), 'big') % N
            if v:
                return v


def seed(label):
    r = Rng(label)
    blind.rnd = musig.rnd = protocol.rnd = blindlib.rnd = r
    return r


def dev_keys():
    k, a = [int(x) for x in open(os.path.join(L2, 'dev', 'keys.txt')).read().split()]
    return k, a


def u64(v): return v.to_bytes(8, 'little')


def txo(v, spk): return u64(v) + bytes([len(spk)]) + spk


def p2tr(xk: bytes): return b'\x51\x20' + xk


def tx_bytes(prevout: bytes, outs):
    """Bark v3, locktime 0, one input with Sequence::ZERO, no witness (txid serialization)."""
    t = (3).to_bytes(4, 'little') + b'\x01' + prevout + b'\x00' + bytes(4) + bytes([len(outs)])
    return t + b''.join(txo(v, s) for v, s in outs) + bytes(4)


def txid(t: bytes) -> bytes: return sha(sha(t))          # internal byte order (as in an outpoint)


def sighash(prevout: bytes, amount: int, spk: bytes, outs):
    msg = (b'\x00\x00' + (3).to_bytes(4, 'little') + bytes(4) + sha(prevout) + sha(u64(amount))
           + sha(bytes([len(spk)]) + spk) + sha(bytes(4)) + sha(b''.join(txo(v, s) for v, s in outs)) + b'\x00' + bytes(4))
    return tagged('TapSighash', msg)


def vtxo_outkey(P, A, exit_delta=EXIT_DELTA) -> bytes:
    """PubkeyVtxoPolicy{P}.taproot(A, exit_delta) output key (blindlib.Coin's 'vtxo' key, for any user key)."""
    ctx = KeyAggCtx([P, A])
    tw = h_int('TapTweak', xb(ctx.Q), tapleaf_hash(delayed_sign(exit_delta, xb(P))))
    return xb(ctx.xonly_tweak(tw).Q)


def merkle_root(vh: bytes, value: int) -> int:
    return int.from_bytes(sha(vh + value.to_bytes(32, 'big')), 'big') & ((1 << 253) - 1)


def view_hash(data: bytes) -> bytes:
    spk = bytes([0x6a, 0x4d]) + len(data).to_bytes(2, 'little') + data
    return sha(sha((0).to_bytes(8, 'big')) + sha(sha(spk)))


def f32(v: int) -> bytes: return v.to_bytes(32, 'big')


DEFAULT_POLICY = {'meltCap': 200_000, 'velCap': 300_000, 'windowLen': 3600, 'minOut': 330}


class Reserve:
    """The reserve: fixed user share u (so change lands on the same C), co-signer key S = sigma(K + T G)."""
    def __init__(self, label='reserve'):
        r = seed('keys/' + label)
        self.k, self.a = dev_keys()
        self.K, self.A = mul(self.k, G), mul(self.a, G)
        self.u = r(); self.U = mul(self.u, G)
        self.T = r()
        P0 = add(self.K, mul(self.T, G))
        self.sigma = 0 if even(P0) else 1
        self.S = P0 if self.sigma == 0 else neg(P0)
        self.xS = (self.k + self.T) % N if self.sigma == 0 else (N - (self.k + self.T) % N) % N
        assert mul(self.xS, G) == self.S
        self.vtxo = Coin(self.U, self.S, self.A, EXIT_DELTA, EXPIRY, 'vtxo')
        self.cp = Coin(self.U, self.S, self.A, EXIT_DELTA, EXPIRY, 'checkpoint')
        self.own = OwnCoin(self.U, self.S)
        self.C = self.vtxo.C
        self.Kreq = self.vtxo.kreq                       # checkpoint output key
        self.Kres = self.vtxo.Qx                         # the reserve's own VTXO output key
        assert vtxo_outkey(self.C, self.A) == self.Kres
        self.vault_key = vtxo_outkey(mul(r(), G), self.A)
        self.pol = dict(DEFAULT_POLICY, vault=self.vault_key, saltP=r() % R_FIELD)

    def Cpol(self, pol=None):
        p = pol or self.pol
        hi, lo = (int(v) for v in hilo(p['vault']))
        return poseidon([p['meltCap'], p['velCap'], p['windowLen'], p['minOut'], hi, lo, p['saltP']])

    def session(self, coin, m: bytes):
        """One honest blind session on `coin` for message m: co-signer (r1, r2; s = r1 + b_S r2 + c x_S),
        stock captaind (BIP327). Returns the session values and checks the final BIP340 signature."""
        r = blind.rnd
        beta, rho = r(), r() % R_FIELD
        com = commitment(m, beta, rho)
        r1, r2 = r(), r()
        RS1, RS2 = mul(r1, G), mul(r2, G)
        st = user_prepare(coin, RS1, RS2, m, beta, rho, com)
        ctx = KeyAggCtx([coin.C, coin.A]).xonly_tweak(coin.tweak)
        sec, pub = musig.fresh_nonce()
        agg = nonce_agg([st['client_nonce'], pub])
        sA = partial_sign(sec, self.a, ctx, agg, m)
        c = user_blind(coin, st, pub, sA)
        s = (r1 + blind_noncecoef(RS1, RS2, com) * r2 + c * self.xS) % N
        sC = user_unblind(coin, st, s, self.u)
        sig = partial_sig_agg([sC, sA], coin.outer, st['agg'], m)
        st['bip340'] = bip340_verify(coin.Qx, m, sig)
        return st

    def sess_input(self, coin, st):
        sgn = 1 if self.sigma == 0 else N - 1
        alpha_c = (st['alpha_star'] + sgn * st['beta'] * self.T) % N
        return {'beta': s4(st['beta']), 'rho': str(st['rho']), 'alpha': s4(alpha_c), 'W': pt(st['W']),
                'nfOdd': '0' if st['nf'] == 1 else '1', 'sA': s4(st['sA']), 'c': s4(st['c']), 'Rs': pt(st['Rs']),
                'Qx': s4(int.from_bytes(coin.Qx, 'big')), 'lamS': s4(coin.lam['S']), 'lamA': s4(coin.lam['A']),
                'sigma': str(self.sigma)}

    def view_head(self, coin, st):
        Rs = st['Rs']
        return (f32(st['c']) + xb(Rs) + f32(Rs[1]) + f32(st['com']) + coin.Qx + f32(coin.lam['S']) + f32(coin.lam['A']))


def melt(label='melt', *, bal=1_000_000, x=100_000, path=0, dest=None, liab=500_000, melted=0, wstart=None,
         now=1_800_000_000, pol=None, outs2=None, outs3a=None, outs3b=None, in_amount3=None, vout3a=0, vout3b=1,
         witness=None, view=None):
    """A whole melt/sweep package. Returns {'own', 'vtxo', 'cp_pay', 'cp_change'}: each {'input', 'root', 'bip340'}.
    outs2/outs3a/outs3b: the transactions actually signed (default: bark's honest ones); `witness` overrides the
    wallet's private values (dict per stage), `view` overrides what the co-signer holds (S_old, Lc, Ac, now, path)."""
    R = Reserve()
    r = seed(label)
    witness, view = witness or {}, view or {}
    pol = dict(R.pol, **(pol or {}))
    dest_key = dest if dest is not None else (pol['vault'] if path == 1 else vtxo_outkey(mul(r(), G), R.A))
    wstart = now - 600 if wstart is None else wstart
    saltS, saltS2, saltL, saltA = (r() % R_FIELD for _ in range(4))
    change = bal - x
    # the wallet's honest new window state
    roll = now >= wstart + pol['windowLen']
    meltedN, wstartN = (x, now) if roll else (melted + x, wstart)
    dh, dl = (int(v) for v in hilo(dest_key))
    vh_, vl_ = (int(v) for v in hilo(pol['vault']))
    S_old = poseidon([melted, wstart, saltS]); S_new = poseidon([meltedN, wstartN, saltS2])
    Lc = poseidon([liab, saltL]); Ac = poseidon([path, x, dh, dl, saltA])
    V = dict(S_old=S_old, S_new=S_new, Lc=Lc, Ac=Ac, now=now, path=path, Cpol=R.Cpol())
    V.update(view)
    out = {}

    # ---- 1: ownership attestation
    vtxo_id = sha(label.encode())[:32] + (0).to_bytes(4, 'little')
    pol_pay = b'\x00' + ser(mul(r(), G))
    pol_chg = b'\x00' + ser(R.C)
    pre = OWN_PREFIX + vtxo_id + (2).to_bytes(4, 'little') + u64(x) + pol_pay + u64(change) + pol_chg
    pre = witness['own_pre'](pre) if 'own_pre' in witness else pre
    m1 = sha(pre)
    beta, rho = r(), r() % R_FIELD
    com = commitment(m1, beta, rho)
    r1, r2 = r(), r(); RS1, RS2 = mul(r1, G), mul(r2, G)
    bS = blind_noncecoef(RS1, RS2, com); Rs = add(RS1, mul(bS, RS2))
    alpha = r()
    Rp = add(add(Rs, mul(alpha, G)), mul(beta, R.S))
    nf = 1 if even(Rp) else N - 1
    e = int.from_bytes(tagged('BIP0340/challenge', xb(Rp), R.own.Qx, m1), 'big') % N
    c = (nf * R.own.lam['S'] * e + beta) % N
    s = (r1 + bS * r2 + c * R.xS) % N
    sC = (nf * (s + alpha) + e * R.own.lam['U'] * R.u) % N
    sgn = 1 if R.sigma == 0 else N - 1
    inp = {'pre': [str(b) for b in pre], 'beta': s4(beta), 'rho': str(rho), 'alpha': s4((alpha + sgn * beta * R.T) % N),
           'nfOdd': '0' if nf == 1 else '1', 'c': s4(c), 'Rs': pt(Rs), 'Cx': s4(int.from_bytes(R.own.Qx, 'big')),
           'lamS': s4(R.own.lam['S']), 'sigma': str(R.sigma)}
    vdata = (f32(c) + xb(Rs) + f32(Rs[1]) + f32(com) + R.own.Qx + f32(R.own.lam['S']) + bytes(32) + OWN_MARK2 + bytes([R.sigma]))
    out['own'] = {'input': inp, 'root': merkle_root(view_hash(vdata), 0),
                  'bip340': bip340_verify(R.own.Qx, m1, xb(Rp) + sC.to_bytes(32, 'big'))}

    # ---- 2: VTXO -> checkpoint
    vtxo_point = sha(b'vtxo/' + label.encode()) + (1).to_bytes(4, 'little')
    honest2 = [(x, p2tr(R.Kreq)), (change, p2tr(R.Kreq)), (0, P2A)]
    o2 = outs2 or honest2
    m2 = sighash(vtxo_point, bal, R.vtxo.spk, o2)
    st = R.session(R.vtxo, m2)
    w2 = {'x': x, 'bal': bal, 'shaPrevouts': hilo(sha(vtxo_point)), 'meltCap': pol['meltCap'], 'velCap': pol['velCap'],
          'windowLen': pol['windowLen'], 'minOut': pol['minOut'], 'vault': [str(vh_), str(vl_)], 'saltP': pol['saltP'],
          'melted': melted, 'wstart': wstart, 'saltS': saltS, 'saltS2': saltS2, 'liab': liab, 'saltL': saltL,
          'path': path, 'dest': [str(dh), str(dl)], 'saltA': saltA, 'now': now}
    w2.update(witness.get('vtxo', {}))
    inp = {k: (v if isinstance(v, list) else str(v)) for k, v in w2.items()}
    inp.update(R.sess_input(R.vtxo, st)); inp['Kreq'] = s4(int.from_bytes(R.Kreq, 'big'))
    inp.update(witness.get('vtxo_sess', {}))
    vdata = (R.view_head(R.vtxo, st) + R.Kreq + f32(V['S_old']) + f32(V['S_new']) + f32(V['Lc']) + f32(V['Ac'])
             + V['now'].to_bytes(8, 'big') + bytes([V['path'], R.sigma]))
    assert len(vdata) == 394
    out['vtxo'] = {'input': inp, 'root': merkle_root(view_hash(vdata), V['Cpol']), 'bip340': st['bip340']}

    # ---- 3a / 3b: checkpoint outputs -> arkoor txs
    cp_txid = txid(tx_bytes(vtxo_point, o2))
    for name, vout, outs, honest in (('cp_pay', vout3a, outs3a, [(x, p2tr(dest_key)), (0, P2A)]),
                                     ('cp_change', vout3b, outs3b, [(change, p2tr(R.Kres)), (0, P2A)])):
        o = outs or honest
        # the real prevout: checkpoint output `vout` of the signed checkpoint tx
        amt = in_amount3 if in_amount3 is not None else o2[vout][0]
        point = cp_txid + vout.to_bytes(4, 'little')
        m3 = sighash(point, amt, R.cp.spk, o)
        st = R.session(R.cp, m3)
        role = 0 if name == 'cp_pay' else 1
        w3 = {'value': o[0][0], 'outKey': hilo(o[0][1][2:]), 'cpTxid': hilo(cp_txid), 'shaSpks': hilo(sha(bytes([34]) + R.cp.spk)),
              'saltA': saltA,
              'meltCap': pol['meltCap'], 'velCap': pol['velCap'], 'windowLen': pol['windowLen'], 'minOut': pol['minOut'],
              'vault': [str(vh_), str(vl_)], 'saltP': pol['saltP'],
              'Kres': s4(int.from_bytes(R.Kres, 'big')), 'Ac': V['Ac'], 'vout': vout, 'path': V['path']}
        w3.update(witness.get(name, {}))
        inp = {k: (v if isinstance(v, list) else str(v)) for k, v in w3.items()}
        inp.update(R.sess_input(R.cp, st))
        vview = view.get(name + '_vout', role)        # the output index the co-signer's session is for
        vdata = (R.view_head(R.cp, st) + R.Kres + f32(V['Ac']) + bytes([vview, V['path'], R.sigma]))
        assert len(vdata) == 291
        out[name] = {'input': inp, 'root': merkle_root(view_hash(vdata), V['Cpol']), 'bip340': st['bip340']}
    out['_'] = {'reserve': R, 'dest': dest_key, 'cp_txid': cp_txid, 'Ac': Ac, 'Lc': Lc, 'S_old': S_old, 'pol': pol}
    return out


if __name__ == '__main__':
    import json
    p = melt()
    for k in ('own', 'vtxo', 'cp_pay', 'cp_change'):
        print(k, 'bip340', p[k]['bip340'], 'root', '%064x' % p[k]['root'])
    os.makedirs(os.path.join(HERE, 'dev'), exist_ok=True)
    for k, f in (('own', 'own_policy2'), ('vtxo', 'vtxo_reserve'), ('cp_pay', 'cp_reserve_pay'), ('cp_change', 'cp_reserve_change')):
        json.dump(p[k]['input'], open(os.path.join(HERE, 'dev', f + '.input.json'), 'w'))
