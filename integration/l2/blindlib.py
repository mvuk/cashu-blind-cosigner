#!/usr/bin/env python3
"""Level 2 on a real Bark stack: the shared math (public), for the wallet helper and the co-signer helper.

Built on level2-blind/nested (musig.py, protocol.py): BIP327 with shepherd's nesting KeyAgg(KeyAgg(U,S),A),
Bark's taproot tweaks, the blind nonce coefficient and the commitment Com. What this adds for real Bark
arkoor packages (captaind unchanged, so checkpoints are mandatory):

  stage 'vtxo'        the VTXO -> checkpoint tx. Coin key: PubkeyVtxoPolicy{C}.taproot(A, exit_delta)
                      (leaf delayed_sign(exit_delta, x(C))). The hidden tx must pay Kreq = x(checkpoint key).
  stage 'checkpoint'  the checkpoint output -> arkoor tx. Coin key: CheckpointVtxoPolicy{C}.taproot(A, expiry)
                      (leaf timelock_sign(expiry, x(A))). The hidden tx must pay the policy's allowed key.
  The co-signer's key for the program: S = sigma*(K + T*G) (keys.py); the circuit pins K.

NOT secure code (Python big ints, no constant time). Regtest only.
"""
import hashlib, json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
ZK = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ZK, 'level2-blind', 'nested'))
sys.path.insert(0, os.path.join(ZK, 'level2-blind'))
sys.path.insert(0, HERE)
from musig import KeyAggCtx, ser, even, h_int, delayed_sign, tapleaf_hash, push_int, nonce_agg, session_values, \
    partial_verify, partial_sig_agg                                              # noqa: E402
from protocol import poseidon, commitment, blind_noncecoef, limbs, R_FIELD       # noqa: E402
from blind import P, N, G, add, mul, neg, xb, sha, tagged, rnd                    # noqa: E402

P2A = bytes.fromhex('51024e73')


def lift33(b: bytes):
    x = int.from_bytes(b[1:], 'big'); y = pow((pow(x, 3, P) + 7) % P, (P + 1) // 4, P)
    if y % 2 != b[0] - 2:
        y = P - y
    return (x, y)


def timelock_sign(height: int, xonly: bytes) -> bytes:
    """bark scripts::timelock_sign: <height> OP_CLTV OP_DROP <pk> OP_CHECKSIG"""
    return push_int(height) + bytes([0xb1, 0x75, 0x20]) + xonly + bytes([0xac])


class Coin:
    """One signing key of a blind program coin (public): output key Q and the member factors."""
    def __init__(self, U, S, A, exit_delta: int, expiry: int, stage: str):
        assert stage in ('vtxo', 'checkpoint')
        self.U, self.S, self.A, self.stage, self.exit_delta, self.expiry = U, S, A, stage, exit_delta, expiry
        self.inner = KeyAggCtx([U, S])
        self.C = self.inner.Q
        self.outer = KeyAggCtx([self.C, A])
        self.internal = self.outer.Q
        self.leaf = delayed_sign(exit_delta, xb(self.C)) if stage == 'vtxo' else timelock_sign(expiry, xb(A))
        self.tweak = h_int('TapTweak', xb(self.internal), tapleaf_hash(self.leaf))
        self.outer.xonly_tweak(self.tweak)
        self.Q = self.outer.Q
        self.Qx = xb(self.Q)
        self.spk = b'\x51\x20' + self.Qx
        aC = self.outer.a(self.C)
        g = 1 if even(self.Q) else N - 1
        gg = g * self.outer.gacc % N
        self.lam = {'U': gg * self.inner.a(U) * aC % N, 'S': gg * self.inner.a(S) * aC % N, 'A': gg * self.outer.a(A) % N}
        # stage 1 must pay the checkpoint key; stage 2 the policy's key (Kreq = 0)
        self.kreq = Coin(U, S, A, exit_delta, expiry, 'checkpoint').Qx if stage == 'vtxo' else bytes(32)


def blind_view(c: int, Rs, com: int, coin: Coin, sigma: int) -> dict:
    """The OS core's synthetic transaction: one 0-sat output,
    OP_RETURN OP_PUSHDATA2 257 <c><R_S*x><R_S*y><Com><Qx><lamS><lamA><Kreq><sigma>."""
    data = (c.to_bytes(32, 'big') + xb(Rs) + Rs[1].to_bytes(32, 'big') + com.to_bytes(32, 'big') + coin.Qx
            + coin.lam['S'].to_bytes(32, 'big') + coin.lam['A'].to_bytes(32, 'big') + coin.kreq + bytes([sigma]))
    spk = bytes([0x6a, 0x4d]) + len(data).to_bytes(2, 'little') + data
    outs = [(0, spk)]
    vh = sha(sha(b''.join(v.to_bytes(8, 'big') for v, _ in outs)) + sha(b''.join(sha(s) for _, s in outs)))
    t = (2).to_bytes(4, 'little') + b'\x01' + bytes(32) + (0xffffffff).to_bytes(4, 'little') + b'\x00' + (0).to_bytes(4, 'little')
    t += b'\x01' + (0).to_bytes(8, 'little') + b'\xfd' + len(spk).to_bytes(2, 'little') + spk + (0).to_bytes(4, 'little')
    return {'tx': t.hex(), 'outputs': [[0, spk.hex()]], 'outputs_hash': vh.hex()}


# ---------------------------------------------------------------------------------------------------
# the hidden transaction (wallet side only)
def parse_tx(tx: bytes):
    i = 4
    seg = tx[4] == 0 and tx[5] == 1
    if seg:
        i += 2
    def vi():
        nonlocal i
        n = tx[i]; i += 1
        if n < 0xfd: return n
        k = {0xfd: 2, 0xfe: 4, 0xff: 8}[n]; v = int.from_bytes(tx[i:i + k], 'little'); i += k; return v
    ins = []
    for _ in range(vi()):
        prev = tx[i:i + 36]; i += 36; l = vi(); i += l; seq = tx[i:i + 4]; i += 4
        ins.append((prev, seq))
    outs = []
    for _ in range(vi()):
        v = int.from_bytes(tx[i:i + 8], 'little'); i += 8; l = vi(); outs.append((v, tx[i:i + l])); i += l
    lock = int.from_bytes(tx[-4:], 'little')
    return int.from_bytes(tx[:4], 'little'), ins, outs, lock


def sighash_parts(tx: bytes, prevouts):
    """BIP341 key-path SIGHASH_DEFAULT of input 0, and the parts the circuit takes."""
    version, ins, outs, lock = parse_tx(tx)
    assert len(ins) == 1 and len(prevouts) == 1, 'one-input transactions only'
    assert version == 3, f'Bark txs are version 3, got {version}'
    assert len(outs) == 2 and outs[1] == (0, P2A) and len(outs[0][1]) == 34 and outs[0][1][:2] == b'\x51\x20', \
        'the circuit proves Bark (payment to P2TR, P2A anchor) transactions'
    sp = sha(ins[0][0]); sa = sha(prevouts[0][0].to_bytes(8, 'little'))
    ss = sha(bytes([len(prevouts[0][1])]) + prevouts[0][1]); sq = sha(ins[0][1])
    so = sha(b''.join(v.to_bytes(8, 'little') + bytes([len(s)]) + s for v, s in outs))
    msg = (b'\x00\x00' + version.to_bytes(4, 'little') + lock.to_bytes(4, 'little') + sp + sa + ss + sq + so
           + b'\x00' + (0).to_bytes(4, 'little'))
    m = tagged('TapSighash', msg)
    return m, {'value': outs[0][0], 'outKey': outs[0][1][2:], 'locktime': lock, 'sp': sp, 'sa': sa, 'ss': ss, 'sq': sq}


def hilo(b: bytes):
    v = int.from_bytes(b, 'big'); return [str(v >> 128), str(v & (2**128 - 1))]


def s4(v): return [str(x) for x in limbs(v)]


def pt(p): return [s4(p[0]), s4(p[1])]


def policy_commitment(cap: int, allow_key: bytes, salt: int) -> int:
    hi, lo = hilo(allow_key)
    return poseidon([cap, int(hi), int(lo), salt])


def circuit_input(parts, pol, st, coin: Coin, sigma: int, T: int) -> dict:
    """alpha for the circuit = alpha* + sigma'*beta*T  (S = sigma'(K + T G); the circuit has beta*K)."""
    sgn = 1 if sigma == 0 else N - 1
    alpha_c = (st['alpha_star'] + sgn * st['beta'] * T) % N
    return {
        'value': str(parts['value']), 'outKey': hilo(parts['outKey']), 'allowKey': hilo(bytes.fromhex(pol['allow_key'])),
        'locktime': str(parts['locktime']),
        'shaPrevouts': hilo(parts['sp']), 'shaAmounts': hilo(parts['sa']), 'shaSpks': hilo(parts['ss']), 'shaSeqs': hilo(parts['sq']),
        'cap': str(pol['cap']), 'salt': str(pol['salt']),
        'beta': s4(st['beta']), 'rho': str(st['rho']), 'alpha': s4(alpha_c), 'W': pt(st['W']),
        'nfOdd': '0' if st['nf'] == 1 else '1', 'sA': s4(st['sA']),
        'c': s4(st['c']), 'Rs': pt(st['Rs']), 'Qx': s4(int.from_bytes(coin.Qx, 'big')),
        'lamS': s4(coin.lam['S']), 'lamA': s4(coin.lam['A']), 'Kreq': s4(int.from_bytes(coin.kreq, 'big')), 'sigma': str(sigma),
    }


# ---------------------------------------------------------------------------------------------------
# the user's side of one blind session (protocol.User, generalised to the Coin above)
def user_prepare(coin: Coin, RS1, RS2, m: bytes, beta: int, rho: int, com: int):
    st = {'m': m, 'beta': beta, 'rho': rho, 'alpha': rnd(), 'com': com}
    st['bS'] = blind_noncecoef(RS1, RS2, com)
    st['Rs'] = add(RS1, mul(st['bS'], RS2))
    u1, u2 = rnd(), rnd()
    st['u1'], st['u2'] = u1, u2
    U1, U2 = mul(u1, G), mul(u2, G)
    cl1 = add(add(U1, st['Rs']), add(mul(st['alpha'], G), mul(beta, coin.S)))
    st['client_nonce'] = (cl1, U2)
    return st


def user_blind(coin: Coin, st, server_nonce, sA: int) -> int:
    m = st['m']
    agg = nonce_agg([st['client_nonce'], server_nonce])
    b, R, e = session_values(agg, coin.outer, m)
    if not partial_verify(sA, server_nonce, coin.A, coin.outer, agg, m):
        raise ValueError("captaind's partial does not verify")
    nf = 1 if even(R) else N - 1
    W = add(server_nonce[0], mul(b, server_nonce[1]))
    alpha_star = (st['alpha'] + st['u1'] + b * st['u2']) % N
    assert R == add(add(add(st['Rs'], mul(alpha_star, G)), mul(st['beta'], coin.S)), W)
    c = (nf * coin.lam['S'] * e + st['beta']) % N
    st.update(agg=agg, b=b, R=R, e=e, nf=nf, W=W, alpha_star=alpha_star, c=c, sA=sA)
    return c


def user_unblind(coin: Coin, st, s: int, u: int) -> int:
    """s_C: C's ordinary BIP327 partial (the member partials of U and S combined)."""
    return (st['nf'] * (s + st['alpha_star']) + st['e'] * coin.lam['U'] * u) % N


# ---------------------------------------------------------------------------------------------------
# the ownership attestation (Bark's ArkoorCosignAttestation, signed by C = KeyAgg(U, S) alone)
OWN_PREFIX = b'arkoor cosign attestation       '
OWN_MARK = hashlib.sha256(b'simplicityos-zk/blind/ownership/v1').digest()


class OwnCoin:
    """C = KeyAgg(U, S), no server, no tweak: BIP340 under x(C)."""
    def __init__(self, U, S):
        self.U, self.S = U, S
        self.ctx = KeyAggCtx([U, S])
        self.C = self.ctx.Q
        self.Qx = xb(self.C)
        self.lam = {'U': self.ctx.factor(U), 'S': self.ctx.factor(S)}
        self.stage = 'ownership'


def blind_view_own(c: int, Rs, com: int, coin: OwnCoin, sigma: int) -> dict:
    data = (c.to_bytes(32, 'big') + xb(Rs) + Rs[1].to_bytes(32, 'big') + com.to_bytes(32, 'big') + coin.Qx
            + coin.lam['S'].to_bytes(32, 'big') + bytes(32) + OWN_MARK + bytes([sigma]))
    spk = bytes([0x6a, 0x4d]) + len(data).to_bytes(2, 'little') + data
    vh = sha(sha((0).to_bytes(8, 'big')) + sha(sha(spk)))
    t = (2).to_bytes(4, 'little') + b'\x01' + bytes(32) + (0xffffffff).to_bytes(4, 'little') + b'\x00' + (0).to_bytes(4, 'little')
    t += b'\x01' + (0).to_bytes(8, 'little') + b'\xfd' + len(spk).to_bytes(2, 'little') + spk + (0).to_bytes(4, 'little')
    return {'tx': t.hex(), 'outputs': [[0, spk.hex()]], 'outputs_hash': vh.hex()}


def own_circuit_input(pre: bytes, st, coin: OwnCoin, sigma: int, T: int) -> dict:
    sgn = 1 if sigma == 0 else N - 1
    alpha_c = (st['alpha'] + sgn * st['beta'] * T) % N
    return {'pre': [str(b) for b in pre], 'beta': s4(st['beta']), 'rho': str(st['rho']), 'alpha': s4(alpha_c),
            'nfOdd': '0' if st['nf'] == 1 else '1', 'c': s4(st['c']), 'Rs': pt(st['Rs']),
            'Cx': s4(int.from_bytes(coin.Qx, 'big')), 'lamS': s4(coin.lam['S']), 'sigma': str(sigma)}
