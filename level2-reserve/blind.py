#!/usr/bin/env python3
"""Level 2: blind co-signing (the protocol; the ZK proof that c is well formed is level2-blind/circuit).

Blind Schnorr in the Fuchsbauer–Wolf shape (Eurocrypt 2024), producing a standard BIP340 signature:

    co-signer   x, X = xG (even y);  per session: r, R = rG                  → sends R
    user        α, β random;  R' = R + αG + βX  (retry until R' has even y)
                m = BIP341 sighash of the real transaction
                e = H_BIP340(R'x, Xx, m);  c = e + β  (mod n)               → sends c (+ proof)
    co-signer   checks the proof against the blind view, then s = r + c·x     → sends s
    user        s' = s + α;  signature (R'x, s') verifies for X on m

The co-signer sees only R, c and the proof. NOT secure code: dev keys, Python big ints, no constant time.
This is a demonstration of the algebra and of what the co-signer sees; the security argument (ROS,
concurrent sessions) needs the proof of well-formedness and a cryptographer's review
(projects/15-blind-cosigner/DESIGN.md §6).
"""
import hashlib, secrets

P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def add(p1, p2):
    if p1 is None: return p2
    if p2 is None: return p1
    if p1[0] == p2[0] and (p1[1] + p2[1]) % P == 0: return None
    if p1 == p2: lam = 3 * p1[0] * p1[0] * pow(2 * p1[1], -1, P) % P
    else: lam = (p2[1] - p1[1]) * pow(p2[0] - p1[0], -1, P) % P
    x = (lam * lam - p1[0] - p2[0]) % P
    return (x, (lam * (p1[0] - x) - p1[1]) % P)


def mul(k, pt):
    out = None
    k %= N
    while k:
        if k & 1: out = add(out, pt)
        pt = add(pt, pt); k >>= 1
    return out


def neg(pt): return (pt[0], (-pt[1]) % P)
def xb(pt): return pt[0].to_bytes(32, 'big')
def sha(b): return hashlib.sha256(b).digest()


def tagged(tag, *parts):
    t = sha(tag.encode())
    return sha(t + t + b''.join(parts))


def challenge(rx: bytes, xx: bytes, m: bytes) -> int:
    return int.from_bytes(tagged('BIP0340/challenge', rx, xx, m), 'big') % N


def bip340_verify(xx: bytes, m: bytes, sig: bytes) -> bool:
    X = lift_x(int.from_bytes(xx, 'big'))
    rx, s = sig[:32], int.from_bytes(sig[32:], 'big')
    if X is None or s >= N: return False
    e = challenge(rx, xx, m)
    R = add(mul(s, G), neg(mul(e, X)))
    return R is not None and R[1] % 2 == 0 and xb(R) == rx


def lift_x(x):
    if x >= P: return None
    y2 = (pow(x, 3, P) + 7) % P
    y = pow(y2, (P + 1) // 4, P)
    if y * y % P != y2: return None
    return (x, y if y % 2 == 0 else P - y)


def rnd(): return secrets.randbelow(N - 1) + 1


# ---------------------------------------------------------------------------------------------------
# BIP341 key-path sighash (SIGHASH_DEFAULT) of a 1-input transaction (gate_tx.py's shape)
def u32le(v): return v.to_bytes(4, 'little')
def u64le(v): return v.to_bytes(8, 'little')
def ser_spk(s): return bytes([len(s)]) + s


def bip341_sighash(prevout_value: int, prevout_spk: bytes, outputs, version=2, lock_time=0,
                   outpoint=bytes(32) + b'\xff\xff\xff\xff', sequence=0xffffffff) -> bytes:
    sha_prevouts = sha(outpoint)
    sha_amounts = sha(u64le(prevout_value))
    sha_spks = sha(ser_spk(prevout_spk))
    sha_seqs = sha(u32le(sequence))
    sha_outputs = sha(b''.join(u64le(v) + ser_spk(s) for v, s in outputs))
    msg = (b'\x00' + b'\x00' + u32le(version) + u32le(lock_time) + sha_prevouts + sha_amounts + sha_spks
           + sha_seqs + sha_outputs + b'\x00' + u32le(0))   # spend_type 0 (key path, no annex), input 0
    return tagged('TapSighash', msg)


# ---------------------------------------------------------------------------------------------------
class CoSigner:
    """Holds x. Sees R (its own), c and the proof; never the transaction, m, R' or the signature."""
    def __init__(self, secret: int):
        self.x = secret
        X = mul(secret, G)
        if X[1] % 2: self.x = N - secret; X = neg(X)
        self.X = X
        self.sessions = {}
        self.seen = []          # everything this co-signer received or sent, for the blindness tests

    def commit(self, sid):
        r = rnd()
        R = mul(r, G)
        self.sessions[sid] = r
        self.seen.append(('sent', sid, 'R', xb(R) + R[1].to_bytes(32, 'big')))
        return R

    def sign(self, sid, c: int, approve) -> int:
        """approve(c) is the engine's verdict on the proof (the Groth16 verifier, against the blind view)."""
        self.seen.append(('received', sid, 'c', c.to_bytes(32, 'big')))
        r = self.sessions.pop(sid)          # one signature per nonce, ever
        if not approve(c):
            raise PermissionError('proof refused: no signature')
        s = (r + c * self.x) % N
        self.seen.append(('sent', sid, 's', s.to_bytes(32, 'big')))
        return s


class User:
    def __init__(self, X):
        self.X = X

    def blind(self, R, m: bytes):
        while True:
            a, b = rnd(), rnd()
            Rp = add(add(R, mul(a, G)), mul(b, self.X))
            if Rp is not None and Rp[1] % 2 == 0:
                break
        e = challenge(xb(Rp), xb(self.X), m)
        c = (e + b) % N
        return c, dict(alpha=a, beta=b, Rp=Rp, e=e, m=m)

    def unblind(self, s: int, st) -> bytes:
        return xb(st['Rp']) + ((s + st['alpha']) % N).to_bytes(32, 'big')


def blind_view_tx(c: int, R) -> dict:
    """What the OS core hands the engine instead of the real transaction: one output of 0 sat,
    OP_RETURN OP_PUSHDATA1 96 <c><Rx><Ry> (the layout the level-2 circuit hashes).
    The verifier's outputs_hash binding then ties the proof to this session's c and R."""
    import sys, os
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'stage0-gate'))
    from gate_tx import outputs_hash, tx_bytes
    spk = bytes([0x6a, 0x4c, 0x60]) + c.to_bytes(32, 'big') + xb(R) + R[1].to_bytes(32, 'big')
    outs = [(0, spk)]
    return {'tx': tx_bytes(outs).hex(), 'outputs': [[0, spk.hex()]], 'outputs_hash': outputs_hash(outs).hex()}


def linkable(cosigner: CoSigner, sessions, signatures, m_list) -> bool:
    """The co-signer's best attempt to match its sessions (R, c, s) to final signatures (R'x, s', m).
    For blind Schnorr every pairing is consistent: α = s' − s, β = c − e, and R + αG + βX = R'.
    Returns True if some pairing is INconsistent (i.e. the co-signer could tell them apart)."""
    for (R, c, s) in sessions:
        for sig, m in zip(signatures, m_list):
            rx, sp = sig[:32], int.from_bytes(sig[32:], 'big')
            e = challenge(rx, xb(cosigner.X), m)
            a, b = (sp - s) % N, (c - e) % N
            Rp = add(add(R, mul(a, G)), mul(b, cosigner.X))
            if Rp is None or xb(Rp) != rx:
                return True
    return False
