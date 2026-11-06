#!/usr/bin/env python3
"""BIP327 MuSig2 with shepherd's nesting, KeyAgg(KeyAgg(U, S), A), and Bark's VTXO taproot tweak.

Mirrors ~/asia-talks/repos/shepherd/interfaces/ark-cosign/src/nested.rs (read, not linked):
  - keys are sorted by their full 33-byte compressed encoding at each level (BIP327 KeyAgg, `checked_key_agg`);
  - the inner aggregate C is NOT x-only normalised before it enters the outer KeyAgg(C, A);
  - an optional x-only tweak belongs to the root only (BIP327 ApplyTweak, is_xonly), applied once;
  - a member's key factor is  a_member * a_C  (inner coefficient times the outer coefficient of C), negated iff
    (output key odd) XOR (tweak and internal key odd)  — i.e. BIP327's g * gacc.
And Bark (~/asia-talks/repos/bark/lib/src/vtxo/policy/mod.rs, PubkeyVtxoPolicy::taproot):
  internal key = x-only(KeyAgg(C, A)), one leaf `delayed_sign(exit_delta, x-only(C))`
  = <exit_delta> OP_CSV OP_DROP <C> OP_CHECKSIG, tweak = TapTweak(internal ‖ leaf hash).

NOT secure code: Python big ints, no constant time. Dev keys only.
"""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
from blind import P, N, G, add, mul, neg, xb, sha, tagged, rnd   # noqa: E402  (level-2 secp helpers)


def ser(pt) -> bytes:
    return bytes([2 + (pt[1] & 1)]) + pt[0].to_bytes(32, 'big')


def even(pt) -> bool:
    return pt[1] % 2 == 0


def h_int(tag, *parts) -> int:
    return int.from_bytes(tagged(tag, *parts), 'big') % N


# ---------------------------------------------------------------------------------------------------
# BIP327 KeyAgg and tweaking
def key_coefficients(keys):
    """BIP327 coefficients for `keys`, in the given order (shepherd `key_coefficients`)."""
    srt = sorted(ser(k) for k in keys)
    L = tagged('KeyAgg list', *srt)
    second = next((s for s in srt if s != srt[0]), None)
    return [1 if ser(k) == second else h_int('KeyAgg coefficient', L, ser(k)) for k in keys]


def key_agg(keys):
    if len({ser(k) for k in keys}) != len(keys):
        raise ValueError('duplicate participant')        # shepherd: DuplicateParticipant
    coef = key_coefficients(keys)
    Q = None
    for k, a in zip(keys, coef):
        Q = add(Q, mul(a, k))
    if Q is None:
        raise ValueError('cancellation')
    return Q, coef


class KeyAggCtx:
    """BIP327 KeyAgg Context (Q, gacc, tacc) over sorted keys, with x-only tweaks."""
    def __init__(self, keys):
        self.keys = sorted(keys, key=ser)
        self.Q, coef = key_agg(self.keys)
        self.coef = {ser(k): a for k, a in zip(self.keys, coef)}
        self.gacc, self.tacc = 1, 0

    def xonly_tweak(self, t: int):
        if t >= N:
            raise ValueError('invalid tweak')
        g = 1 if even(self.Q) else N - 1
        self.Q = add(mul(g, self.Q), mul(t, G))
        self.gacc = g * self.gacc % N
        self.tacc = (t + g * self.tacc) % N
        return self

    def a(self, pk):
        return self.coef[ser(pk)]

    def factor(self, pk):
        """g * gacc * a_pk: what multiplies e * sk in this signer's BIP327 partial."""
        g = 1 if even(self.Q) else N - 1
        return g * self.gacc * self.a(pk) % N


# ---------------------------------------------------------------------------------------------------
# Bark's VTXO taproot (PubkeyVtxoPolicy) and shepherd's nested key context
def script_num(v: int) -> bytes:
    out = bytearray()
    while v:
        out.append(v & 0xff); v >>= 8
    if out and out[-1] & 0x80:
        out.append(0)
    return bytes(out)


def push_int(v: int) -> bytes:
    if 1 <= v <= 16:
        return bytes([0x50 + v])
    b = script_num(v)
    return bytes([len(b)]) + b


def delayed_sign(exit_delta: int, xonly: bytes) -> bytes:
    """bark lib/src/lib.rs scripts::delayed_sign: <delta> OP_CSV OP_DROP <pk> OP_CHECKSIG"""
    return push_int(exit_delta) + bytes([0xb2, 0x75, 0x20]) + xonly + bytes([0xac])


def tapleaf_hash(script: bytes) -> bytes:
    assert len(script) < 0xfd
    return tagged('TapLeaf', bytes([0xc0, len(script)]) + script)


class NestedKey:
    """The coin: output key of KeyAgg(KeyAgg(U, S), A) + Bark's taproot tweak, and each member's factor
    (shepherd KeyContext). Everything here is public: the co-signer computes the same object from its coin
    record (U from the ProgramKey request, its own S, the server key A, the exit delta)."""
    def __init__(self, U, S, A, exit_delta=144):
        self.U, self.S, self.A, self.exit_delta = U, S, A, exit_delta
        self.inner = KeyAggCtx([U, S])
        self.C = self.inner.Q                                    # full point, no x-only normalisation
        if ser(self.C) == ser(A):
            raise ValueError('server equals the inner aggregate')
        self.outer = KeyAggCtx([self.C, A])
        self.internal = self.outer.Q
        self.leaf = delayed_sign(exit_delta, xb(self.C))
        self.merkle_root = tapleaf_hash(self.leaf)
        self.tweak = h_int('TapTweak', xb(self.internal), self.merkle_root)
        self.outer.xonly_tweak(self.tweak)
        self.Q = self.outer.Q                                    # output key; signatures verify on x(Q)
        self.Qx = xb(self.Q)
        self.spk = bytes([0x51, 0x20]) + self.Qx
        aC = self.outer.a(self.C)
        g = 1 if even(self.Q) else N - 1
        gg = g * self.outer.gacc % N
        self.lam = {'U': gg * self.inner.a(U) * aC % N, 'S': gg * self.inner.a(S) * aC % N,
                    'A': gg * self.outer.a(A) % N}
        self.g = g                                               # for the tacc term of the final aggregate

    def shepherd_negate(self):
        """shepherd KeyContext: negate member factors iff (output odd) XOR (tweak and internal odd)."""
        return (not even(self.Q)) ^ (not even(self.internal))


# ---------------------------------------------------------------------------------------------------
# BIP327 nonces and signing for an ordinary (stock) participant
def nonce_agg(pubnonces):
    R1 = R2 = None
    for a, b in pubnonces:
        R1, R2 = add(R1, a), add(R2, b)
    if R1 is None or R2 is None:
        raise ValueError('nonce aggregation cancels')            # BIP327 would encode infinity; shepherd rejects
    return R1, R2


def session_values(aggnonce, ctx: KeyAggCtx, m: bytes):
    R1, R2 = aggnonce
    b = h_int('MuSig/noncecoef', ser(R1), ser(R2), xb(ctx.Q), m)
    R = add(R1, mul(b, R2))
    if R is None:
        R = G
    e = h_int('BIP0340/challenge', xb(R), xb(ctx.Q), m)
    return b, R, e


def partial_sign(secnonce, sk: int, ctx: KeyAggCtx, aggnonce, m: bytes) -> int:
    """BIP327 Sign. sk is the plain secret of a full (any parity) public key."""
    k1, k2 = secnonce
    b, R, e = session_values(aggnonce, ctx, m)
    if not even(R):
        k1, k2 = N - k1, N - k2
    pk = mul(sk, G)
    return (k1 + b * k2 + e * ctx.factor(pk) * sk) % N


def partial_verify(s: int, pubnonce, pk, ctx: KeyAggCtx, aggnonce, m: bytes) -> bool:
    b, R, e = session_values(aggnonce, ctx, m)
    Re = add(pubnonce[0], mul(b, pubnonce[1]))
    if not even(R):
        Re = neg(Re)
    return mul(s, G) == add(Re, mul(e * ctx.factor(pk) % N, pk))


def partial_sig_agg(partials, ctx: KeyAggCtx, aggnonce, m: bytes) -> bytes:
    b, R, e = session_values(aggnonce, ctx, m)
    g = 1 if even(ctx.Q) else N - 1
    s = (sum(partials) + e * g * ctx.tacc) % N
    return xb(R) + s.to_bytes(32, 'big')


def fresh_nonce():
    k1, k2 = rnd(), rnd()
    return (k1, k2), (mul(k1, G), mul(k2, G))
