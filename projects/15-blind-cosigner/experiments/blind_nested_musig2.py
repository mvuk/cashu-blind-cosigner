#!/usr/bin/env python3
"""Algebra check (NOT secure code): a blinded co-signer partial inside nested
MuSig2 KeyAgg(KeyAgg(U,S),A), with a NON-blind server A, yields an ordinary
BIP340 signature. Pure Python secp256k1, BIP327-style coefficients, no tweak.

Variant 1 "shared-b": co-signer gets the real MuSig2 nonce coefficient b and a
  masked challenge e' = c*lam_S + n*beta. Unlinkable from the final signature,
  but b is ALSO known to the server (server+co-signer collusion links).
Variant 2 "private-b": the user picks b_S (in a real scheme: b_S = H(R_S1,R_S2,
  commitment)) and folds the co-signer's whole nonce into its own first nonce
  slot; the co-signer sees (b_S, e') only. Server sees an ordinary client nonce.
"""
import hashlib, secrets
p = 2**256 - 2**32 - 977
n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
def add(P, Q):
    if P is None: return Q
    if Q is None: return P
    if P[0] == Q[0] and (P[1] + Q[1]) % p == 0: return None
    if P == Q: l = 3 * P[0] * P[0] * pow(2 * P[1], -1, p) % p
    else: l = (Q[1] - P[1]) * pow(Q[0] - P[0], -1, p) % p
    x = (l * l - P[0] - Q[0]) % p
    return (x, (l * (P[0] - x) - P[1]) % p)
def mul(k, P):
    R = None
    k %= n
    while k:
        if k & 1: R = add(R, P)
        P = add(P, P); k >>= 1
    return R
def neg(P): return None if P is None else (P[0], (-P[1]) % p)
def ser(P): return bytes([2 + (P[1] & 1)]) + P[0].to_bytes(32, 'big')
def xb(P): return P[0].to_bytes(32, 'big')
def th(tag, *parts):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + b''.join(parts)).digest()
def hi(b): return int.from_bytes(b, 'big') % n
def keyagg(keys):  # BIP327 coefficients for 2 distinct keys
    s = sorted(keys, key=ser)
    L = th("KeyAgg list", *[ser(k) for k in s])
    coef = [1 if ser(k) == ser(s[1]) else hi(th("KeyAgg coefficient", L, ser(k))) for k in keys]
    Q = None
    for k, a in zip(keys, coef): Q = add(Q, mul(a, k))
    return Q, coef
def bip340_verify(Q, m, Rx, s):
    Qe = Q if Q[1] % 2 == 0 else neg(Q)
    e = hi(th("BIP0340/challenge", Rx, xb(Qe), m))
    R = add(mul(s, G), neg(mul(e, Qe)))
    return R is not None and R[1] % 2 == 0 and xb(R) == Rx
def rnd(): return secrets.randbelow(n - 1) + 1

def run(variant):
    u, s, a = rnd(), rnd(), rnd()
    U, S, A = mul(u, G), mul(s, G), mul(a, G)
    C, (aU, aS) = keyagg([U, S])
    Q, (aC, aA) = keyagg([C, A])
    g = 1 if Q[1] % 2 == 0 else n - 1
    lamU, lamS, lamA = g * aU * aC % n, g * aS * aC % n, g * aA % n
    m = hashlib.sha256(b"hidden sighash " + variant.encode()).digest()
    # co-signer: two nonces, sees NOTHING else yet
    rs1, rs2 = rnd(), rnd(); RS1, RS2 = mul(rs1, G), mul(rs2, G)
    # user
    ru1, ru2 = rnd(), rnd(); RU1, RU2 = mul(ru1, G), mul(ru2, G)
    alpha, beta = rnd(), rnd()
    if variant == "shared-b":
        cl1 = add(add(RU1, RS1), add(mul(alpha, G), mul(beta, S)))
        cl2 = add(RU2, RS2)
    else:
        bS = hi(th("demo/bS", ser(RS1), ser(RS2), m))  # stand-in for H(R_S, commitment)
        cl1 = add(add(RU1, add(RS1, mul(bS, RS2))), add(mul(alpha, G), mul(beta, S)))
        cl2 = RU2
    # server: ordinary MuSig2 with client nonce (cl1, cl2)
    ra1, ra2 = rnd(), rnd(); RA1, RA2 = mul(ra1, G), mul(ra2, G)
    T1, T2 = add(cl1, RA1), add(cl2, RA2)
    b = hi(th("MuSig/noncecoef", ser(T1), ser(T2), xb(Q), m))
    Reff = add(T1, mul(b, T2))
    nf = 1 if Reff[1] % 2 == 0 else n - 1
    c = hi(th("BIP0340/challenge", xb(Reff), xb(Q), m))
    sA = (nf * (ra1 + b * ra2) + c * lamA * a) % n          # server: normal partial
    assert mul(sA, G) == add(mul(nf, add(RA1, mul(b, RA2))), mul(c * lamA % n, A))
    # what the co-signer receives: (nf, b_used, e') -- never m, c, Q-output, R
    e1 = (c * lamS + nf * beta) % n
    b_used = b if variant == "shared-b" else bS
    sS = (nf * (rs1 + b_used * rs2) + e1 * s) % n           # blind partial
    # user unblinds and finishes
    sU = (nf * (ru1 + b * ru2) + c * lamU * u) % n
    s_final = (sU + sS + nf * alpha + sA) % n
    ok = bip340_verify(Q, m, xb(Reff), s_final)
    leaks = {"co-signer saw b equal to server's b": b_used == b,
             "co-signer saw c": e1 == c * lamS % n}
    return ok, leaks

for v in ["shared-b", "private-b"]:
    res = [run(v) for _ in range(20)]
    print(v, "BIP340 valid:", all(r[0] for r in res), "| leaks:", res[0][1])
