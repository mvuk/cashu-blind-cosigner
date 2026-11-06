#!/usr/bin/env python3
"""Public key material for Level 2 on the integration regtest stack.

The co-signer's per-program key is non-hardened BIP32 from its root:  S_prog = sigma * (K + T*G)
  K      the root xpub's public key (pinned in the circuit's fixed-base table)
  T      the sum of the ten non-hardened IL tweaks along program_derivation_path(program id) (public)
  sigma  +1/-1: shepherd uses the even lift of x(K + T*G)
  keys.py root XPUB                    -> K
  keys.py prog XPUB PROGRAM_ID_HEX     -> {S, T, sigma}
"""
import hashlib, hmac, json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'level2-blind'))
from blind import G, N, P, add, mul, neg   # noqa: E402

B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
def b58d(s):
    n = 0
    for ch in s: n = n * 58 + B58.index(ch)
    raw = n.to_bytes(82, 'big')
    raw = raw[-82:]
    data, chk = raw[:-4], raw[-4:]
    assert hashlib.sha256(hashlib.sha256(data).digest()).digest()[:4] == chk, 'xpub checksum'
    return data

def lift(b33):
    x = int.from_bytes(b33[1:], 'big'); y2 = (pow(x, 3, P) + 7) % P; y = pow(y2, (P + 1) // 4, P)
    if y % 2 != b33[0] - 2: y = P - y
    return (x, y)

def ser(pt): return bytes([2 + (pt[1] & 1)]) + pt[0].to_bytes(32, 'big')

def xpub(s):
    d = b58d(s)
    return d[13:45], lift(d[45:78])          # chain code, key

def path(id32: bytes):
    p = [0x53415049]
    hb = 0
    for i in range(8):
        w = int.from_bytes(id32[4 * i:4 * i + 4], 'big')
        p.append(w & 0x7fffffff); hb |= (w >> 31) << i
    p.append(hb)
    return p

def derive(xp: str, id32: bytes):
    cc, K = xpub(xp)
    pt, T = K, 0
    for i in path(id32):
        I = hmac.new(cc, ser(pt) + i.to_bytes(4, 'big'), hashlib.sha512).digest()
        il = int.from_bytes(I[:32], 'big'); assert il < N
        T = (T + il) % N; pt = add(pt, mul(il, G)); cc = I[32:]
    sigma = 0 if pt[1] % 2 == 0 else 1
    S = pt if sigma == 0 else neg(pt)
    return K, T, sigma, S

if __name__ == '__main__':
    if sys.argv[1] == 'root':
        _, K = xpub(sys.argv[2]); print(json.dumps({'K': ser(K).hex(), 'Kx': K[0], 'Ky': K[1]}))
    else:
        K, T, sigma, S = derive(sys.argv[2], bytes.fromhex(sys.argv[3]))
        print(json.dumps({'K': ser(K).hex(), 'T': '%064x' % T, 'sigma': sigma, 'S': ser(S).hex()}))
