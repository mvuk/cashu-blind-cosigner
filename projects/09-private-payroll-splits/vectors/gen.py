#!/usr/bin/env python3
"""Demo vectors for 09.  Usage: gen.py <cT> <outdir>.  Writes accept + reject inputs.
Terms (N=4): P1 senior: 50% of V capped at 60,000; P2: 30% of rest capped 25,000;
P3: 50% of rest uncapped; P4 residual."""
import hashlib, json, sys, copy
def spkh(tag):  # SHA256 of a stand-in P2TR scriptPubKey
    spk = bytes([0x51, 0x20]) + hashlib.sha256(tag.encode()).digest()
    d = hashlib.sha256(spk).digest(); return d
def limbs(d): x = int.from_bytes(d, 'big'); return [str(x >> 128), str(x & (2**128 - 1))]
def vh(values, spkhs):
    hv = hashlib.sha256(b''.join(v.to_bytes(8, 'big') for v in values)).digest()
    hs = hashlib.sha256(b''.join(spkhs)).digest()
    return hashlib.sha256(hv + hs).digest()
N = 4
payees = [spkh(f'payee{i}') for i in range(N)]
bps = [5000, 3000, 5000, 0]; cap = [60000, 25000, 2**63, 0]
salt = 0x5a17
def payout(V):
    rem, outs, qs, rs = V, [], [], []
    for i in range(N - 1):
        q, r = divmod(rem * bps[i], 10000); o = min(cap[i], q)
        outs.append(o); qs.append(q); rs.append(r); rem -= o
    outs.append(rem); qs.append(0); rs.append(0); return outs, qs, rs
def inp(V, outs, qs, rs, payees_out, cT):
    return {"vh": limbs(vh(outs, payees_out)), "cT": cT, "salt": str(salt),
            "payee": [limbs(p) for p in payees], "bps": [str(b) for b in bps], "cap": [str(c) for c in cap],
            "q": [str(x) for x in qs], "r": [str(x) for x in rs], "V": str(V)}
if __name__ == '__main__':
    if sys.argv[1] == 'terms':
        json.dump({"salt": str(salt), "payee": [limbs(p) for p in payees], "bps": [str(b) for b in bps],
                   "cap": [str(c) for c in cap]}, open(sys.argv[2], 'w')); sys.exit()
    cT, out = sys.argv[1], sys.argv[2]
    V = 200000
    outs, qs, rs = payout(V)
    vecs = {"accept": inp(V, outs, qs, rs, payees, cT)}
    # reject 1: P2 skims one sat from P4 (outputs differ from the rule; vh of the real tx)
    o = outs[:]; o[1] += 1; o[3] -= 1
    vecs["reject_skim"] = inp(V, outs, qs, rs, payees, cT) | {"vh": limbs(vh(o, payees))}
    # reject 2: P4 redirected to a stranger's script
    p = payees[:]; p[3] = spkh('stranger')
    vecs["reject_redirect"] = inp(V, outs, qs, rs, payees, cT) | {"vh": limbs(vh(outs, p))}
    # reject 3: prover opens a different commitment (cap of P1 raised) against the program's C_T
    vecs["reject_terms"] = inp(V, outs, qs, rs, payees, cT) | {"cap": [str(10**6)] + [str(c) for c in cap[1:]]}
    for k, v in vecs.items(): json.dump(v, open(f'{out}/{k}.json', 'w'), indent=1)
    print('payout', outs)
