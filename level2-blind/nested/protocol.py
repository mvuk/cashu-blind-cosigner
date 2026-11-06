#!/usr/bin/env python3
"""Level 2, nested: a BLIND co-signer S inside Bark's KeyAgg(KeyAgg(U, S), A) + taproot tweak, next to a stock,
non-blind Ark server A (captaind) that sees m. Variant "private-b" of projects/15-blind-cosigner/DESIGN.md §3.2.

    user          m = BIP341 sighash of the hidden tx spending the coin (output key Q);  β, ρ random
                  Com = Poseidon(m_hi, m_lo, β limbs, ρ)                 (hiding, binding; opened by the proof) → Com
    co-signer S   commit-before-nonce: keeps Com with the session; at most ONE open session per key
                  (nonce_store.py); per session: r1, r2;  R_S1 = r1 G, R_S2 = r2 G                → (R_S1, R_S2)
    user          b_S = H_blind/noncecoef(R_S1 ‖ R_S2 ‖ Com);  R_S* = R_S1 + b_S R_S2
                  α random; own MuSig2 nonce (u1, u2)
                  client nonce = (R_U1 + R_S* + αG + βS,  R_U2)        ← an ordinary BIP327 nonce to captaind
    captaind A    stock BIP327 for keys [C, A] with the tweak: sees m, returns its nonce and partial s_A
    user          b, R = T1 + b T2, nf = ±1 (R's parity), e = H_BIP340(Rx, Qx, m)
                  W = R_A1 + b R_A2 (captaind's effective nonce);  α* = α + u1 + b u2
                  so R = R_S* + α* G + β S + W   and   s_A G = nf W + (e λ_A) A
                  c = nf λ_S e + β  (mod n)          λ_S = g·gacc·a_S·a_C  (shepherd's factor for S)
                  proves nested_policy (circuit/): all of the above, for a hidden policy-compliant tx
    co-signer     OS core builds the blind view from (c, R_S*, Com, coin context) itself; engine checks the
                  proof with the policy commitment pinned;  s = r1 + b_S r2 + c x          → s
    user          s_C = nf (s + α*) + e λ_U u      (the client's ordinary BIP327 partial for C's share)
                  BIP327 PartialSigAgg(s_C, s_A) + e g tacc  →  BIP340 signature on m for x(Q)

The co-signer sees R_S1, R_S2, Com, c, the proof and its coin record (U, A, S, exit delta → Q, λ_S, λ_A). It never
sees m, the tx, R, nf, captaind's nonce or partial, or the final signature. nf is folded into c, so not even the
parity bit reaches it.

Soundness notes [I: reasoned, not proven or reviewed]
- R must not contain a free point. With R = R_S* + α*G + βS + D and D an unconstrained witness, the proof says
  nothing: pick any R, e = H(R..), β := c_target − nf λ_S e, D := R − R_S* − α*G − βS. A single session then
  signs any message, policy or not. captaind's nonce W is exactly such a point (its discrete log is unknown to the
  user, and it arrives after the client nonce, so it cannot be committed in Com).
- So the circuit pins W with captaind's own BIP327 partial: s_A G = nf W + (e λ_A) A, e = H(x(R), Qx, m), A a
  constant (fixed-base table). That forces W = ±(s_A G − K A): W lies in span{G, A} with coefficients the prover
  knows, so it cannot carry S or any co-signer nonce R_S (the ingredient of ROS-style cross-session mixes).
  Producing such W for a chosen R without captaind is a Schnorr forgery for λ_A·A. If the user colludes with
  captaind (knows a), W = wG with w known: then it acts like extra α, which FW24 already allows.
- Com binds m and β before the co-signer draws its nonces (commit-before-nonce: commit() takes Com and the
  co-signer uses that Com, never a later one, for b_S, the view and the signature). The proof opens Com, so c is
  derived from the committed m and β. Com is hiding (ρ): without ρ, Com = Poseidon(m, c − nf λ_S e) would link
  sessions. α* is NOT committed: it contains the user's MuSig2 nonce coefficient b, which depends on captaind's
  nonce, and captaind answers after the client nonce. So after seeing R_S the user can still vary R (and so c)
  through α and through fresh captaind rounds; commit-first alone does not remove the per-session choice ROS
  needs. What does is the store's rule of ONE open nonce per co-signer key (sequential sessions), enforced here.
- Not done: FW24's extraction (PKE of α, β, m in the proof), and a cryptographer's review of FW24 inside nested
  MuSig2 (DESIGN.md §6 Q1, Q2).

NOT secure code and NOT reviewed cryptography.
"""
import json, os, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from musig import *                      # noqa: F401,F403
from musig import ser, even, h_int, NestedKey, KeyAggCtx, nonce_agg, session_values, partial_sign, \
    partial_verify, partial_sig_agg, fresh_nonce
from blind import P, N, G, add, mul, neg, xb, sha, tagged, rnd, bip341_sighash, lift_x   # noqa: E402

ROOT = os.path.dirname(os.path.dirname(HERE))
R_FIELD = 21888242871839275222246405745257275088548364400416034343698204186575808495617

# dev keys only
COSIGNER_SECRET = int.from_bytes(sha(b'dev co-signer key'), 'big') % N      # the same S as level2-blind
USER_SECRET = int.from_bytes(sha(b'dev nested user key'), 'big') % N
SERVER_SECRET = int.from_bytes(sha(b'dev ark server key'), 'big') % N
EXIT_DELTA = 144                                                           # dev value


def limbs(v):
    return [(v >> (64 * i)) & (2**64 - 1) for i in range(4)]


def poseidon(xs):
    js = ("const {buildPoseidon}=require('circomlibjs');buildPoseidon().then(p=>{console.log(p.F.toString(p(%s.map(BigInt))))})"
          % json.dumps([str(x) for x in xs]))
    return int(subprocess.run(['node', '-e', js], capture_output=True, text=True, check=True,
                              cwd=os.path.join(ROOT, 'toolchain')).stdout.strip())


def commitment(m: bytes, beta: int, rho: int) -> int:
    mv = int.from_bytes(m, 'big')
    return poseidon([mv >> 128, mv & (2**128 - 1)] + limbs(beta) + [rho])


def blind_noncecoef(RS1, RS2, com: int) -> int:
    return h_int('SimplicityOS/blind-noncecoef', ser(RS1), ser(RS2), com.to_bytes(32, 'big'))


def blind_view_tx(c: int, Rs, com: int, coin: NestedKey) -> dict:
    """The OS core's synthetic transaction for the engine: one 0-sat output,
    OP_RETURN OP_PUSHDATA1 224 <c><R_S*x><R_S*y><Com><Qx><λ_S><λ_A>. The verifier's outputs_hash binding then
    ties the proof to this session's c, R_S* (hence R_S1, R_S2 and b_S) and Com, and to this coin."""
    sys.path.insert(0, os.path.join(ROOT, 'stage0-gate'))
    from gate_tx import outputs_hash, tx_bytes
    data = (c.to_bytes(32, 'big') + xb(Rs) + Rs[1].to_bytes(32, 'big') + com.to_bytes(32, 'big') + coin.Qx
            + coin.lam['S'].to_bytes(32, 'big') + coin.lam['A'].to_bytes(32, 'big'))
    spk = bytes([0x6a, 0x4c, len(data)]) + data
    outs = [(0, spk)]
    return {'tx': tx_bytes(outs).hex(), 'outputs': [[0, spk.hex()]], 'outputs_hash': outputs_hash(outs).hex()}


# ---------------------------------------------------------------------------------------------------
class BlindCoSigner:
    """Holds x for S. Per session two nonces; signs a blinded challenge only after the engine accepts.

    Nonces live in the co-signer's own NonceStore (../nonce_store.py), keyed by S, in memory or under `state_dir`
    (cosign.py: ../build/cosigner_state/, the same store as the flat co-signer: one open session per KEY, across
    protocols). commit() requires the user's Com first; view() and sign() use that Com and refuse another."""
    def __init__(self, secret=COSIGNER_SECRET, state_dir=None, ttl=None):
        from nonce_store import NonceStore, DEFAULT_TTL
        X = mul(secret, G)
        self.x, self.S = (secret, X) if even(X) else (N - secret, neg(X))   # program keys are even (DESIGN §1.2)
        self.store = NonceStore.for_key(xb(self.S).hex(), state_dir, ttl=DEFAULT_TTL if ttl is None else ttl)
        self.seen = []

    @property
    def sessions(self):
        return self.store.open_sessions()

    def coin(self, U, A, exit_delta=EXIT_DELTA) -> NestedKey:
        """The coin record: U arrives with the ProgramKey request, A is the server's key. Public."""
        return NestedKey(U, self.S, A, exit_delta)

    def commit(self, sid, com: int):
        """Commit-before-nonce: the user's Com arrives first; then the nonce pair is drawn and returned."""
        if com is None:
            raise PermissionError('commit-before-nonce: the statement commitment Com comes first')
        self.seen.append(('received', sid, 'Com', com.to_bytes(32, 'big')))
        r1, r2 = rnd(), rnd()
        R1, R2 = mul(r1, G), mul(r2, G)
        self.store.open(sid, [r1, r2], ser(R1).hex() + ser(R2).hex(), com)     # refuses a 2nd open session
        self.seen.append(('sent', sid, 'R_S1', ser(R1))); self.seen.append(('sent', sid, 'R_S2', ser(R2)))
        return R1, R2

    def abort(self, sid):
        return self.store.abort(sid)

    def _check_com(self, com, com_first):
        if com != com_first:
            raise PermissionError('Com differs from the one committed before the nonce')

    def view(self, sid, c: int, com: int, coin: NestedKey):
        (r1, r2), com_first = self.store.peek(sid)
        self._check_com(com, com_first)
        R1, R2 = mul(r1, G), mul(r2, G)
        bS = blind_noncecoef(R1, R2, com_first)
        Rs = add(R1, mul(bS, R2))
        return blind_view_tx(c, Rs, com_first, coin), Rs

    def sign(self, sid, c: int, com: int, approve) -> int:
        self.seen.append(('received', sid, 'c', c.to_bytes(32, 'big')))
        (r1, r2), com_first = self.store.take(sid)              # one partial per nonce pair, ever (burned first)
        self._check_com(com, com_first)
        if not approve(c):
            raise PermissionError('proof refused: no partial signature')
        R1, R2 = mul(r1, G), mul(r2, G)
        s = (r1 + blind_noncecoef(R1, R2, com_first) * r2 + c * self.x) % N
        self.seen.append(('sent', sid, 's', s.to_bytes(32, 'big')))
        return s


class ArkServer:
    """Stock captaind: ordinary BIP327 for keys [C, A] with the coin's x-only tweak. Sees m."""
    def __init__(self, secret=SERVER_SECRET):
        self.a = secret
        self.A = mul(secret, G)
        self.seen = []

    def cosign(self, C, tweak, client_nonce, m: bytes):
        ctx = KeyAggCtx([C, self.A]).xonly_tweak(tweak)
        sec, pub = fresh_nonce()
        agg = nonce_agg([client_nonce, pub])
        sA = partial_sign(sec, self.a, ctx, agg, m)
        self.seen.append({'m': m.hex(), 'client_nonce': [ser(client_nonce[0]).hex(), ser(client_nonce[1]).hex()],
                          'server_nonce': [ser(pub[0]).hex(), ser(pub[1]).hex()], 's_A': '%064x' % sA})
        return pub, sA


class User:
    def __init__(self, secret=USER_SECRET):
        X = mul(secret, G)
        self.u, self.U = secret, X

    def commit_statement(self, m: bytes):
        """Before the co-signer's nonce: fix m and β, and commit to them (Com goes to the co-signer first)."""
        st = {'m': m, 'beta': rnd(), 'rho': rnd() % R_FIELD, 'alpha': rnd()}
        st['com'] = commitment(m, st['beta'], st['rho'])
        return st

    def prepare(self, coin: NestedKey, RS1, RS2, st):
        """Steps after the co-signer's nonces, before captaind: b_S, blinded client nonce. `st` comes from
        commit_statement (a bare m is still accepted, committing on the spot, for the old order)."""
        if isinstance(st, (bytes, bytearray)):
            st = self.commit_statement(st)
        st['bS'] = blind_noncecoef(RS1, RS2, st['com'])
        st['Rs'] = add(RS1, mul(st['bS'], RS2))
        (u1, u2), (U1, U2) = fresh_nonce()
        st['u1'], st['u2'] = u1, u2
        cl1 = add(add(U1, st['Rs']), add(mul(st['alpha'], G), mul(st['beta'], coin.S)))
        st['client_nonce'] = (cl1, U2)
        return st

    def blind(self, coin: NestedKey, st, server_nonce, sA: int):
        """After captaind: the blinded challenge c and the circuit witness values."""
        m = st['m']
        agg = nonce_agg([st['client_nonce'], server_nonce])
        b, R, e_red = session_values(agg, coin.outer, m)
        if not partial_verify(sA, server_nonce, coin.A, coin.outer, agg, m):
            raise ValueError("captaind's partial does not verify")
        e_raw = int.from_bytes(tagged('BIP0340/challenge', xb(R), coin.Qx, m), 'big')
        nf = 1 if even(R) else N - 1
        W = add(server_nonce[0], mul(b, server_nonce[1]))
        alpha_star = (st['alpha'] + st['u1'] + b * st['u2']) % N
        assert R == add(add(add(st['Rs'], mul(alpha_star, G)), mul(st['beta'], coin.S)), W)
        assert mul(sA, G) == add(W if nf == 1 else neg(W), mul(e_red * coin.lam['A'] % N, coin.A))
        c = (nf * coin.lam['S'] * e_red + st['beta']) % N
        st.update(agg=agg, b=b, R=R, e=e_red, e_raw=e_raw, nf=nf, W=W, alpha_star=alpha_star, c=c, sA=sA)
        return c

    def finish(self, coin: NestedKey, st, s: int) -> bytes:
        """Unblind the co-signer's s into C's ordinary partial, aggregate with captaind's, BIP340 signature."""
        nf, e = st['nf'], st['e']
        sC = (nf * (s + st['alpha_star']) + e * coin.lam['U'] * self.u) % N
        sig = partial_sig_agg([sC, st['sA']], coin.outer, st['agg'], st['m'])
        return sig


def linkable(coin: NestedKey, sessions, finals) -> bool:
    """The co-signer's best attempt to match its sessions (R_S1, R_S2, Com, c, s) to final signatures (Rx, s', m).
    For a pairing to be ruled out the co-signer needs an inconsistency. β = c − nf λ_S e for either parity;
    Com hides β under ρ; α* and W (captaind's nonce) are unknown to it, and any R is explained by some W.
    So the only checks available are ones every pairing passes: report whether some pairing FAILS them."""
    for (RS1, RS2, com, c, s) in sessions:
        for sig, m in finals:
            rx, sp = sig[:32], int.from_bytes(sig[32:], 'big')
            R = lift_x(int.from_bytes(rx, 'big'))
            if R is None:
                return True
            # sp G = R + e Q must hold for the signature itself (a public check); the session adds no constraint
            # it can evaluate without W, α*, ρ — demonstrate by reconstructing a consistent explanation:
            e = h_int('BIP0340/challenge', rx, coin.Qx, m)
            if mul(sp, G) != add(R, mul(e, coin.Q if even(coin.Q) else neg(coin.Q))):
                return True
            for nf in (1, N - 1):
                beta = (c - nf * coin.lam['S'] * e) % N
                # some (α*, W) satisfies R_agg = R_S* + α*G + βS + W for any R_agg: W := R_agg − R_S* − α*G − βS
                bS = blind_noncecoef(RS1, RS2, com)
                Rs = add(RS1, mul(bS, RS2))
                Ragg = R if nf == 1 else neg(R)
                Wc = add(Ragg, neg(add(Rs, mul(beta, coin.S))))
                if Wc is None:
                    return True
    return False
