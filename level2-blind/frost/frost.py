#!/usr/bin/env python3
"""Level 2 on a FROST panel: a t-of-n panel signs a BLINDED challenge (research prototype, Python, dev keys).

Shape (blind.py's Fuchsbauer-Wolf blind Schnorr, with the co-signer's key x Shamir-shared over n members):

    dealer       x (even-y X = xG) -> shares x_i = f(i), verifying shares X_i = x_i G      (REGTEST dealer)
    round 1      user sends Com (its statement commitment) BEFORE any nonce exists
                 each asked member i: d_i, e_i fresh, kept in ITS OWN persisted NonceStore (one open nonce per
                 member key at a time) bound to Com; sends (D_i, E_i)
    coordinator  B = {(i, D_i, E_i)} for a signer set S, |S| >= t; it is untrusted (it only relays and sums)
    binding      rho_i = H_tag(Xx || sid || Com || i || B)  (NOT FROST's H(i, msg, B): see BINDING below)
                 R = sum_i (D_i + rho_i E_i)
    user         R' = R + aG + bX (even y); e = H_BIP340(R'x, Xx, m); c = e + b; proves blind_policy for (c, R)
    each member  takes (burns) its nonce FIRST; checks Com and that B carries its own (D_i, E_i) unchanged;
                 recomputes rho_j and R from B itself; builds the blind view from (c, R) itself (never the
                 user's or the coordinator's view); runs the engine (gateexec: libsimplicity C, Bitcoin jets,
                 ZK tier 60,000 WU) on the user's envelope with the coin's committed CMR; on accept only:
                     s_i = d_i + rho_i e_i + c * lambda_i(S) * x_i
    coordinator  checks each share: s_i G == D_i + rho_i E_i + c lambda_i X_i (blame), s = sum s_i = r + c x
    user         s' = s + a; (R'x, s') is a BIP340 signature on m for X

Because X is the dealer-shared dev co-signer key, the existing flat blind_policy circuit (X is a circuit
constant: gen_xtable.py / cosigner_x_bits) and its zkey are reused unchanged. A DKG-keyed panel has a new X and
needs those constants regenerated and a new setup (or a circuit that takes X as an input).

BINDING (research, not settled). FROST's binding factor rho_i = H(i, msg, B) ties every member's nonce
contribution to the message and to the whole commitment list. Here the members never see msg (m is hidden)
and cannot bind to c either: c is computed by the user from R' = R + aG + bX, and R depends on rho, so
rho(c) would be circular. What we bind instead:
  - B (the full commitment list) and the signer set: this keeps FROST's defence against a coordinator or
    members choosing their nonces after seeing the honest ones (Drijvers et al.; the reason for two nonces);
  - sid and X: domain separation per session and per panel key;
  - Com: the user's statement commitment, received BEFORE the nonces (commit-before-nonce). Com stands in for
    msg. It only binds the message if the proof OPENS Com to m (nested circuit does; the flat circuit here does
    not: README "Not yet"), so with the flat circuit rho binds to the user's declared Com, not provably to m.
Open questions: (1) whether rho without msg keeps FROST's unforgeability under the blind (OMUF) game at all;
(2) ROS: each member keeps one open nonce, which bounds the panel to floor(n/t) concurrent sessions (1 when
2t > n: 2-of-3, 3-of-5, 11-of-15), far below the >=256 the BLLOR21 polynomial ROS attack needs, but no proof
of security for this composition exists; (3) the two-nonce form is kept for the Drijvers defence, though
with one open session per member it may be unnecessary. Needs a cryptographer's review (cf. threshold blind
Schnorr work such as Snowblind, Crites-Komlo-Maller-Tessaro-Zhu 2023, for a reviewed design to compare with).
NOT secure code: Python big ints, no constant time, dealer keys.
"""
import json, os, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
L2 = os.path.dirname(HERE)
sys.path.insert(0, L2)
from blind import (G, N, add, mul, neg, xb, tagged, rnd, lift_x, blind_view_tx, challenge,  # noqa: E402
                   bip340_verify)
from nonce_store import NonceStore, NonceRefused  # noqa: E402


def ser(pt):
    return bytes([2 + (pt[1] & 1)]) + xb(pt)


def deal(secret: int, t: int, n: int):
    """REGTEST trusted dealer: Shamir shares of the even-y-adjusted secret. Returns X, {i: x_i}, {i: X_i}."""
    x = secret % N
    X = mul(x, G)
    if X[1] % 2:
        x, X = N - x, neg(X)
    coeffs = [x] + [rnd() for _ in range(t - 1)]
    shares = {i: sum(a * pow(i, k, N) for k, a in enumerate(coeffs)) % N for i in range(1, n + 1)}
    return X, shares, {i: mul(s, G) for i, s in shares.items()}


def lagrange(i: int, S) -> int:
    num = den = 1
    for j in S:
        if j != i:
            num = num * j % N
            den = den * (j - i) % N
    return num * pow(den, -1, N) % N


def enc_B(B) -> bytes:
    return b''.join(i.to_bytes(2, 'big') + ser(D) + ser(E) for i, (D, E) in sorted(B.items()))


def binding(X, sid: str, com: int, i: int, B) -> int:
    return int.from_bytes(tagged('SimplicityOS/blind-frost/binding', xb(X), sid.encode(), com.to_bytes(32, 'big'),
                                 i.to_bytes(2, 'big'), enc_B(B)), 'big') % N


def group_nonce(X, sid, com, B):
    """R = sum (D_i + rho_i E_i), and the rho_i. Everyone (members, coordinator, user) computes it from B."""
    rho = {i: binding(X, sid, com, i, B) for i in B}
    R = None
    for i, (D, E) in B.items():
        R = add(R, add(D, mul(rho[i], E)))
    return R, rho


class Member:
    """One panel member: its share, its OWN persisted nonce store, its own engine run. Sees B, Com, c, the envelope
    and its view; never m, the transaction, R', s' or the signature."""

    def __init__(self, i, x_i, X, X_shares, t, cmr, state_dir, engine, log=None):
        self.i, self.x, self.X, self.X_shares, self.t, self.cmr, self.engine = i, x_i, X, X_shares, t, cmr, engine
        self.store = NonceStore.for_key(f'{xb(X).hex()}-m{i}', state_dir)
        self.state_dir = state_dir
        self.log = log if log is not None else []

    def _log(self, **kw):
        self.log.append({'member': self.i, 't': round(time.time(), 3), **kw})

    def commit(self, sid, com: int):
        d, e = rnd(), rnd()
        D, E = mul(d, G), mul(e, G)
        try:
            self.store.open(sid, [d, e], ser(D).hex() + ser(E).hex(), com)   # refuses a 2nd open nonce
        except NonceRefused as ex:
            self._log(op='commit', sid=sid, approved=False, error=str(ex))
            raise
        self._log(op='commit', sid=sid, approved=True, received={'com': '%064x' % com}, sent={'D': ser(D).hex(), 'E': ser(E).hex()})
        return D, E

    def abort(self, sid):
        return self.store.abort(sid)

    def sign(self, sid, c: int, B, com: int, envelope_prefix: str, view_dir: str) -> int:
        recv = {'c': '%064x' % c, 'B': enc_B(B).hex(), 'com': '%064x' % com, 'envelope': os.path.basename(envelope_prefix)}
        def refuse(why, **kw):
            self._log(op='sign', sid=sid, approved=False, error=why, received=recv, **kw)
            raise PermissionError(f'member {self.i}: {why}')
        try:
            (d, e), com_first = self.store.take(sid)       # burned BEFORE any check: one use per nonce, ever
        except NonceRefused as ex:
            refuse(str(ex))
        if com_first != com:
            refuse('statement commitment differs from the one given before the nonce')
        if self.i not in B or B[self.i] != (mul(d, G), mul(e, G)):
            refuse('B does not carry this member\'s own commitment unchanged')
        if len(B) < self.t or any(j not in self.X_shares for j in B):
            refuse(f'signer set {sorted(B)} is not a valid set of >= {self.t} members')
        R, rho = group_nonce(self.X, sid, com, B)
        view = blind_view_tx(c, R)                         # the member builds the blind view ITSELF
        vpath = os.path.join(view_dir, f'{sid}.member-{self.i}.view.json')
        json.dump(view, open(vpath, 'w'), indent=1)
        verdict = self.engine(envelope_prefix, self.cmr, vpath)
        if not verdict.get('accepted'):
            refuse('engine refused: ' + (verdict.get('error') or 'reject'), verdict=verdict, view_outputs_hash=view['outputs_hash'])
        s_i = (d + rho[self.i] * e + c * lagrange(self.i, list(B)) * self.x) % N
        self._log(op='sign', sid=sid, approved=True, received=recv, verdict=verdict, view_outputs_hash=view['outputs_hash'],
                  sent={'s_i': '%064x' % s_i})
        return s_i


class Down(Exception):
    pass


class Coordinator:
    """Untrusted relay: picks the signer set from the members that answer, sums and checks shares."""

    def __init__(self, X, X_shares, t, members, up):
        self.X, self.X_shares, self.t, self.members, self.up = X, X_shares, t, members, up

    def round1(self, sid, com, want=None):
        avail = [i for i in sorted(self.members) if self.up(i)]
        if want:
            avail = [i for i in avail if i in want]
        if len(avail) < self.t:
            raise Down(f'only {len(avail)} of the needed {self.t} members are up: waiting (no nonce opened)')
        B = {}
        for i in avail:
            try:
                B[i] = self.members[i].commit(sid, com)
            except NonceRefused as ex:
                for j in B:                               # give back what was opened (burned unsigned)
                    self.members[j].abort(sid)
                raise
        R, rho = group_nonce(self.X, sid, com, B)
        return B, R

    def round2(self, sid, c, B, com, envelope_prefix, view_dir, tamper_B_for=None):
        R, rho = group_nonce(self.X, sid, com, B)
        shares, refusals = {}, {}
        for i in sorted(B):
            Bi = B
            if tamper_B_for == i:                          # a cheating coordinator swaps i's own E_i in what i sees
                Bi = dict(B); Bi[i] = (B[i][0], mul(rnd(), G))
            try:
                shares[i] = self.members[i].sign(sid, c, Bi, com, envelope_prefix, view_dir)
            except PermissionError as ex:
                refusals[i] = str(ex)
        if refusals:
            return None, {'refusals': refusals, 'shares': sorted(shares)}
        S = list(B)
        for i, s_i in shares.items():                     # share check (blame): s_i G = D_i + rho_i E_i + c lambda_i X_i
            D, E = B[i]
            want = add(add(D, mul(rho[i], E)), mul(c * lagrange(i, S) % N, self.X_shares[i]))
            if mul(s_i, G) != want:
                return None, {'bad_share': i}
        return sum(shares.values()) % N, {'signers': S}


def statement_commitment(m: bytes, salt: bytes) -> int:
    """Com: the user's commitment to its statement, sent before the nonces. (The flat circuit does not open it.)"""
    return int.from_bytes(tagged('SimplicityOS/blind-frost/com', m, salt), 'big') % N
