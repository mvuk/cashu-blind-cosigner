"""Nonce reuse. A Schnorr signer that answers two different challenges with the same nonce r gives its key
away:  s1 = r + c1 x,  s2 = r + c2 x   =>   x = (s1 - s2) / (c1 - c2).
Blinding does not help the signer: c1, c2 and s1, s2 are exactly what it sent and received.
"""
from zkt.common import DetRng, bip340verify, result, sha
import blind
from blind import G, N, mul, xb, challenge, CoSigner
from zkt import l2model as M
from security.ros import seeded, isolated, wellformed, POLICY, THIEF, compliant_message


def extract(c1, s1, c2, s2):
    x = (s1 - s2) * pow(c1 - c2, -1, N) % N
    return x, (s1 - c1 * x) % N


def forge_with(x, m):
    """An ordinary BIP340 signature with the extracted key, on any message."""
    k = DetRng(b'nonce/forge').scalar(N)
    R = mul(k, G)
    if R[1] % 2:
        k = N - k; R = mul(k, G)
    X = mul(x, G)
    s = (k + challenge(xb(R), xb(X), m) * x) % N
    return xb(R) + s.to_bytes(32, 'big')


def two_wellformed_challenges(R, rng):
    out = []
    for b in (0, 1):
        m = compliant_message(0, b)
        a, be, Rp, c = M.blind_for(R, m, rng)
        out.append((c, {'alpha': a, 'beta': be, 'value': 1_000 + b, 'key': POLICY['key']}))
    return out


def sec_nonce_single_use():
    """blind.CoSigner pops the nonce before it even checks the proof: a second sign() on the session is
    refused, and so is a retry after a refused proof."""
    seeded(DetRng(b'nonce/single/cosigner'))
    co = M.cosigner()
    rng = DetRng(b'nonce/single/user')
    R = co.commit('a')
    (c1, w1), (c2, w2) = two_wellformed_challenges(R, rng)
    co.sign('a', c1, approve=lambda c: wellformed(R, c, w1))
    try:
        co.sign('a', c2, approve=lambda c: wellformed(R, c, w2)); second = 'signed'
    except (KeyError, PermissionError) as e:
        second = f'refused ({type(e).__name__})'
    R2 = co.commit('b')
    try:
        co.sign('b', 12345, approve=lambda c: False); first = 'signed'
    except PermissionError:
        first = 'refused (bad proof)'
    try:
        co.sign('b', 12345, approve=lambda c: True); retry = 'signed'
    except (KeyError, PermissionError) as e:
        retry = f'refused ({type(e).__name__})'
    ok = second.startswith('refused') and first.startswith('refused') and retry.startswith('refused')
    return result('sec_nonce_single_use', 2, 'security', 'one signature per nonce, ever: a second challenge on the same R '
                  'is refused, and a refused proof burns the nonce', ok, accepted=False,
                  error=f'second sign: {second}; bad proof: {first}; retry: {retry}')


def sec_nonce_reuse_extracts_key():
    """Why: a signer WITHOUT that rule, asked two well-formed challenges on one R, leaks x; the attacker then
    signs a policy-violating payment itself (checked with libsecp256k1)."""
    seeded(DetRng(b'nonce/reuse/cosigner'))
    co = M.cosigner()
    rng = DetRng(b'nonce/reuse/user')
    R = co.commit('a')
    r = co.sessions['a']
    (c1, w1), (c2, w2) = two_wellformed_challenges(R, rng)
    s1 = co.sign('a', c1, approve=lambda c: wellformed(R, c, w1))
    co.sessions['a'] = r                                     # the bug under test: the nonce comes back
    s2 = co.sign('a', c2, approve=lambda c: wellformed(R, c, w2))
    x, r_got = extract(c1, s1, c2, s2)
    m_bad = M.message(200_000, THIEF)
    sig = forge_with(x, m_bad)
    ok = x == co.x and r_got == r and bip340verify(xb(co.X).hex(), m_bad.hex(), sig.hex())
    return result('sec_nonce_reuse_extracts_key', 2, 'security', 'two signatures with one nonce give the co-signer key '
                  'away (x = (s1 - s2)/(c1 - c2)); with it, any payment can be signed', ok, accepted=ok,
                  extracted_key_matches=x == co.x, extracted_nonce_matches=r_got == r,
                  forged_payment='200,000 sat to SHA256("thief")', forged_sig_libsecp256k1=ok)


def sec_nonce_state_not_persisted():
    """level2-blind/cosign.py rebuilds the co-signer per process and restores the nonce from the session file
    that session.py wrote (`cosigner_r`, next to the user's alpha and beta). Two runs of that pattern on the
    same session with different challenges reuse r. This replays the pattern with two CoSigner objects."""
    seeded(DetRng(b'nonce/persist/cosigner'))
    first = M.cosigner()
    rng = DetRng(b'nonce/persist/user')
    R = first.commit('s1')
    saved_r = first.sessions['s1']                         # what session.py writes to build/s1.session.json
    (c1, w1), (c2, w2) = two_wellformed_challenges(R, rng)
    s_out = []
    for c, w in ((c1, w1), (c2, w2)):
        co = CoSigner(M.S.COSIGNER_SECRET)                 # as cosign.main() does
        co.sessions['s1'] = saved_r                        # as cosign.main() does
        s_out.append(co.sign('s1', c, approve=lambda c, w=w: wellformed(R, c, w)))
    x, _ = extract(c1, s_out[0], c2, s_out[1])
    leaked = x == first.x
    return result('sec_nonce_state_not_persisted', 2, 'security',
                  "cosign.py's demo plumbing: the nonce secret lives in the user-side session file and its single use "
                  'is not recorded across processes, so two runs sign twice with one r', leaked, accepted=leaked,
                  finding=('level2-blind/session.py stores the co-signer nonce `cosigner_r` in build/<s>.session.json and '
                           'cosign.py restores it into a fresh CoSigner each run: single-use is not persisted. Dev plumbing, '
                           'but a real co-signer must keep (and burn) nonces in its own durable store.'),
                  key_extracted=leaked)


TESTS = {f.__name__: isolated(f) for f in (sec_nonce_single_use, sec_nonce_reuse_extracts_key, sec_nonce_state_not_persisted)}
