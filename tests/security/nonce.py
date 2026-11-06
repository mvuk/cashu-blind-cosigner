"""Nonce reuse. A Schnorr signer that answers two different challenges with the same nonce r gives its key
away:  s1 = r + c1 x,  s2 = r + c2 x   =>   x = (s1 - s2) / (c1 - c2).
Blinding does not help the signer: c1, c2 and s1, s2 are exactly what it sent and received.
"""
from zkt.common import DetRng, bip340verify, result, sha
import blind
from blind import G, N, mul, xb, challenge, CoSigner
from zkt import l2model as M
from security.ros import seeded, isolated, wellformed, POLICY, THIEF, compliant_message, ConcurrentCoSigner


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
    """blind.CoSigner burns the nonce (nonce_store.take) before it even checks the proof: a second sign() on the session is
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
    """Why: a signer WITHOUT that rule (ConcurrentCoSigner with its nonce put back), asked two well-formed
    challenges on one R, leaks x; the attacker then signs a policy-violating payment itself (libsecp256k1)."""
    seeded(DetRng(b'nonce/reuse/cosigner'))
    co = ConcurrentCoSigner()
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


def sec_nonce_state_persisted():
    """The fix for the old sec_nonce_state_not_persisted finding. level2-blind/session.py runs the co-signer's
    commit() against its own store (build/cosigner_state/<Xx>.json, here a scratch copy) and writes the USER's
    session file without the nonce; each cosign.py run is a fresh CoSigner process that takes the nonce from the
    store. Checked: the user's files never contain r (in any encoding); a session opened in one process signs in
    another (the nonce survives a restart) and the signature unblinds and verifies; a second signing request on the
    same session from yet another process is refused, so the key cannot be extracted; the store refuses a second
    open session for the key across processes."""
    import glob, os, shutil, json
    from zkt.common import WORK
    from blind import User, bip340_verify
    import session as S
    d = os.path.join(WORK, 'nonce_persist')
    shutil.rmtree(d, ignore_errors=True)
    state, user_dir = os.path.join(d, 'cosigner_state'), os.path.join(d, 'user')
    rows = []

    def row(label, ok, **kw):
        rows.append({'case': label, 'pass': bool(ok), **kw})

    S.make('p1', 'payroll', state_dir=state, out_dir=user_dir)            # user + co-signer commit (process 1)
    sess = json.load(open(os.path.join(user_dir, 'p1.session.json')))
    st_file = glob.glob(os.path.join(state, '*.json'))
    r = int(json.load(open(st_file[0]))['open']['p1']['r'][0], 16) if st_file else None
    row('the nonce secret is in the co-signer store', r is not None, store=os.path.relpath(st_file[0], d) if st_file else None)
    blobs = b''.join(open(f, 'rb').read() for f in glob.glob(os.path.join(user_dir, '*')))
    forms = [str(r).encode(), ('%064x' % r).encode(), ('%x' % r).encode(), r.to_bytes(32, 'big'), r.to_bytes(32, 'little')]
    row("the user's files never contain r", not any(f in blobs for f in forms), user_files=sorted(os.listdir(user_dir)),
        session_fields=sorted(sess))
    try:
        CoSigner(M.S.COSIGNER_SECRET, state_dir=state).commit('p2')
        row('a second open session for the key (another process) is refused', False)
    except PermissionError as e:
        row('a second open session for the key (another process) is refused', True, error=str(e))
    c1 = sess['c']
    s1 = CoSigner(M.S.COSIGNER_SECRET, state_dir=state).sign('p1', c1, approve=lambda c: True)    # process 2 (restart)
    sig = User(None).unblind(s1, {'alpha': sess['alpha'], 'Rp': tuple(sess['Rp'])})
    row('after a restart the open session signs once, and the signature verifies', bip340_verify(bytes.fromhex(sess['X']), bytes.fromhex(sess['m']), sig))
    try:
        CoSigner(M.S.COSIGNER_SECRET, state_dir=state).sign('p1', (c1 + 1) % N, approve=lambda c: True)    # process 3
        row('a second signing request on the used nonce (process 3) is refused', False, key_extracted=True)
    except PermissionError as e:
        row('a second signing request on the used nonce (process 3) is refused', True, error=str(e), key_extracted=False)
    S.make('p2', 'payroll', state_dir=state, out_dir=user_dir)
    row('the next session opens once the first is finished', True)
    CoSigner(M.S.COSIGNER_SECRET, state_dir=state).abort('p2')
    bad = [x['case'] for x in rows if not x['pass']]
    shutil.rmtree(d, ignore_errors=True)
    return result('sec_nonce_state_persisted', 2, 'security',
                  "the co-signer's nonce lives only in its own store: never in the user's session file, single use survives "
                  'restarts (a 2nd signing request from another process is refused), one open session per key across processes',
                  not bad, accepted=False, error=', '.join(bad) or 'r never reaches the user; reuse refused across processes',
                  cases=rows)


TESTS = {f.__name__: isolated(f) for f in (sec_nonce_single_use, sec_nonce_reuse_extracts_key, sec_nonce_state_persisted)}
