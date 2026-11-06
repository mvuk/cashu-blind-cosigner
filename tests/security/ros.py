"""The ROS attack on blind Schnorr (Benhamouda, Lepoint, Loss, Orrù, Raykova, "On the (in)security of ROS",
Eurocrypt 2021), run on secp256k1 against level2-blind/blind.py's CoSigner.

With l >= 256 sessions open at once, a user who may pick its challenges after seeing all the nonces gets
l + 1 valid BIP340 signatures from l signing sessions; the extra one is on a message of its choice.

    sessions   R_1..R_l  (the co-signer's nonces, all open)
    per i      two candidate challenges c_i^0 != c_i^1 (here honestly blinded: c = H(R + aG + bX, X, m) + b
               for a policy-compliant m, so EACH query is well formed)
    rho_i      = 2^(i-1) / (c_i^1 - c_i^0)
    forgery    R* = sum rho_i R_i,   target t = H(R*x, X, m*)  (negated if R* has odd y)
    bits       b_i = bit i of  t - sum rho_i c_i^0  (< n < 2^256, so 256 bits suffice)
    queries    c_i^(b_i);  s* = sum rho_i s_i  ->  s* G = R* + t X

This is a demonstration on our code, not a security analysis. What it shows:
  1. plain blind Schnorr (the co-signer signs any c) is forgeable: sec_ros_plain_blind_schnorr;
  2. a FREELY chosen c (anything not of the form H(R + aG + bX, X, m) + b) has no witness in the level-2
     circuit, so a co-signer that demands the proof refuses it: sec_ros_free_c_no_witness;
  3. BUT the BLLOR queries above are well formed, so the level-2 proof as built does NOT stop this attack
     when the co-signer keeps >= 256 nonces open: sec_ros_wellformed_queries (a FINDING);
  4. what does stop it, as illustrations: one open nonce at a time (sec_ros_sequential_cosigner), or binding
     the user to (m, a, b) BEFORE it sees R (sec_ros_commit_first_cosigner), the ordering a Fuchsbauer–Wolf
     style extraction argument needs (our reading; check against ePrint 2022/1676).
"""
import hashlib, time
from zkt.common import DetRng, bip340verify, merkle_root, result, sha     # (puts level2-blind on sys.path)
import blind
from blind import G, N, add, mul, xb, challenge, bip340_verify, CoSigner
from zkt import l2model as M, witness

ELL = 256
POLICY = M.S.APPS['payroll']                    # the coin's hidden policy: <= 50,000 sat to employee-7
THIEF = sha(b'thief')


def compliant_message(i, b):
    return M.message(1_000 + 2 * i + b, POLICY['key'])


def forged_message():
    """The whole coin to a key the policy does not allow: violates the cap and the destination."""
    return M.message(200_000, THIEF)


def wellformed(R, c, w):
    """The level-2 relation, in Python (what the proof convinces the co-signer of): c = H(R'x, X, m) + beta,
    R' = R + alpha G + beta X with even y, m the sighash of a payment within the coin's policy."""
    if w['value'] > POLICY['cap'] or w['key'] != POLICY['key']:
        return False
    Rp = add(add(R, mul(w['alpha'], G)), mul(w['beta'], M.X))
    if Rp is None or Rp[1] % 2:
        return False
    return c == (challenge(xb(Rp), xb(M.X), M.message(w['value'], w['key'])) + w['beta']) % N


_OS_RND = blind.rnd


def seeded(co_rng):
    """Make blind.CoSigner.commit draw its nonces from a seeded RNG (reproducible transcripts). Undone after
    each test by `isolated`, so tests that run later in the same process get blind.py's OS randomness."""
    blind.rnd = lambda: co_rng.scalar(N)


def isolated(f):
    import functools

    @functools.wraps(f)
    def run():
        try:
            return f()
        finally:
            blind.rnd = _OS_RND
    return run


def bllor(co, rng, approve_with, ell=ELL):
    """Run the attack against `co`. approve_with(i, R_i, c, witness) is what the co-signer checks before
    signing. Returns the attack transcript."""
    t0 = time.time()
    Rs = [co.commit(i) for i in range(ell)]                       # 1. all l nonces open at once
    cand = []
    for i, R in enumerate(Rs):                                    # 2. two well-formed candidates per session
        pair = []
        for b in (0, 1):
            value = 1_000 + 2 * i + b
            m = compliant_message(i, b)
            a, be, Rp, c = M.blind_for(R, m, rng)
            pair.append(dict(c=c, alpha=a, beta=be, Rp=Rp, m=m, value=value, key=POLICY['key']))
        assert pair[0]['c'] != pair[1]['c']
        cand.append(pair)
    rho = [pow(2, i, N) * pow(cand[i][1]['c'] - cand[i][0]['c'], -1, N) % N for i in range(ell)]
    Rstar = None
    for i in range(ell):
        Rstar = add(Rstar, mul(rho[i], Rs[i]))
    mstar = forged_message()
    e_star = challenge(xb(Rstar), xb(co.X), mstar)
    odd = Rstar[1] % 2 == 1
    target = (-e_star) % N if odd else e_star
    d = (target - sum(r * cp[0]['c'] for r, cp in zip(rho, cand))) % N
    bits = [(d >> i) & 1 for i in range(ell)]
    solvable = d < 2 ** ell
    sigs, refused = [], 0
    s_list = []
    for i in range(ell):                                          # 3. query the chosen candidate
        q = cand[i][bits[i]]
        try:
            s = co.sign(i, q['c'], approve=lambda c, i=i, q=q: approve_with(i, Rs[i], c, q))
        except PermissionError:
            refused += 1
            s_list.append(None)
            continue
        s_list.append(s)
        sigs.append((q['m'], xb(q['Rp']) + ((s + q['alpha']) % N).to_bytes(32, 'big')))
    forged = None
    if refused == 0:
        sstar = sum(r * s for r, s in zip(rho, s_list)) % N
        if odd:
            sstar = (-sstar) % N
        forged = (mstar, xb(Rstar) + sstar.to_bytes(32, 'big'))
    Xx = xb(co.X)
    ok_sigs = sum(bip340_verify(Xx, m, s) for m, s in sigs)
    forged_py = forged is not None and bip340_verify(Xx, *forged)
    forged_lib = forged is not None and bip340verify(Xx.hex(), forged[0].hex(), forged[1].hex())
    return {
        'sessions': ell, 'signing_queries_answered': ell - refused, 'refused': refused, 'bits_fit': solvable,
        'valid_session_signatures': ok_sigs,
        'forged_message': mstar.hex(), 'forged_signature': forged[1].hex() if forged else None,
        'forged_pays': '200,000 sat to SHA256("thief") (cap 50,000, allowed key employee-7)',
        'forgery_verifies_python': forged_py, 'forgery_verifies_libsecp256k1': forged_lib,
        'signatures_obtained': ok_sigs + int(forged_lib), 'seconds': round(time.time() - t0, 1),
        '_cand': cand, '_Rs': Rs, '_bits': bits,
    }


def public(tr):
    return {k: v for k, v in tr.items() if not k.startswith('_')}


def sec_ros_plain_blind_schnorr():
    seeded(DetRng(b'ros/plain/cosigner'))
    co = M.cosigner()
    tr = bllor(co, DetRng(b'ros/plain/user'), lambda i, R, c, w: True)
    ok = tr['forgery_verifies_libsecp256k1'] and tr['valid_session_signatures'] == ELL
    return result('sec_ros_plain_blind_schnorr', 2, 'security',
                  f'plain blind Schnorr: {ELL} concurrent sessions -> {ELL}+1 BIP340 signatures; the extra one pays the whole coin to the attacker',
                  ok, accepted=tr['forgery_verifies_libsecp256k1'], ms=tr['seconds'] * 1000, attack=public(tr))


def sec_ros_free_c_no_witness():
    """The attacker's first idea: ask for c chosen to make a forgery work (a ROS solution with free c's, or
    simply c = H(R, X, m*) for a policy-violating m*). Neither has a witness."""
    rng = DetRng(b'ros/free-c')
    inst = M.instance('payroll', rng)
    free_c = rng.scalar(N)                                  # stands for any value not of the form H(..) + beta
    g1 = witness.run('blind_policy', dict(inst['input'], c=M.S.limbs(free_c)))
    # c = H(R'x, X, m*) + beta for the forged message, but the witness has to state m*'s payment: over the cap
    mstar_inst = M.instance('payroll', rng, value=200_000, key=THIEF)
    g2 = witness.run('blind_policy', mstar_inst['input'])
    ok = (not g1['ok'] and g1['template'] == 'BlindPolicy' and 'md.mod[i] === c[i]' in g1['source']
          and not g2['ok'] and 'le.out === 1' in (g2['source'] or ''))
    return result('sec_ros_free_c_no_witness', 2, 'security',
                  'a freely chosen c, or an honest c for a policy-violating m*, has no witness: the co-signer never sees a valid proof for it',
                  ok, accepted=False, error='no witness', free_c=hex(free_c),
                  free_c_fails_at={k: g1.get(k) for k in ('template', 'file', 'line', 'source')},
                  forged_m_fails_at={k: g2.get(k) for k in ('template', 'file', 'line', 'source')})


def sec_ros_wellformed_queries():
    """The same attack, but the co-signer signs only after checking the level-2 relation for every query
    (in Python here; one sampled query also runs through the real circuit)."""
    seeded(DetRng(b'ros/wellformed/cosigner'))
    co = M.cosigner()
    checked = []

    def approve(i, R, c, w):
        ok = wellformed(R, c, w)
        checked.append(ok)
        return ok
    tr = bllor(co, DetRng(b'ros/wellformed/user'), approve)
    # one sampled query through the real circuit: the witness exists, and its root is exactly what the
    # co-signer's program expects for ITS view (c_i, R_i) and the coin's pinned commitment C
    i = 7
    q = tr['_cand'][i][tr['_bits'][i]]
    R = tr['_Rs'][i]
    C = M.commitment(POLICY['cap'], POLICY['key'], M.salt_of(POLICY['salt']))
    inp = M.circuit_input(q['value'], q['key'], 0, M.OUTPOINT, POLICY['cap'], M.salt_of(POLICY['salt']),
                          q['alpha'], q['beta'], R, q['c'])
    g = witness.run('blind_policy', inp)
    circuit_ok = g['ok'] and g['root'] == merkle_root(M.leaf0(q['c'], R), C)
    attack_worked = tr['forgery_verifies_libsecp256k1'] and all(checked) and len(checked) == ELL
    return result('sec_ros_wellformed_queries', 2, 'security',
                  'BLLOR with every query well formed (the level-2 relation holds; sampled query proven in the real circuit): '
                  'the forgery still verifies, so the proof alone does not stop concurrent-session ROS',
                  attack_worked and circuit_ok, accepted=tr['forgery_verifies_libsecp256k1'], ms=tr['seconds'] * 1000,
                  finding=('level 2 accepts c after handing out R, with no prior commitment to (m, alpha, beta): a user with '
                           '>= 256 open sessions gets a 257th signature on any message, bypassing the policy. Needs either '
                           'one open nonce per key at a time, or the commit-before-nonce step (FW24 style).'),
                  attack=public(tr), queries_wellformed=sum(checked),
                  sampled_query={'session': i, 'circuit_witness': g['ok'], 'root_matches_cosigner_view': circuit_ok})


class SequentialCoSigner(CoSigner):
    """At most one open nonce: commit() refuses while a session is unfinished."""
    def commit(self, sid):
        if self.sessions:
            raise PermissionError('a session is already open')
        return super().commit(sid)


def sec_ros_sequential_cosigner():
    seeded(DetRng(b'ros/sequential/cosigner'))
    co = SequentialCoSigner(M.S.COSIGNER_SECRET)
    try:
        bllor(co, DetRng(b'ros/sequential/user'), lambda *a: True)
        blocked, err = False, ''
    except PermissionError as e:
        blocked, err = True, str(e)
    opened = len(co.sessions)
    return result('sec_ros_sequential_cosigner', 2, 'security',
                  'illustration: a co-signer with one open nonce at a time cannot be driven into the l-session attack '
                  '(it refuses the 2nd nonce); sequential blind Schnorr has a security argument, concurrent does not',
                  blocked and opened == 1, accepted=False, error=err, nonces_open_when_refused=opened)


class CommitFirstCoSigner(CoSigner):
    """The user binds itself to (m, alpha, beta) with a hash commitment BEFORE it receives R; at sign time the
    co-signer recomputes c from the opening and R (in the real system: inside the proof, opening the
    commitment, with an encryption for extraction)."""
    def open(self, sid, com):
        self.coms = getattr(self, 'coms', {})
        self.coms[sid] = com
        return self.commit(sid)

    def sign_opened(self, sid, R, c, opening):
        def approve(c):
            if hashlib.sha256(repr(sorted(opening.items())).encode()).digest() != self.coms[sid]:
                return False
            return wellformed(R, c, opening)
        return self.sign(sid, c, approve)


def sec_ros_commit_first_cosigner():
    """Same attacker, but it must commit per session before seeing R_i. It commits to candidate 0 (it cannot
    know yet which bit it will need), sees all R's, solves for the bits, and asks for c_i^(b_i): every
    query with b_i = 1 no longer matches its commitment, and with only the committed c's the forgery fails."""
    seeded(DetRng(b'ros/commit-first/cosigner'))
    co = CommitFirstCoSigner(M.S.COSIGNER_SECRET)
    rng = DetRng(b'ros/commit-first/user')
    ell, openings, Rs = ELL, [], []
    for i in range(ell):
        # alpha, beta and m fixed now; c will be determined by R once it arrives
        w = {'alpha': rng.scalar(N), 'beta': rng.scalar(N), 'value': 1_000 + 2 * i, 'key': POLICY['key']}
        openings.append(w)
        Rs.append(co.open(i, hashlib.sha256(repr(sorted(w.items())).encode()).digest()))
    # the attacker would need two candidates per session; it has exactly one c per session (and an odd R'
    # simply makes that session unusable)
    cs = []
    for R, w in zip(Rs, openings):
        Rp = add(add(R, mul(w['alpha'], G)), mul(w['beta'], M.X))
        cs.append((challenge(xb(Rp), xb(M.X), M.message(w['value'], w['key'])) + w['beta']) % N)
    alt = []   # what it would have liked to ask: a second, uncommitted candidate per session
    for i, R in enumerate(Rs):
        a, b, Rp, c = M.blind_for(R, compliant_message(i, 1), rng)
        alt.append(dict(alpha=a, beta=b, value=1_000 + 2 * i + 1, key=POLICY['key'], c=c))
    refused = 0
    for i in range(4):     # a few uncommitted queries are enough to show the refusal
        try:
            co.sign_opened(i, Rs[i], alt[i]['c'], {k: alt[i][k] for k in ('alpha', 'beta', 'value', 'key')})
        except PermissionError:
            refused += 1
    return result('sec_ros_commit_first_cosigner', 2, 'security',
                  'illustration: when (m, alpha, beta) are committed before R, each session admits ONE challenge, so '
                  'the attacker has no per-session choice to solve the ROS equation with; uncommitted candidates are refused',
                  refused == 4, accepted=False, error=f'{refused}/4 uncommitted candidate challenges refused',
                  note='illustrates the ordering only; the security argument (extraction, NIZK soundness) is for the cryptographer (DESIGN.md §6 Q3)')


TESTS = {f.__name__: isolated(f) for f in (sec_ros_plain_blind_schnorr, sec_ros_free_c_no_witness, sec_ros_wellformed_queries,
                                 sec_ros_sequential_cosigner, sec_ros_commit_first_cosigner)}
