#!/usr/bin/env python3
"""Level 2 blind co-signing by a FROST panel, end to end (research prototype; see frost.py's docstring).

    nix develop .. -c python3 frost/run.py [--t 2 --n 3] [--app cashu_melt]

Inputs (read only): level2-blind/build/{bp.zkey, bp_vk.json, blind_policy_js/, prog_<C>.simpl} (the flat
blind_policy circuit and its setup; X is the dealer-shared dev co-signer key, so the circuit is unchanged).
Writes only level2-blind/frost/build/: member nonce stores (state/), views, envelopes, transcript.json.

Steps (each an entry in transcript.json["steps"]):
  f1  all n members commit; the user proves for (c, R) and sends a TAMPERED envelope: every member refuses
  f2  member 2 down: t members commit (the others never asked); the valid proof: each member runs the verifier on
      its own view, signs; shares checked; s' unblinded; BIP340 verifies (Python + libsecp256k1 bip340verify)
  f3  cross-session: f2's (c, envelope) on a fresh session's nonces: every member refuses (its view differs)
  f4  a cheating coordinator alters member 1's own commitment in what member 1 is shown: member 1 refuses
  ros one open nonce per member: while f5 is open, a second session on any overlapping signer set is refused;
      with 2t > n no disjoint signer set exists, so the panel key has one open session at a time
  restart a fresh Member object on the same state dir refuses f2's nonce again (single use survives restarts)
  quorum fewer than t members up: the coordinator opens no nonce and waits
  over-cap: a payment above the policy cap has no proof (witness generation fails)
  blind: m, R', s', the signature, alpha, beta and the destination appear in no member's transcript
"""
import argparse, json, os, shutil, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
L2 = os.path.dirname(HERE)
ROOT = os.path.dirname(L2)
sys.path.insert(0, HERE); sys.path.insert(0, L2)
from frost import *  # noqa
from blind import User, bip341_sighash, sha, challenge  # noqa
import session as S1  # noqa  (APPS, poseidon, limbs, hilo, R_FIELD, COSIGNER_SECRET: user-side helpers)

LB = os.path.join(L2, 'build')
SG = os.path.join(ROOT, 'vendor', 'simple-groth16')
SNARKJS = os.path.join(ROOT, 'toolchain', 'node_modules', '.bin', 'snarkjs')
RAPIDSNARK = os.path.join(ROOT, 'tools', 'rapidsnark', 'bin', 'prover')
PRUNE = os.path.join(ROOT, 'tools', 'btcprune', 'target', 'release', 'btcprune')
EXEC = os.path.join(ROOT, 'tools', 'gateexec', 'target', 'release', 'gateexec')
VERIFY = os.path.join(ROOT, 'tools', 'bip340verify', 'target', 'release', 'bip340verify')
LOCK = os.path.join(os.path.expanduser('~'), 'simplicityos-zk', '.heavy.lock')
ZK_TIER_WU = 60_000


def run(*cmd, env=None):
    r = subprocess.run(list(map(str, cmd)), capture_output=True, text=True, env={**os.environ, **(env or {})})
    if r.returncode:
        raise RuntimeError(f'{os.path.basename(str(cmd[0]))} failed: {(r.stdout + r.stderr)[-600:]}')
    return r.stdout


class heavy:
    def __enter__(self):
        while True:
            try:
                os.mkdir(LOCK); return self
            except FileExistsError:
                time.sleep(5)

    def __exit__(self, *a):
        os.rmdir(LOCK)


def engine(prefix, cmr, view_path):
    """The member's engine run: gateexec = libsimplicity C (Bitcoin jets) at the ZK tier ceiling."""
    v = json.loads(run(EXEC, prefix, cmr, view_path, ZK_TIER_WU).strip())
    v.pop('cosigner_signature', None)
    return v


class UserSide:
    """The wallet: hidden payment, blinding, proof, envelope. Its files are its own (B/<sid>.user.*)."""

    def __init__(self, X, app, B):
        self.X, self.a, self.app, self.B = X, S1.APPS[app], app, B
        self.spk_in = bytes.fromhex('5120') + xb(X)
        self.outs = [(self.a['pay'], bytes.fromhex('5120') + self.a['key'])]
        self.m = bip341_sighash(200_000, self.spk_in, self.outs)
        self.com_salt = os.urandom(32)
        self.com = statement_commitment(self.m, self.com_salt)
        salt = int.from_bytes(sha(self.a['salt']), 'big') % S1.R_FIELD
        kh, kl = S1.hilo(self.a['key'])
        self.C = S1.poseidon([self.a['cap'], int(kh), int(kl), salt])
        self.salt, self.kh, self.kl = salt, kh, kl

    def blind(self, R):
        self.R = R
        self.c, self.st = User(self.X).blind(R, self.m)
        return self.c

    def prove(self, sid):
        p = os.path.join(self.B, sid)
        outpoint = bytes(32) + b'\xff\xff\xff\xff'
        inp = {'value': str(self.a['pay']), 'key': [self.kh, self.kl], 'locktime': '0',
               'shaPrevouts': S1.hilo(sha(outpoint)), 'shaAmounts': S1.hilo(sha((200_000).to_bytes(8, 'little'))),
               'shaSpks': S1.hilo(sha(bytes([len(self.spk_in)]) + self.spk_in)),
               'shaSeqs': S1.hilo(sha((0xffffffff).to_bytes(4, 'little'))),
               'cap': str(self.a['cap']), 'salt': str(self.salt),
               'alpha': S1.limbs(self.st['alpha']), 'beta': S1.limbs(self.st['beta']),
               'R': [S1.limbs(self.R[0]), S1.limbs(self.R[1])], 'c': S1.limbs(self.c)}
        json.dump(inp, open(p + '.input.json', 'w'))
        view = blind_view_tx(self.c, self.R)
        json.dump(view, open(p + '.user_view.json', 'w'), indent=1)
        json.dump({'sighash': view['outputs_hash'], 'values': [str(self.C)]}, open(p + '.leaves.json', 'w'))
        t = time.time()
        run('node', f'{LB}/blind_policy_js/generate_witness.js', f'{LB}/blind_policy_js/blind_policy.wasm', p + '.input.json', p + '.wtns')
        with heavy():   # 647,257 constraints
            if os.path.exists(RAPIDSNARK):
                run(RAPIDSNARK, f'{LB}/bp.zkey', p + '.wtns', p + '.proof.json', p + '.public.json')
                pj = json.load(open(p + '.proof.json')); pj['curve'] = 'bn128'; json.dump(pj, open(p + '.proof.json', 'w'))
                prover = 'rapidsnark'
            else:
                run(SNARKJS, 'groth16', 'prove', f'{LB}/bp.zkey', p + '.wtns', p + '.proof.json', p + '.public.json')
                prover = 'snarkjs'
        prove_s = time.time() - t
        env = {'GROTH_BINDING_JET': 'outputs_hash', 'GROTH_PIN_SIBLINGS': '%064x' % self.C}
        prog = os.path.join(LB, 'prog_%s' % ('%064x' % self.C)[:16])
        if not os.path.exists(prog + '.simpl'):        # not cached by level2-blind: generate our own copy
            prog = os.path.join(self.B, 'prog_%s' % ('%064x' % self.C)[:16])
            if not os.path.exists(prog + '.simpl'):
                run('python3', f'{SG}/tools/groth16_snarkjs.py', 'program', f'{LB}/bp_vk.json', '--values', '1', '--out', prog, env=env)
        run('python3', f'{SG}/tools/groth16_snarkjs.py', 'witness', f'{LB}/bp_vk.json', p + '.proof.json', p + '.public.json',
            '--leaves', p + '.leaves.json', '--out', p, env=env)
        t = time.time()
        pr = json.loads(run(PRUNE, prog + '.simpl', p + '.w0.json', p + '.user_view.json', p).strip().splitlines()[-1])
        pr.update(prove_s=round(prove_s, 1), prover=prover, prune_s=round(time.time() - t, 1))
        return p, pr

    def unblind(self, s):
        return User(self.X).unblind(s, self.st)


def tamper(prefix, out):
    shutil.copy(prefix + '.prog', out + '.prog')
    w = bytearray(open(prefix + '.wit', 'rb').read())
    w[len(w) // 2] ^= 1
    open(out + '.wit', 'wb').write(bytes(w))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--t', type=int, default=2); ap.add_argument('--n', type=int, default=3)
    ap.add_argument('--app', default='cashu_melt'); ap.add_argument('--out', default=None)
    a = ap.parse_args()
    t, n = a.t, a.n
    tag = f'{t}of{n}-{time.strftime("%Y%m%d-%H%M%S")}'
    B = os.path.join(HERE, 'build', tag); os.makedirs(B, exist_ok=True)
    state = os.path.join(B, 'state')
    steps, facts = [], {}
    def step(name, expect, got, detail=''):
        steps.append({'step': name, 'expect': expect, 'got': got, 'grade': 'PASS' if expect == got else 'FAIL', 'detail': detail})
        print(f"{'PASS' if expect == got else 'FAIL'} frost-l2/{name} (expect {expect}, got {got}) {str(detail)[:160]}", flush=True)

    X, xs, Xs = deal(S1.COSIGNER_SECRET, t, n)
    facts['panel'] = {'t': t, 'n': n, 'keygen': 'REGTEST trusted dealer, Shamir shares of the dev co-signer key',
                      'X': xb(X).hex(), 'verifying_shares': {i: ser(P).hex() for i, P in Xs.items()}}
    up = {i: True for i in range(1, n + 1)}
    log = []
    user0 = UserSide(X, a.app, B)
    # the coin's program commitment: the universal verifier with this app's C pinned. Members are configured
    # with its CMR (as a program key commits to it); found by the first prune, checked against level2-blind's.
    members = {}
    def mk(i, cmr):
        return Member(i, xs[i], X, Xs, t, cmr, state, engine, log)
    coord = Coordinator(X, Xs, t, members, lambda i: up[i])

    # ---------------- f1: all members, a tampered proof
    u1 = UserSide(X, a.app, B)
    for i in range(1, n + 1):
        members[i] = mk(i, None)
    B1, R1 = coord.round1('f1', u1.com)
    c1 = u1.blind(R1)
    p1, pr1 = u1.prove('f1')
    CMR = pr1['bitcoin_cmr']
    facts['coin_cmr'] = CMR; facts['policy_commitment_C'] = '%064x' % u1.C; facts['prove_f1'] = pr1
    for i in members:
        members[i].cmr = CMR
    s, info = coord.round2('f1', c1, B1, u1.com, tamper(p1, p1 + '.tampered'), B)
    step('f1-tampered-refused-by-every-member', 'refuse', 'accept' if s is not None else 'refuse', info)
    ok = s is None and sorted(info['refusals']) == list(range(1, n + 1)) and all('engine refused' in v for v in info['refusals'].values())
    step('f1-each-member-ran-its-verifier-and-refused', 'accept', 'accept' if ok else 'refuse', info)

    # ---------------- f2: member 2 down, valid proof, t members sign
    up[2] = False
    u2 = UserSide(X, a.app, B)
    B2, R2 = coord.round1('f2', u2.com)
    facts['f2_signer_set'] = sorted(B2)
    c2 = u2.blind(R2)
    p2, pr2 = u2.prove('f2'); facts['prove_f2'] = pr2
    step('f2-same-coin-cmr', 'accept', 'accept' if pr2['bitcoin_cmr'] == CMR else 'refuse', pr2['bitcoin_cmr'])
    s2, info2 = coord.round2('f2', c2, B2, u2.com, p2, B)
    step(f'f2-member-2-down-panel-signs', 'accept', 'accept' if s2 is not None else 'refuse', info2)
    if s2 is not None:
        sig = u2.unblind(s2)
        facts['f2'] = {'signature': sig.hex(), 'm': u2.m.hex(), 'X': xb(X).hex(), 'signers': info2['signers']}
        step('f2-bip340-python', 'accept', 'accept' if bip340_verify(xb(X), u2.m, sig) else 'refuse')
        v = run(VERIFY, xb(X).hex(), u2.m.hex(), sig.hex()).strip()
        step('f2-bip340-libsecp256k1', 'accept', 'accept' if v == 'true' else 'refuse', v)
        mlog = [e for e in log if e['sid'] == 'f2' and e['op'] == 'sign']
        step('f2-each-signer-ran-the-verifier', 'accept', 'accept' if sorted(e['member'] for e in mlog if e['approved'] and e['verdict']['accepted']) == sorted(B2) else 'refuse',
             [{k: e[k] for k in ('member', 'approved', 'verdict', 'view_outputs_hash')} for e in mlog])
        step('f2-member-2-never-asked', 'accept', 'accept' if not any(e['member'] == 2 and e['sid'] == 'f2' for e in log) else 'refuse')
        # blindness: what the members saw vs the user's secrets
        secrets = {'m': u2.m.hex(), 'Rp_x': xb(u2.st['Rp']).hex(), 's_prime': sig[32:].hex(), 'signature': sig.hex(),
                   'alpha': '%064x' % u2.st['alpha'], 'beta': '%064x' % u2.st['beta'], 'dest_key': u2.a['key'].hex()}
        seen = (json.dumps(log) + open(p2 + '.prog', 'rb').read().hex() + open(p2 + '.wit', 'rb').read().hex()
                + ''.join(open(os.path.join(B, f)).read() for f in os.listdir(B) if '.member-' in f)).lower()
        leaks = [k for k, v in secrets.items() if v.lower() in seen]
        step('blind-no-secret-in-any-member-transcript', 'accept', 'accept' if not leaks else 'refuse', {'leaks': leaks})
    up[2] = True

    # ---------------- f3: cross-session replay of f2's proof on fresh nonces
    u3 = UserSide(X, a.app, B)
    B3, R3 = coord.round1('f3', u3.com)
    s3, info3 = coord.round2('f3', c2, B3, u3.com, p2, B)
    ok = s3 is None and sorted(info3['refusals']) == sorted(B3)
    step('f3-cross-session-proof-refused-by-every-member', 'refuse', 'accept' if s3 is not None else 'refuse', info3)
    step('f3-every-asked-member-refused', 'accept', 'accept' if ok else 'refuse')

    # ---------------- f4: the coordinator alters member 1's own commitment in what it shows member 1
    u4 = UserSide(X, a.app, B)
    B4, R4 = coord.round1('f4', u4.com)
    s4, info4 = coord.round2('f4', u4.blind(R4), B4, u4.com, p2, B, tamper_B_for=1)
    step('f4-altered-commitment-refused-by-member-1', 'refuse', 'accept' if s4 is not None else 'refuse', info4)
    step('f4-member-1-refused-before-engine', 'accept', 'accept' if 'own commitment' in info4['refusals'].get(1, '') else 'refuse', info4['refusals'].get(1))

    # ---------------- ROS: one open nonce per member, so one open session per panel key when 2t > n
    u5 = UserSide(X, a.app, B)
    B5, R5 = coord.round1('f5', u5.com, want=list(range(1, t + 1)))
    blocked = []
    import itertools
    for Sset in itertools.combinations(range(1, n + 1), t):
        try:
            coord.round1('f5x-' + ''.join(map(str, Sset)), u5.com, want=list(Sset))
            blocked.append((Sset, 'OPENED'))
        except NonceRefused as ex:
            blocked.append((Sset, 'refused'))
    disjoint = [S for S, r in blocked if r == 'OPENED']
    step('ros-second-concurrent-session-refused', 'accept', 'accept' if not disjoint else 'refuse',
         {'open': 'f5 on ' + str(sorted(B5)), 'other_signer_sets': [f'{list(S)}: {r}' for S, r in blocked],
          'max_concurrent_sessions_per_panel_key': n // t})
    for i in B5:
        members[i].abort('f5')
    for S, r in blocked:
        if r == 'OPENED':
            for i in S: members[i].abort('f5x-' + ''.join(map(str, S)))
    after = {i: members[i].store.open_sessions() for i in members}
    step('ros-aborted-nonces-burned-unsigned', 'accept', 'accept' if not any(after.values()) else 'refuse', after)

    # ---------------- restart: a fresh member process on the same state dir
    i0 = facts['f2_signer_set'][0] if 'f2_signer_set' in facts else 1
    fresh = mk(i0, CMR)
    try:
        fresh.sign('f2', c2, B2, u2.com, p2, B)
        step('restart-reused-nonce-refused', 'refuse', 'accept')
    except PermissionError as ex:
        step('restart-reused-nonce-refused', 'refuse', 'refuse', str(ex))
    used = json.load(open(os.path.join(state, f'{xb(X).hex()}-m{i0}.json')))
    facts['member_store_example'] = {'path': f'state/{xb(X).hex()[:16]}…-m{i0}.json', 'used': sorted(used['used']), 'open': sorted(used['open'])}

    # ---------------- quorum: fewer than t up
    for i in range(t, n + 1):
        up[i] = False
    try:
        coord.round1('f6', u5.com)
        step('below-quorum-waits', 'refuse', 'accept')
    except Down as ex:
        opened = {i: members[i].store.open_sessions() for i in members}
        step('below-quorum-waits', 'refuse', 'refuse', f'{ex}; open nonces {opened}')
    for i in up: up[i] = True

    # ---------------- over cap: no proof exists
    try:
        uo = UserSide(X, 'payroll_over', B)
        uo.blind(R2)   # any R: the policy fails before the proof
        uo.prove('over')
        step('over-cap-has-no-proof', 'refuse', 'accept')
    except RuntimeError as ex:
        step('over-cap-has-no-proof', 'refuse', 'refuse', str(ex)[-160:])

    res = 'PASS' if all(s['grade'] == 'PASS' for s in steps) else 'FAIL'
    out = {'format': 'simplicityos-zk/frost-l2-blind/v1', 'level': 'python + libsimplicity C engine (gateexec) + libsecp256k1',
           'result': res, 'passed': sum(s['grade'] == 'PASS' for s in steps), 'total': len(steps),
           'research': 'binding factor without msg (bound to B, sid, X, Com); no security proof; dealer keys; see frost.py',
           'steps': steps, 'facts': facts, 'member_transcript': log}
    json.dump(out, open(os.path.join(B, 'transcript.json'), 'w'), indent=1)
    if a.out:
        json.dump(out, open(a.out, 'w'), indent=1)
    print(f'RESULT {res}: {out["passed"]}/{out["total"]} steps; {B}/transcript.json')
    return 0 if res == 'PASS' else 1


if __name__ == '__main__':
    sys.exit(main())
