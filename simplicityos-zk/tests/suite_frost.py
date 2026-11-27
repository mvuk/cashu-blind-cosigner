"""The co-signer as a FROST panel (integration-frost/, level2-blind/frost/). Picked up by run.py (suite_*.py).

  frost_l0_regtest        Level 0 gate coin on a 2-of-3 ZK panel (regtest, stock captaind): tampered and redirected
                          proofs refused by every member asked; the valid proof verified by each signer and paid
  frost_l1_regtest        Level 1 universal verifier on the panel: two apps, redirect / cross-app / over-cap refused by
                          every member asked, valid spends verified and paid, policy secrets absent from every member
  frost_member_down       from the newest frost-l0 receipt: one member down still signs (t-of-n), below t the
                          wallet's send waits and lands once a member is back
  frost_l2_blind_python   blind FROST (Python members + libsimplicity C engine + libsecp256k1): the panel signs a
                          blinded challenge; RESEARCH (binding factor without msg, level2-blind/frost/frost.py)

The regtest tests run integration-frost/run-frost-l{0,1}.sh when the integration-frost stack is up
(integration-frost/up.sh; ports 19740-19799) and SKIP otherwise. FROST_CELL=zkf-on-3of5 runs them on 3-of-5
(bring that cell up with QS_CELL=zkf-on-3of5). FROST_L2_REUSE=1 reads the newest level2-blind/frost transcript
instead of proving again (2 proofs of 647,257 constraints under the heavy lock).
"""
import glob, json, os, socket, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(HERE, 'out')
FRO = os.path.join(ROOT, 'integration-frost')
L2F = os.path.join(ROOT, 'level2-blind', 'frost')
CELL = os.environ.get('FROST_CELL', 'zkf-on')


def _write(name, t):
    os.makedirs(OUT, exist_ok=True)
    json.dump(t, open(os.path.join(OUT, f'{name}.json'), 'w'), indent=1, default=str)
    return t


def _base(name, level, shows):
    return {'test': name, 'level': level, 'shows': shows, 'blindness': {'hits': [], 'blind': True}}


def _stack_up():
    if not os.path.exists(os.path.join(FRO, 'build', 'shepherd', '.quickstart', 'run', 'stack.json')):
        return False
    try:
        socket.create_connection(('127.0.0.1', 19744), timeout=2).close()     # captaind (offset 580)
        socket.create_connection(('127.0.0.1', 19780 if CELL == 'zkf-on' else 19785), timeout=2).close()   # coordinator
        return True
    except OSError:
        return False


def _from_receipt(t, path, accept_step, t0):
    r = json.load(open(path))
    steps = {s['step']: s for s in r['steps']}
    hits, scanned = [], []
    for s in r['steps']:
        if s['step'].startswith('policy-secret-'):
            scanned.append(s['step'])
            try:
                hits += json.loads(s['detail'])['hits']
            except Exception:
                pass
    t.update({'receipt': path, 'passed': f"{r['passed']}/{r['total']}", 'panel': r['facts'].get('panel'),
              'steps': [f"{s['grade']} {s['step']} (expect {s['expect']}, got {s['got']})" for s in r['steps']],
              'verdict': {'accepted': steps.get(accept_step, {}).get('got') == 'accept', 'ms': (time.time() - t0) * 1000,
                          'error': '' if r['result'] == 'PASS' else '; '.join(s['step'] for s in r['steps'] if s['grade'] != 'PASS')},
              'blindness': {'hits': hits, 'blind': not hits, 'scanned': scanned}, 'pass': r['result'] == 'PASS'})
    return t


def _regtest(name, script, tag, level, shows, accept_step, timeout):
    t = _base(name, level, shows)
    if not _stack_up():
        t.update({'pass': True, 'finding': 'SKIP: the integration-frost regtest stack is not up (integration-frost/up.sh)',
                  'verdict': {'accepted': None, 'ms': 0.0, 'error': 'skipped: no regtest stack'}})
        return _write(name, t)
    t0 = time.time()
    r = subprocess.run(['bash', os.path.join(FRO, script)], capture_output=True, text=True, timeout=timeout,
                       env={**os.environ, 'QS_CELL': CELL})
    rec = [p for p in glob.glob(os.path.join(FRO, 'receipts', f'{tag}-{CELL}-2*.json')) if os.path.getmtime(p) >= t0 - 1]
    if not rec:
        t.update({'pass': False, 'verdict': {'accepted': None, 'ms': (time.time() - t0) * 1000,
                                              'error': 'no receipt: ' + (r.stdout + r.stderr)[-400:]}})
        return _write(name, t)
    return _write(name, _from_receipt(t, sorted(rec)[-1], accept_step, t0))


def frost_l0_regtest():
    return _regtest('frost_l0_regtest', 'run-frost-l0.sh', 'frost-l0', 0,
                    'Groth16 gate coin co-signed by a FROST panel whose every member runs the ZK tier verifier: tampered '
                    'and redirected proofs refused by each member asked; valid proof verified by each signer, bob paid',
                    'valid-proof-member-down', 1800)


def frost_l1_regtest():
    return _regtest('frost_l1_regtest', 'run-frost-l1.sh', 'frost-l1', 1,
                    'universal policy verifier on a FROST panel: redirect, cross-app and over-cap refused by each member '
                    'asked; two apps paid; policy secrets absent from everything every member received',
                    'payroll-to-employee-member-1-down', 3600)


def frost_member_down():
    """Liveness and threshold, from the newest frost-l0 receipt (made by frost_l0_regtest, any run)."""
    name = 'frost_member_down'
    t = _base(name, 0, 'one member down: t-of-n still signs; below t: the send waits, and lands when a member returns')
    rec = sorted(glob.glob(os.path.join(FRO, 'receipts', 'frost-l0-*.json')), key=os.path.getmtime)
    rec = [p for p in rec if 'FAIL' not in os.path.basename(p)]
    if not rec:
        t.update({'pass': True, 'finding': 'SKIP: no frost-l0 receipt yet (run frost_l0_regtest)',
                  'verdict': {'accepted': None, 'ms': 0.0, 'error': 'skipped'}})
        return _write(name, t)
    r = json.load(open(rec[-1]))
    want = [s for s in r['steps'] if s['step'] in ('valid-proof-member-down', 'members-judged-the-bound-view', 'bob-received-50000',
                                                   'below-quorum-send-waits', 'bob-unchanged-below-quorum',
                                                   'pending-send-completed-after-quorum', 'zk2-coin-spent')
            or s['step'].startswith(('signed-without-member-', 'bob-received-second-'))]
    ok = len(want) >= 9 and all(s['grade'] == 'PASS' for s in want)
    t.update({'receipt': rec[-1], 'panel': r['facts'].get('panel'), 'signers_member_down': r['facts'].get('signers_member_down'),
              'signers_quorum_restored': r['facts'].get('signers_quorum_restored'),
              'below_quorum_coordinator': r['facts'].get('below_quorum_coordinator'),
              'steps': [f"{s['grade']} {s['step']} (expect {s['expect']}, got {s['got']}) {s['detail'][:120]}" for s in want],
              'verdict': {'accepted': ok, 'ms': 0.0, 'error': '' if ok else 'missing or failed liveness steps'}, 'pass': ok})
    return _write(name, t)


def frost_l2_blind_python():
    name = 'frost_l2_blind_python'
    t = _base(name, 2, 'RESEARCH: blind FROST, a t-of-n panel signs a blinded challenge; each member runs the verifier on '
                       'the blind view it built itself; BIP340 verifies (libsecp256k1); ROS: one open nonce per member')
    t0 = time.time()
    tx = sorted(glob.glob(os.path.join(L2F, 'build', '*', 'transcript.json')), key=os.path.getmtime)
    if os.environ.get('FROST_L2_REUSE') != '1' or not tx:
        r = subprocess.run([sys.executable, os.path.join(L2F, 'run.py')], capture_output=True, text=True, timeout=3600)
        tx = sorted(glob.glob(os.path.join(L2F, 'build', '*', 'transcript.json')), key=os.path.getmtime)
        if not tx or os.path.getmtime(tx[-1]) < t0:
            t.update({'pass': False, 'verdict': {'accepted': None, 'ms': (time.time() - t0) * 1000,
                                                 'error': (r.stdout + r.stderr)[-500:]}})
            return _write(name, t)
    newest = {}
    for p in tx:                                       # newest transcript per panel shape (2of3, 3of5, ...)
        newest[os.path.basename(os.path.dirname(p)).split('-')[0]] = p
    ds = {k: json.load(open(p)) for k, p in sorted(newest.items())}
    d = ds.get('2of3') or list(ds.values())[-1]
    steps = {s['step']: s for s in d['steps']}
    leaks = sorted({h for x in ds.values() for s in x['steps'] if s['step'] == 'blind-no-secret-in-any-member-transcript'
                    for h in (s.get('detail') or {}).get('leaks', [])})
    ok = all(x['result'] == 'PASS' for x in ds.values())
    t.update({'transcripts': newest, 'passed': {k: f"{x['passed']}/{x['total']}" for k, x in ds.items()},
              'panels': {k: {f: x['facts']['panel'][f] for f in ('t', 'n', 'keygen')} for k, x in ds.items()},
              'signature': {k: x['facts'].get('f2') for k, x in ds.items()}, 'research': d.get('research'),
              'prove': {k: [x['facts'].get('prove_f1', {}).get(f) for f in ('prover', 'prove_s', 'prune_s')] for k, x in ds.items()},
              'steps': {k: [f"{s['grade']} {s['step']} (expect {s['expect']}, got {s['got']})" for s in x['steps']] for k, x in ds.items()},
              'verdict': {'accepted': all({s['step']: s for s in x['steps']}.get('f2-bip340-libsecp256k1', {}).get('got') == 'accept' for x in ds.values()),
                          'ms': (time.time() - t0) * 1000,
                          'error': '' if ok else '; '.join(f"{k}: {s['step']}" for k, x in ds.items() for s in x['steps'] if s['grade'] != 'PASS')},
              'blindness': {'hits': leaks, 'blind': not leaks, 'scanned': 'every member transcript, every member-built view, the envelope'},
              'finding': 'research: binding factor bound to (X, sid, Com, B), not msg; no security proof (frost.py)',
              'pass': ok})
    t['blindness']['hits'] = [{'secret': h} for h in t['blindness']['hits']]
    return _write(name, t)


TESTS = {f.__name__: f for f in (frost_l0_regtest, frost_l1_regtest, frost_member_down, frost_l2_blind_python)}
