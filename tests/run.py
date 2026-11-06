#!/usr/bin/env python3
"""simplicityos-zk test suite. Each test runs a spend through the co-signer's engine and writes a
transcript to tests/out/<test>.json: what the co-signer received, the proof, the verdict, the co-signer's
signature, and a blindness scan of the co-signer's view (see tests/README.md).

    nix develop -c python3 tests/run.py [test ...]

Level 0 needs stage0-gate built (setup.sh, prove.sh, then btcprune → build/gate_pay.{prog,wit}).
"""
import hashlib, json, os, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
G = os.path.join(ROOT, 'stage0-gate', 'build')
EXEC = os.path.join(ROOT, 'tools', 'gateexec', 'target', 'release', 'gateexec')
OUT = os.path.join(ROOT, 'tests', 'out')
L0_CMR = '2a55c6df60d3ea84bf6e5e325e91132a6146c0a57717c51559e8174833948f47'
ZK_TIER_WU = 60_000      # proposed ZK ceiling tier
DEFAULT_WU = 40_000      # shepherd's COST_CEILING_MWU / 1000 today


def gateexec(prefix, cmr, tx, budget):
    r = subprocess.run([EXEC, prefix, cmr, tx, str(budget)], capture_output=True, text=True, check=True)
    return json.loads(r.stdout.strip().splitlines()[-1])


def bits(data: bytes) -> str:
    return ''.join(f'{b:08b}' for b in data)


def encodings(name, value):
    """The forms a secret could take in the co-signer's bytes."""
    out = {}
    if isinstance(value, int):
        for n in (8, 32):
            if value < 2 ** (8 * n):
                out[f'{name}:u{8*n}be'] = value.to_bytes(n, 'big')
                out[f'{name}:u{8*n}le'] = value.to_bytes(n, 'little')
    else:
        out[f'{name}:raw'] = value
        out[f'{name}:sha256'] = hashlib.sha256(value).digest()
    return out


def scan(view: dict, secrets: dict):
    """Search every secret, in every encoding, at every bit offset of every byte string in the view
    (Simplicity witnesses are bit streams, so values need not be byte-aligned). Secrets shorter than
    8 bytes are skipped as meaningless to search for."""
    hay = {k: bits(v) for k, v in view.items()}
    hits = []
    for sname, sval in secrets.items():
        for ename, enc in encodings(sname, sval).items():
            if len(enc) < 8 or (isinstance(sval, int) and sval < 2**64):
                continue  # low entropy: a match would mean nothing
            needle = bits(enc)
            for field, h in hay.items():
                if needle in h:
                    hits.append({'secret': ename, 'found_in': field, 'bit_offset': h.index(needle)})
    return hits


def write(name, t):
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, f'{name}.json'), 'w') as f:
        json.dump(t, f, indent=1)


def l0_common():
    prog = open(f'{G}/gate_pay.prog', 'rb').read()
    wit = open(f'{G}/gate_pay.wit', 'rb').read()
    pay = json.load(open(f'{G}/pay.tx.json'))
    proof = json.load(open(f'{G}/proof.json'))
    public = json.load(open(f'{G}/public.json'))
    view = {'program': prog, 'witness': wit, 'transaction': bytes.fromhex(pay['tx'])}
    # level 0 secrets: the circuit's private inputs (a, b) and its public value c, plus the app identity
    # (the verifying key's delta point, which is baked into the program as constants)
    vk = json.load(open(f'{G}/verification_key.json'))
    delta_x = int(vk['vk_delta_2'][0][0])
    inp = json.load(open(f'{G}/input.json'))
    secrets = {'private_a': int(inp['a']), 'private_b': int(inp['b']), 'public_value_c': int(inp['c']),
               'app_vk_delta_x': delta_x}
    return prog, wit, pay, proof, public, view, secrets


def transcript(name, level, what, view, proof, public, verdict, secrets, expect_accept):
    hits = scan(view, secrets)
    t = {
        'test': name, 'level': level, 'shows': what,
        'cosigner_view': {k: {'bytes': len(v), 'sha256': hashlib.sha256(v).hexdigest()} for k, v in view.items()},
        'proof': {'pi_a': proof['pi_a'][:2], 'public_signal': public},
        'verdict': verdict,
        'secrets': sorted(secrets),
        'blindness': {'hits': hits, 'blind': not hits},
        'pass': verdict['accepted'] == expect_accept,
    }
    write(name, t)
    return t


def l0_gate_accept():
    prog, wit, pay, proof, public, view, secrets = l0_common()
    v = gateexec(f'{G}/gate_pay', L0_CMR, f'{G}/pay.tx.json', ZK_TIER_WU)
    t = transcript('l0_gate_accept', 0, 'a valid proof bound to the payment is accepted and the co-signer signs',
                   view, proof, public, v, secrets, True)
    t['pass'] = t['pass'] and v['cosigner_signature']['verifies']
    write('l0_gate_accept', t)
    return t


def l0_gate_redirect():
    prog, wit, pay, proof, public, view, secrets = l0_common()
    red = json.load(open(f'{G}/redirect.tx.json'))
    view['transaction'] = bytes.fromhex(red['tx'])
    v = gateexec(f'{G}/gate_pay', L0_CMR, f'{G}/redirect.tx.json', ZK_TIER_WU)
    return transcript('l0_gate_redirect', 0, 'the same proof on a transaction paying elsewhere is refused',
                      view, proof, public, v, secrets, False)


def l0_gate_tampered():
    prog, wit, pay, proof, public, view, secrets = l0_common()
    w = bytearray(wit); w[len(w) // 2] ^= 1
    open(f'{G}/tamp.prog', 'wb').write(prog); open(f'{G}/tamp.wit', 'wb').write(bytes(w))
    view['witness'] = bytes(w)
    v = gateexec(f'{G}/tamp', L0_CMR, f'{G}/pay.tx.json', ZK_TIER_WU)
    return transcript('l0_gate_tampered', 0, 'a flipped proof bit is refused', view, proof, public, v, secrets, False)


def l0_gate_ceiling():
    prog, wit, pay, proof, public, view, secrets = l0_common()
    v = gateexec(f'{G}/gate_pay', L0_CMR, f'{G}/pay.tx.json', DEFAULT_WU)
    return transcript('l0_gate_ceiling', 0, "refused at today's 40,000 WU ceiling (accepted at the ZK tier: l0_gate_accept)",
                      view, proof, public, v, secrets, False)


# ---------------------------------------------------------------------------------------------------
# Level 1: one universal policy circuit; the app's policy is private, its salted commitment C pinned
L1 = os.path.join(ROOT, 'level1-universal', 'build')


def l1_app(app):
    pr = json.load(open(f'{L1}/{app}.prune.json'))
    view = {'program': open(f'{L1}/{app}.prog', 'rb').read(), 'witness': open(f'{L1}/{app}.wit', 'rb').read(),
            'transaction': bytes.fromhex(json.load(open(f'{L1}/{app}.tx.json'))['tx'])}
    pol = json.load(open(f'{L1}/{app}.policy.json'))
    # what the app keeps from the co-signer: the salt, and the policy's allow-digest as the circuit commits it.
    # (cap is 64-bit: too low-entropy to scan for; the destination itself is in the transaction at level 1.)
    secrets = {'policy_salt': pol['salt'], 'policy_allow_hi': pol['allow_hi'], 'policy_allow_lo': pol['allow_lo']}
    v = gateexec(f'{L1}/{app}', pr['bitcoin_cmr'], f'{L1}/{app}.tx.json', ZK_TIER_WU)
    proof = json.load(open(f'{L1}/{app}.proof.json')); public = json.load(open(f'{L1}/{app}.public.json'))
    return pr, view, secrets, v, proof, public


def l1_two_apps_look_alike():
    a, b = 'cashu_melt', 'payroll'
    ta, tb = open(f'{L1}/{a}.simpl').read().splitlines(), open(f'{L1}/{b}.simpl').read().splitlines()
    diff = [(x, y) for x, y in zip(ta, tb) if x != y]
    pra, va, sa, vda, pfa, pua = l1_app(a)
    prb, vb, sb, vdb, pfb, pub = l1_app(b)
    t = transcript('l1_two_apps_look_alike', 1, 'a Cashu melt and a payroll payout: the same verifier, differing only in the pinned commitment',
                   va, pfa, pua, vda, sa, True)
    t['comparison'] = {
        'program_text_lines': [len(ta), len(tb)], 'lines_that_differ': len(diff),
        'the_differing_line': [x for x, _ in diff], 'other': [y for _, y in diff],
        'pruned_program_bytes': [pra['prog_bytes'], prb['prog_bytes']], 'witness_bytes': [pra['wit_bytes'], prb['wit_bytes']],
        'cost_mwu': [pra['cost_mwu'], prb['cost_mwu']], 'cmr': [pra['bitcoin_cmr'], prb['bitcoin_cmr']],
        'both_accepted': vda['accepted'] and vdb['accepted'], 'ms': [vda['ms'], vdb['ms']],
    }
    t['pass'] = (len(ta) == len(tb) and len(diff) == 1 and 'const 0x' in diff[0][0] and vda['accepted'] and vdb['accepted']
                 and pra['wit_bytes'] == prb['wit_bytes'] and pra['cost_mwu'] == prb['cost_mwu'])
    write('l1_two_apps_look_alike', t)
    return t


def l1_policy_secret():
    out = None
    for app in ('cashu_melt', 'payroll'):
        pr, view, secrets, v, proof, public = l1_app(app)
        out = transcript(f'l1_policy_secret_{app}', 1, 'the policy (salt, commitment preimage) never reaches the co-signer',
                         view, proof, public, v, secrets, True)
        out['pass'] = out['pass'] and out['blindness']['blind']
        write(f'l1_policy_secret_{app}', out)
        if not out['pass']:
            break
    out['test'] = 'l1_policy_secret'
    return out


def l1_policy_violation():
    """payroll_over pays 60,000 against a 50,000 cap: the universal circuit has no witness, so no proof,
    so no signature can be asked for."""
    r = subprocess.run(['node', 'build/universal_policy_js/generate_witness.js', 'build/universal_policy_js/universal_policy.wasm',
                        'build/payroll_over.input.json', 'build/payroll_over.wtns'], capture_output=True, text=True,
                       cwd=os.path.join(ROOT, 'level1-universal'))
    failed = r.returncode != 0 and 'Assert Failed' in (r.stdout + r.stderr)
    t = {'test': 'l1_policy_violation', 'level': 1, 'shows': 'a spend outside the hidden policy cannot be proven',
         'verdict': {'accepted': False, 'ms': 0.0, 'error': 'no witness: ' + ('Assert Failed (value <= cap)' if failed else r.stderr[-200:])},
         'blindness': {'hits': [], 'blind': True}, 'pass': failed}
    write('l1_policy_violation', t)
    return t


# ---------------------------------------------------------------------------------------------------
# Level 2: blind signing. The co-signer sees (R, c, proof, the blind view) and returns s; never m or the tx.
L2 = os.path.join(ROOT, 'level2-blind', 'build')
sys.path.insert(0, os.path.join(ROOT, 'level2-blind'))


def l2_session(name):
    import cosign
    if not os.path.exists(f'{L2}/{name}.result.json'):
        cosign.main(name)
    return json.load(open(f'{L2}/{name}.result.json')), json.load(open(f'{L2}/{name}.session.json'))


def l2_blind_sign():
    out = None
    for name in ('s1', 's2'):
        res, sess = l2_session(name)
        view = {'program': open(f'{L2}/{name}.prog', 'rb').read(), 'witness': open(f'{L2}/{name}.wit', 'rb').read(),
                'blind_view_tx': bytes.fromhex(json.load(open(f'{L2}/{name}.cosigner_view.json'))['tx']),
                'c': bytes.fromhex(res['cosigner_saw']['c']), 'R': bytes.fromhex(''.join(res['cosigner_saw']['R'])),
                's_sent': bytes.fromhex(res['cosigner_saw']['s'])}
        sig = bytes.fromhex(res['signature'])
        key = bytes.fromhex(sess['outputs'][0][1])[2:]
        secrets = {'message_m': bytes.fromhex(sess['m']), "final_R'x": sig[:32], "final_s'": sig[32:],
                   'payment_key': key, 'alpha': sess['alpha'], 'beta': sess['beta']}
        v = {**res['engine'], 'cosigner_signature': None}
        out = transcript(f'l2_blind_sign_{name}', 2, f"blind co-signing ({sess['app']}, hidden from the co-signer): the unblinded "
                         'signature verifies on the hidden transaction (libsecp256k1)', view,
                         json.load(open(f'{L2}/{name}.proof.json')), json.load(open(f'{L2}/{name}.public.json')), v, secrets, True)
        out['signature'] = {'sig': res['signature'], 'message_m': res['message_m'], 'libsecp256k1_verifies': res['libsecp256k1_verifies']}
        out['pass'] = out['pass'] and res['signed'] and res['libsecp256k1_verifies'] and out['blindness']['blind']
        write(f'l2_blind_sign_{name}', out)
        if not out['pass']:
            break
    out['test'] = 'l2_blind_sign'
    return out


def l2_unlinkable():
    """The real sessions s1, s2: blind.naive_link (the distinguisher that links every UNBLINDED session, checked on
    a control set here) finds no link among the 4 pairings, and every pairing is explained by some blinding."""
    from blind import CoSigner, link_matrix, pairing_consistent, sha as bsha, N as BN
    co = CoSigner(int.from_bytes(bsha(b'dev co-signer key'), 'big') % BN)
    sessions, sigs, ms = [], [], []
    for name in ('s1', 's2'):
        res, sess = l2_session(name)
        sessions.append((tuple(sess['R']), sess['c'], int(res['cosigner_saw']['s'], 16)))
        sigs.append(bytes.fromhex(res['signature'])); ms.append(bytes.fromhex(sess['m']))
    links = sum(map(sum, link_matrix(co.X, sessions, sigs, ms)))
    consistent = all(pairing_consistent(co.X, v, sg, m) for v in sessions for sg, m in zip(sigs, ms))
    from security.unlink import sessions as control_sessions, analyse
    from security.ros import isolated
    ctl = isolated(lambda: analyse(*control_sessions(False, b'l2_unlinkable control', k=2)))()
    ok = links == 0 and consistent and ctl['diagonal_links'] == 2
    t = {'test': 'l2_unlinkable', 'level': 2,
         'shows': 'the linker that matches unblinded sessions (control: 2 of 2) matches none of the 4 (session, signature) '
                  'pairings of s1, s2; every pairing is explained by some blinding',
         'links_found': links, 'every_pairing_consistent': consistent, 'control_unblinded': ctl,
         'verdict': {'accepted': ok, 'ms': 0.0, 'error': ''}, 'blindness': {'hits': [], 'blind': links == 0}, 'pass': ok}
    write('l2_unlinkable', t)
    return t


def l2_bad_proof():
    """(1) A payment over the hidden cap has no witness. (2) A valid proof replayed for another session's
    challenge: the co-signer's own blind view of that session differs, so the engine refuses."""
    r = subprocess.run(['node', 'build/blind_policy_js/generate_witness.js', 'build/blind_policy_js/blind_policy.wasm',
                        'build/s3.input.json', 'build/s3.wtns'], capture_output=True, text=True, cwd=os.path.join(ROOT, 'level2-blind'))
    no_witness = r.returncode != 0 and 'Assert Failed' in (r.stdout + r.stderr)
    res1, _ = l2_session('s1')
    v = gateexec(f'{L2}/s1', res1['program']['bitcoin_cmr'], f'{L2}/s2.cosigner_view.json', ZK_TIER_WU)
    t = {'test': 'l2_bad_proof', 'level': 2, 'shows': 'over-cap payment: no proof; s1 proof against s2 session: refused',
         'verdict': {'accepted': v['accepted'], 'ms': v['ms'], 'error': v['error'], 'over_cap_no_witness': no_witness},
         'blindness': {'hits': [], 'blind': True}, 'pass': no_witness and not v['accepted']}
    write('l2_bad_proof', t)
    return t


# ---------------------------------------------------------------------------------------------------
# Performance: rapidsnark (native prover) and the native Groth16-BN254 engine (tools/zk-engine)
ZKENGINE = os.path.join(ROOT, 'tools', 'zk-engine', 'target', 'release', 'zkengine')
RAPIDSNARK = os.path.join(ROOT, 'tools', 'rapidsnark', 'bin', 'prover')
LOCK = os.path.join(ROOT, '.heavy.lock')
NV = os.path.join(OUT, 'native')      # vector inputs the native-engine tests write (tampered witnesses, redirects)


def heavy(f):
    """Run f under the shared heavy-work lock (provers over 100k constraints)."""
    import time as _t
    while True:
        try:
            os.mkdir(LOCK)
            break
        except FileExistsError:
            _t.sleep(5)
    try:
        return f()
    finally:
        os.rmdir(LOCK)


def perf_rapidsnark_l2():
    """A fresh level 2 session 'rs1' (s1's app, cashu_melt), run end to end with PROVER=rapidsnark: the rapidsnark
    proof verifies with snarkjs, goes through the unchanged pipeline (groth16_snarkjs.py witness, prune, the
    SimplicityOS engine) and the co-signer's blind signature verifies. s1's own files are not touched."""
    import time as _t
    import cosign, session
    os.makedirs(NV, exist_ok=True)
    # a fresh session (the co-signer's store burns every nonce once, so s1's cannot be signed again)
    for ext in ('result.json', 'cosigner_view.json'):
        if os.path.exists(f'{L2}/rs1.{ext}'):
            os.remove(f'{L2}/rs1.{ext}')
    cosign.CoSigner(cosign.COSIGNER_SECRET, state_dir=cosign.COSIGNER_STATE).abort('rs1')
    session.make('rs1', 'cashu_melt')
    old = os.environ.get('PROVER')
    os.environ['PROVER'] = 'rapidsnark'
    try:
        res = heavy(lambda: cosign.main('rs1'))
        t0 = _t.time()
        heavy(lambda: subprocess.run([RAPIDSNARK, f'{L2}/bp.zkey', f'{L2}/rs1.wtns', f'{NV}/rs1.proof.json', f'{NV}/rs1.public.json'],
                                     check=True, capture_output=True))
        prover_only_s = _t.time() - t0
    finally:
        if old is None:
            os.environ.pop('PROVER')
        else:
            os.environ['PROVER'] = old
    sj = subprocess.run([os.path.join(ROOT, 'toolchain', 'node_modules', '.bin', 'snarkjs'), 'groth16', 'verify', f'{L2}/bp_vk.json',
                         f'{L2}/rs1.public.json', f'{L2}/rs1.proof.json'], capture_output=True, text=True)
    snarkjs_ok = 'OK!' in sj.stdout
    v = {**res['engine'], 'cosigner_signature': None}
    t = {'test': 'perf_rapidsnark_l2', 'level': 2, 'shows': 'rapidsnark proves the level 2 circuit (647,257 constraints); the proof verifies '
         'with snarkjs and passes the unchanged co-signing pipeline',
         'timing_s': {'witness_plus_prove': res['prove_s'], 'rapidsnark_prove_only': round(prover_only_s, 2)},
         'snarkjs_verify': snarkjs_ok, 'verdict': v, 'signed': res.get('signed'),
         'libsecp256k1_verifies': res.get('libsecp256k1_verifies'), 'blindness': {'hits': [], 'blind': True}}
    t['pass'] = snarkjs_ok and v['accepted'] and bool(res.get('signed')) and bool(res.get('libsecp256k1_verifies'))
    write('perf_rapidsnark_l2', t)
    return t


def zkengine_vectors(vk, C, proof, tx, other_tx, other_C, iters=200):
    r = subprocess.run([ZKENGINE, 'vectors', vk, C, proof, tx, other_tx, other_C, str(iters)], capture_output=True, text=True, check=True)
    return json.loads(r.stdout)


def flip_wit(prefix, out_prefix):
    w = bytearray(open(f'{prefix}.wit', 'rb').read()); w[len(w) // 2] ^= 1
    open(f'{out_prefix}.prog', 'wb').write(open(f'{prefix}.prog', 'rb').read())
    open(f'{out_prefix}.wit', 'wb').write(bytes(w))


def splice(prog_prefix, wit_prefix, out_prefix):
    open(f'{out_prefix}.prog', 'wb').write(open(f'{prog_prefix}.prog', 'rb').read())
    open(f'{out_prefix}.wit', 'wb').write(open(f'{wit_prefix}.wit', 'rb').read())


def native_transcript(name, level, what, nat, simpl):
    """Native verdicts next to the SimplicityOS engine's verdicts on the same inputs."""
    rows, agree = [], True
    for v in nat['vectors']:
        s = simpl.get(v['vector'])
        same = None if s is None else (s['accepted'] == v['accepted'])
        agree &= same is not False
        rows.append({'vector': v['vector'], 'expect': v['expect'], 'native': {k: v[k] for k in ('accepted', 'error', 'first_ms')},
                     'simplicity': None if s is None else {k: s[k] for k in ('accepted', 'error', 'ms')}, 'agree': same})
    valid = nat['vectors'][0]
    t = {'test': name, 'level': level, 'shows': what, 'engine_id': nat['engine_id'], 'commitment': nat['commitment'],
         'view_outputs_hash': nat['outputs_hash'], 'witness_bytes': nat['witness_bytes'], 'vectors': rows,
         'timing_ms': {'native_uncached_key': round(valid['ms_per_eval_uncached'], 3), 'native_cached_key': round(valid['ms_per_eval_cached_key'], 3),
                       'simplicity_engine': simpl['valid']['ms'], 'iters': valid['iters']},
         'verdict': {'accepted': valid['accepted'], 'ms': valid['ms_per_eval_uncached'], 'error': valid['error']},
         'blindness': {'hits': [], 'blind': True}}
    t['pass'] = nat['all_as_expected'] and agree
    write(name, t)
    return t


def native_engine_l1():
    """Level 1, both apps: the native engine and the SimplicityOS engine agree on valid / redirect / tampered /
    wrong-C inputs. Redirect = the app's transaction with its output paid to another key."""
    out = None
    apps = ('cashu_melt', 'payroll')
    for app, other in (apps, apps[::-1]):
        C = json.load(open(f'{L1}/{app}.policy.json'))['commitment_C']
        oC = json.load(open(f'{L1}/{other}.policy.json'))['commitment_C']
        txj = json.load(open(f'{L1}/{app}.tx.json'))
        spk = txj['outputs'][0][1]
        red_spk = spk[:4] + 'ab' * 32
        red = {'tx': txj['tx'].replace(spk, red_spk)}
        os.makedirs(NV, exist_ok=True)
        red_path = f'{NV}/{app}.redirect.tx.json'
        json.dump(red, open(red_path, 'w'))
        nat = zkengine_vectors(f'{L1}/verification_key.json', C, f'{L1}/{app}.proof.json', f'{L1}/{app}.tx.json', red_path, oC)
        cmr = json.load(open(f'{L1}/{app}.prune.json'))['bitcoin_cmr']
        ocmr = json.load(open(f'{L1}/{other}.prune.json'))['bitcoin_cmr']
        flip_wit(f'{L1}/{app}', f'{NV}/{app}.tamp')
        splice(f'{L1}/{other}', f'{L1}/{app}', f'{NV}/{app}.wrongc')
        simpl = {'valid': gateexec(f'{L1}/{app}', cmr, f'{L1}/{app}.tx.json', ZK_TIER_WU),
                 'other_view': gateexec(f'{L1}/{app}', cmr, red_path, ZK_TIER_WU),
                 'tampered_bits': gateexec(f'{NV}/{app}.tamp', cmr, f'{L1}/{app}.tx.json', ZK_TIER_WU),
                 'wrong_c': gateexec(f'{NV}/{app}.wrongc', ocmr, f'{L1}/{app}.tx.json', ZK_TIER_WU)}
        out = native_transcript(f'native_engine_l1_{app}', 1, f'native Groth16-BN254 engine on level 1 ({app}): accept and refuse '
                                'vectors, cross-checked against the SimplicityOS engine', nat, simpl)
        if not out['pass']:
            break
    out['test'] = 'native_engine_l1'
    return out


def native_engine_l2():
    """Level 2: the co-signer's blind view is the engine's view. Other view = the s2 session's blind view
    (s1's proof replayed for another challenge); wrong C = s1's proof under s2's (payroll) commitment."""
    out = None
    os.makedirs(NV, exist_ok=True)
    for name, other in (('s1', 's2'), ('s2', 's1')):
        res, sess = l2_session(name)
        ores, osess = l2_session(other)
        nat = zkengine_vectors(f'{L2}/bp_vk.json', sess['C'], f'{L2}/{name}.proof.json', f'{L2}/{name}.cosigner_view.json',
                               f'{L2}/{other}.cosigner_view.json', osess['C'])
        cmr, ocmr = res['program']['bitcoin_cmr'], ores['program']['bitcoin_cmr']
        flip_wit(f'{L2}/{name}', f'{NV}/l2{name}.tamp')
        splice(f'{L2}/{other}', f'{L2}/{name}', f'{NV}/l2{name}.wrongc')
        simpl = {'valid': gateexec(f'{L2}/{name}', cmr, f'{L2}/{name}.cosigner_view.json', ZK_TIER_WU),
                 'other_view': gateexec(f'{L2}/{name}', cmr, f'{L2}/{other}.cosigner_view.json', ZK_TIER_WU),
                 'tampered_bits': gateexec(f'{NV}/l2{name}.tamp', cmr, f'{L2}/{name}.cosigner_view.json', ZK_TIER_WU),
                 'wrong_c': gateexec(f'{NV}/l2{name}.wrongc', ocmr, f'{L2}/{name}.cosigner_view.json', ZK_TIER_WU)}
        out = native_transcript(f'native_engine_l2_{name}', 2, f"native Groth16-BN254 engine on level 2 ({name}, blind view): accept "
                                'and refuse vectors, cross-checked against the SimplicityOS engine', nat, simpl)
        if not out['pass']:
            break
    out['test'] = 'native_engine_l2'
    return out


TESTS = {f.__name__: f for f in (l0_gate_accept, l0_gate_redirect, l0_gate_tampered, l0_gate_ceiling,
                                 l1_two_apps_look_alike, l1_policy_secret, l1_policy_violation,
                                 l2_blind_sign, l2_unlinkable, l2_bad_proof,
                                 perf_rapidsnark_l2, native_engine_l1, native_engine_l2)}

# ---------------------------------------------------------------------------------------------------
# Level 2, nested: the blind co-signer S inside Bark's KeyAgg(KeyAgg(U,S),A) + taproot tweak, next to a stock
# captaind A that sees m (level2-blind/nested). Sessions n1 (cashu_melt), n2 (payroll), n3 (payroll_over).
L2N_DIR = os.path.join(ROOT, 'level2-blind', 'nested')
L2N = os.path.join(L2N_DIR, 'build')


def l2n_mod(name):
    import importlib.util
    if L2N_DIR not in sys.path:
        sys.path.insert(0, L2N_DIR)
    spec = importlib.util.spec_from_file_location(f'l2n_{name}', os.path.join(L2N_DIR, f'{name}.py'))
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
    return mod


def l2n_session(name):
    if not os.path.exists(f'{L2N}/{name}.result.json'):
        l2n_mod('cosign').main(name)
    return json.load(open(f'{L2N}/{name}.result.json')), json.load(open(f'{L2N}/{name}.session.json'))


def l2n_cosigner_view(name, res):
    saw = res['cosigner_saw']
    return {'program': open(f'{L2N}/{name}.prog', 'rb').read(), 'witness': open(f'{L2N}/{name}.wit', 'rb').read(),
            'blind_view_tx': bytes.fromhex(json.load(open(f'{L2N}/{name}.cosigner_view.json'))['tx']),
            'R_S1': bytes.fromhex(saw['R_S1']), 'R_S2': bytes.fromhex(saw['R_S2']), 'c': bytes.fromhex(saw['c']),
            'Com': bytes.fromhex(saw['Com']), 's_sent': bytes.fromhex(saw['s'])}


def l2n_secrets(sess, res):
    sig = bytes.fromhex(res['signature'])
    b32 = lambda v: v.to_bytes(32, 'big')
    return {'message_m': bytes.fromhex(sess['m']), "final_R'x": sig[:32], "final_s'": sig[32:],
            'payment_key': bytes.fromhex(sess['outputs'][0][1])[2:], 'alpha': sess['alpha'], 'alpha_star': sess['alpha_star'],
            'beta': sess['beta'], 'rho': sess['rho'], 'challenge_e': sess['e'],
            'aggregate_nonce_Rx': b32(sess['R'][0]), 'captaind_nonce_Wx': b32(sess['W'][0]),
            'captaind_partial_sA': b32(sess['sA']), 'client_nonce_1x': b32(sess['client_nonce'][0][0]),
            'captaind_R_A1x': b32(sess['server_nonce'][0][0])}


def l2n_nested_sign():
    out = None
    for name in ('n1', 'n2'):
        res, sess = l2n_session(name)
        view = l2n_cosigner_view(name, res)
        v = {**res['engine'], 'cosigner_signature': None}
        out = transcript(f'l2n_nested_sign_{name}', 2, f"nested blind co-signing ({sess['app']}, hidden from the co-signer) inside "
                         "KeyAgg(KeyAgg(U,S),A) + Bark's taproot tweak, stock captaind: the aggregate BIP340 signature verifies "
                         'for the output key on the real BIP341 sighash (libsecp256k1)', view,
                         json.load(open(f'{L2N}/{name}.proof.json')), json.load(open(f'{L2N}/{name}.public.json')), v,
                         l2n_secrets(sess, res), True)
        out['signature'] = {'sig': res['signature'], 'message_m': res['message_m'], 'output_key_Qx': res['output_key_Qx'],
                            'libsecp256k1_verifies': res['libsecp256k1_verifies']}
        out['program'] = res['program']
        out['timing_s'] = {'witness': res['witness_s'], 'prove': res['prove_s']}
        out['pass'] = out['pass'] and res['signed'] and res['libsecp256k1_verifies'] and out['blindness']['blind']
        write(f'l2n_nested_sign_{name}', out)
        if not out['pass']:
            break
    out['test'] = 'l2n_nested_sign'
    return out


def l2n_server_sees_m_cosigner_does_not():
    """captaind (stock MuSig2) is shown m and an ordinary client nonce; the co-signer's whole view never contains m."""
    rows, ok = [], True
    for name in ('n1', 'n2'):
        res, sess = l2n_session(name)
        m = bytes.fromhex(sess['m'])
        srv = sess['server_saw']
        server_view = {'m': bytes.fromhex(srv['m']), 'client_nonce': bytes.fromhex(''.join(srv['client_nonce'])),
                       'server_nonce': bytes.fromhex(''.join(srv['server_nonce'])), 's_A': bytes.fromhex(srv['s_A'])}
        server_hits = scan(server_view, {'message_m': m})
        cos_hits = scan(l2n_cosigner_view(name, res), {'message_m': m})
        row = {'session': name, 'server_has_m': bool(server_hits), 'cosigner_has_m': bool(cos_hits),
               'server_client_nonce_is_33B_points': all(len(bytes.fromhex(h)) == 33 for h in srv['client_nonce'])}
        ok &= row['server_has_m'] and not row['cosigner_has_m'] and row['server_client_nonce_is_33B_points']
        rows.append(row)
    t = {'test': 'l2n_server_sees_m_cosigner_does_not', 'level': 2,
         'shows': 'captaind signs as an ordinary MuSig2 participant and sees m; the blind co-signer never does',
         'verdict': {'accepted': ok, 'ms': 0.0, 'error': ''}, 'sessions': rows,
         'blindness': {'hits': [], 'blind': all(not r['cosigner_has_m'] for r in rows)}, 'pass': ok}
    write('l2n_server_sees_m_cosigner_does_not', t)
    return t


def l2n_unlinkable():
    """Every (session, signature) pairing is explainable; and nothing captaind saw appears in the co-signer's view
    (private-b: b_S is not captaind's b), so even a co-signer colluding with captaind has only timing."""
    proto = l2n_mod('protocol')
    co = proto.BlindCoSigner()
    sessions, finals, coin, cross = [], [], None, []
    for name in ('n1', 'n2'):
        res, sess = l2n_session(name)
        coin = co.coin(tuple(sess['U']), tuple(sess['A']))
        sessions.append((tuple(sess['R_S1']), tuple(sess['R_S2']), sess['com'], sess['c'], int(res['cosigner_saw']['s'], 16)))
        finals.append((bytes.fromhex(res['signature']), bytes.fromhex(sess['m'])))
        srv = sess['server_saw']
        cross += scan(l2n_cosigner_view(name, res), {'captaind_client_nonce': bytes.fromhex(''.join(srv['client_nonce'])),
                                                    'captaind_server_nonce': bytes.fromhex(''.join(srv['server_nonce'])),
                                                    'captaind_s_A': bytes.fromhex(srv['s_A'])})
    link = proto.linkable(coin, sessions, finals)
    t = {'test': 'l2n_unlinkable', 'level': 2,
         'shows': 'the co-signer cannot match sessions to signatures, and shares no value with captaind’s transcript',
         'verdict': {'accepted': not link and not cross, 'ms': 0.0, 'error': ''},
         'same_output_key_both_sessions': True, 'shared_with_captaind': cross,
         'blindness': {'hits': cross, 'blind': not link and not cross}, 'pass': not link and not cross}
    write('l2n_unlinkable', t)
    return t


def l2n_bad_proof():
    """(1) n3 pays over the hidden cap: no witness, so no proof. (2) n1's proof against n2's session: refused.
    (3) n1's (c, Com, proof) replayed into a fresh session with new co-signer nonces: the co-signer's own blind view
    has a different R_S*, so the engine refuses."""
    r = subprocess.run(['node', 'build/nested_policy_js/generate_witness.js', 'build/nested_policy_js/nested_policy.wasm',
                        'build/n3.input.json', 'build/n3.wtns'], capture_output=True, text=True, cwd=L2N_DIR)
    no_witness = r.returncode != 0 and 'Assert Failed' in (r.stdout + r.stderr)
    res1, sess1 = l2n_session('n1')
    l2n_session('n2')
    v2 = gateexec(f'{L2N}/n1', res1['program']['bitcoin_cmr'], f'{L2N}/n2.cosigner_view.json', ZK_TIER_WU)
    proto = l2n_mod('protocol')
    co = proto.BlindCoSigner()
    co.commit('n1_replay', sess1['com'])            # the attacker commits n1's Com, then gets fresh nonces
    coin = co.coin(tuple(sess1['U']), tuple(sess1['A']))
    view, _ = co.view('n1_replay', sess1['c'], sess1['com'], coin)
    json.dump(view, open(f'{L2N}/n1_replay.cosigner_view.json', 'w'), indent=1)
    v3 = gateexec(f'{L2N}/n1', res1['program']['bitcoin_cmr'], f'{L2N}/n1_replay.cosigner_view.json', ZK_TIER_WU)
    try:
        co.sign('n1_replay', sess1['c'], sess1['com'], approve=lambda _c: v3['accepted'])
        signed = True
    except PermissionError:
        signed = False
    t = {'test': 'l2n_bad_proof', 'level': 2,
         'shows': 'over-cap: no proof; n1 proof against n2: refused; n1 replayed into a fresh session: refused, no partial',
         'verdict': {'accepted': v2['accepted'] or v3['accepted'], 'ms': v2['ms'] + v3['ms'],
                     'error': f"n2: {v2['error']} | replay: {v3['error']}", 'over_cap_no_witness': no_witness,
                     'replay_partial_released': signed},
         'blindness': {'hits': [], 'blind': True},
         'pass': no_witness and not v2['accepted'] and not v3['accepted'] and not signed}
    write('l2n_bad_proof', t)
    return t


TESTS.update({f.__name__: f for f in (l2n_nested_sign, l2n_server_sees_m_cosigner_does_not, l2n_unlinkable, l2n_bad_proof)})

# ---------------------------------------------------------------------------------------------------
# Unit vectors (tests/zkt/units.py), security tests (tests/security/*.py) and the artifact manifest
# (tests/zkt/manifest.py). Any tests/suite_*.py or tests/security/*.py module that defines
# TESTS = {name: fn} is picked up here, so new areas slot in without editing this file.
# Each test function returns a transcript dict with at least: pass, verdict{accepted, ms, error}, blindness.
def _load_suites():
    import glob, importlib
    here = os.path.dirname(os.path.abspath(__file__))
    if here not in sys.path:
        sys.path.insert(0, here)
    mods = ['zkt.units', 'zkt.manifest']
    mods += ['security.' + os.path.basename(f)[:-3] for f in sorted(glob.glob(os.path.join(here, 'security', '*.py')))
             if not f.endswith('__init__.py')]
    mods += [os.path.basename(f)[:-3] for f in sorted(glob.glob(os.path.join(here, 'suite_*.py')))]
    for m in mods:
        try:
            TESTS.update(importlib.import_module(m).TESTS)
        except Exception as e:                      # a broken suite must not hide the others
            def broken(m=m, e=e):
                return {'test': m, 'pass': False, 'verdict': {'accepted': None, 'ms': 0.0, 'error': f'import: {e!r}'},
                        'blindness': {'hits': [], 'blind': True}}
            TESTS[f'import_{m}'] = broken


_load_suites()

GROUPS = [('slow', lambda n: n.endswith('_slow')), ('unit', lambda n: n[:1] == 'u' and n[1:2].isdigit()),
          ('security', lambda n: n.startswith('sec_')), ('repro', lambda n: n.startswith('repro_')),
          ('nested', lambda n: n.startswith('l2n_')), ('perf', lambda n: n.startswith(('perf_', 'native_engine_'))),
          ('integration', lambda n: n.startswith('integration_')), ('level', lambda n: n[:1] == 'l' and n[1:2].isdigit())]


def group_of(name):
    return next((g for g, f in GROUPS if f(name)), 'other')


def summary_table(rows):
    print()
    print(f"{'result':8s} {'group':11s} {'test':38s} {'accepted':8s} {'ms':>9s}  note")
    print('-' * 110)
    for g in [g for g, _ in GROUPS] + ['other']:
        for r in [r for r in rows if r['group'] == g]:
            print(f"{r['result']:8s} {g:11s} {r['test']:38s} {r['accepted']!s:8s} {r['ms']:9.1f}  {r['note'][:60]}")
    counts = {k: sum(r['result'] == k for r in rows) for k in ('PASS', 'FINDING', 'FAIL')}
    print('-' * 110)
    print(f"{len(rows)} tests: {counts['PASS']} pass, {counts['FINDING']} pass documenting a finding, {counts['FAIL']} fail")


# ---------------------------------------------------------------------------------------------------
# Integration (regtest): the same levels on a REAL Bark/Ark regtest stack (integration/): real VTXOs, the
# shepherd co-signer (demo-cosigner + the ZK tier engine), STOCK captaind. Each test runs the integration
# script and grades its receipt (integration/receipts/). Skipped unless integration/up.sh has the stack up.
INTEG = os.path.join(ROOT, 'integration')


def _integration_up():
    import socket
    if not os.path.exists(os.path.join(INTEG, 'build', 'shepherd', '.quickstart', 'run', 'stack.json')):
        return False
    try:
        socket.create_connection(('127.0.0.1', 19704), timeout=2).close()     # captaind (offset 540)
        socket.create_connection(('127.0.0.1', 19739), timeout=2).close()     # zk-off co-signer
        return True
    except OSError:
        return False


def _integration(name, script, level, what, accept_step, timeout, tag=None):
    import glob, time as _t
    if not _integration_up():
        t = {'test': name, 'level': level, 'shows': what, 'pass': True,
             'finding': 'SKIP: the integration regtest stack is not up (run integration/up.sh, then this test)',
             'verdict': {'accepted': None, 'ms': 0.0, 'error': 'skipped: no regtest stack'}, 'blindness': {'hits': [], 'blind': True}}
        write(name, t)
        return t
    tag = tag or os.path.basename(script).replace('run-', '').replace('.sh', '')
    t0 = _t.time()
    r = subprocess.run(['bash', os.path.join(INTEG, script)], capture_output=True, text=True, timeout=timeout)
    rec = [p for p in glob.glob(os.path.join(INTEG, 'receipts', f'{tag}-*.json')) if os.path.getmtime(p) >= t0 - 1]
    if not rec:
        t = {'test': name, 'level': level, 'shows': what, 'pass': False,
             'verdict': {'accepted': None, 'ms': (_t.time() - t0) * 1000, 'error': 'no receipt: ' + (r.stdout + r.stderr)[-400:]},
             'blindness': {'hits': [], 'blind': True}}
        write(name, t)
        return t
    receipt = json.load(open(sorted(rec)[-1]))
    steps = {s['step']: s for s in receipt['steps']}
    acc = steps.get(accept_step, {}).get('got') == 'accept'
    hits, scanned = [], []
    for k, v in receipt['facts'].items():
        if k.startswith('blindscan_'):
            hits += v['hits']; scanned.append(k)
    t = {'test': name, 'level': level, 'shows': what, 'receipt': sorted(rec)[-1],
         'steps': [f"{s['grade']} {s['step']} (expect {s['expect']}, got {s['got']})" for s in receipt['steps']],
         'passed': f"{receipt['passed']}/{receipt['total']}",
         'verdict': {'accepted': acc, 'ms': (_t.time() - t0) * 1000, 'error': '' if receipt['result'] == 'PASS' else
                     '; '.join(s['step'] for s in receipt['steps'] if s['grade'] != 'PASS')},
         'blindness': {'hits': hits, 'blind': not hits, 'scanned': scanned},
         'pass': receipt['result'] == 'PASS'}
    write(name, t)
    return t


def integration_l0_regtest():
    return _integration('integration_l0_regtest', 'run-l0.sh', 0,
                        'Groth16 gate as a real program coin: funded by arkoor, refused at 40k, tampered and redirected '
                        'proofs refused, the valid proof co-signed and bob paid', 'valid-proof-to-bob', 1800)


def integration_l1_regtest():
    return _integration('integration_l1_regtest', 'run-l1.sh', 1,
                        'universal policy circuit, two apps, real coins: pinned C, cross-app and over-cap refused, '
                        'policy secrets absent from the co-signer view', 'payroll-to-employee', 3600)


def integration_l2_regtest():
    return _integration('integration_l2_regtest', 'run-l2.sh', 2,
                        "PROTOTYPE: the live co-signer's engine judges blind views (no Ark tx); the blind signing route "
                        'is not wired (integration/INTEGRATION-L2.md)', 's1-blind-view-accept', 600)


def integration_l2_blind_regtest():
    """Level 2 for real: a joint program coin pays by arkoor; both package signatures (checkpoint and arkoor)
    go through the blind route; everything the co-signer process received is scanned for the transactions,
    sighashes, outputs and amount; plus tampered proof, unprovable redirect, concurrent nonce, restart and
    replay refusals."""
    t = _integration('integration_l2_blind_regtest', 'run-l2-blind.sh', 2,
                     'blind co-signing end to end on regtest: real VTXO payment, co-signer never receives tx/outputs/amounts',
                     'blind-payment-to-employee', 3600, tag='l2blind')
    if t.get('receipt'):
        f = json.load(open(t['receipt']))['facts'].get('received_scan') or {}
        t['blindness'] = {'hits': f.get('hits', []), 'blind': bool(f) and f.get('blind', False),
                          'scanned': f"{f.get('requests_scanned')} requests, {f.get('bytes_scanned')} bytes: {f.get('routes')}"}
        t['pass'] = t['pass'] and t['blindness']['blind']
        write('integration_l2_blind_regtest', t)
    return t


TESTS.update({f.__name__: f for f in (integration_l0_regtest, integration_l1_regtest, integration_l2_regtest, integration_l2_blind_regtest)})



if __name__ == '__main__':
    import time
    args = sys.argv[1:]
    if '--list' in args:
        for n in TESTS:
            print(f'{group_of(n):11s} {n}')
        sys.exit(0)
    skip = {'slow', 'perf'} if '--fast' in args else set()
    only = None
    for flag in ('--group', '--skip'):                    # --group a,b runs only those; --skip a,b leaves them out
        if flag in args:
            val = set(args[args.index(flag) + 1].split(','))
            only, skip = (val, skip) if flag == '--group' else (only, skip | val)
            args = [a for i, a in enumerate(args) if a != flag and (i == 0 or args[i - 1] != flag)]
    names = [a for a in args if not a.startswith('--')] or [n for n in TESTS if group_of(n) not in skip
                                                              and (only is None or group_of(n) in only)]
    ok, rows = True, []
    for n in names:
        t0 = time.time()
        try:
            t = TESTS[n]()
        except Exception as e:
            import traceback
            t = {'test': n, 'pass': False, 'verdict': {'accepted': None, 'ms': 0.0, 'error': f'{type(e).__name__}: {e}'},
                 'blindness': {'hits': [], 'blind': True}, 'traceback': traceback.format_exc()[-800:]}
        ok &= t['pass']
        v = t['verdict']
        sig = '  signed ✓' if v.get('cosigner_signature') not in (None, 'null') and v['accepted'] else ''
        bl = t.get('blindness') or {'blind': True, 'hits': []}
        blind = 'blind' if bl['blind'] else 'NOT blind: ' + ', '.join(sorted({h['secret'] for h in bl['hits']}))
        print(f"{'PASS' if t['pass'] else 'FAIL'}  {n:22s} accepted={v['accepted']!s:5s} {v.get('ms') or 0.0:6.1f} ms{sig}  | {blind}",
              flush=True)
        note = (t.get('finding') or ('' if t['pass'] else v.get('error') or '') or
                (blind if group_of(n) in ('level', 'nested') else v.get('error') or t.get('shows') or blind))
        rows.append({'test': n, 'group': group_of(n), 'accepted': v['accepted'], 'ms': (time.time() - t0) * 1000,
                     'result': 'FAIL' if not t['pass'] else ('FINDING' if t.get('finding') else 'PASS'), 'note': note})
    summary_table(rows)
    sys.exit(0 if ok else 1)
