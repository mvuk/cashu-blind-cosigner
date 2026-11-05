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
    from blind import CoSigner, linkable, sha as bsha, N as BN
    co = CoSigner(int.from_bytes(bsha(b'dev co-signer key'), 'big') % BN)
    sessions, sigs, ms = [], [], []
    for name in ('s1', 's2'):
        res, sess = l2_session(name)
        sessions.append((tuple(sess['R']), sess['c'], int(res['cosigner_saw']['s'], 16)))
        sigs.append(bytes.fromhex(res['signature'])); ms.append(bytes.fromhex(sess['m']))
    link = linkable(co, sessions, sigs, ms)
    t = {'test': 'l2_unlinkable', 'level': 2,
         'shows': "for every (session, signature) pairing there are blinding factors that explain it, so the co-signer cannot match them",
         'verdict': {'accepted': not link, 'ms': 0.0, 'error': ''}, 'blindness': {'hits': [], 'blind': not link}, 'pass': not link}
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


TESTS = {f.__name__: f for f in (l0_gate_accept, l0_gate_redirect, l0_gate_tampered, l0_gate_ceiling,
                                 l1_two_apps_look_alike, l1_policy_secret, l1_policy_violation,
                                 l2_blind_sign, l2_unlinkable, l2_bad_proof)}

if __name__ == '__main__':
    names = sys.argv[1:] or list(TESTS)
    ok = True
    for n in names:
        t = TESTS[n]()
        ok &= t['pass']
        v = t['verdict']
        sig = '  signed ✓' if v.get('cosigner_signature') not in (None, 'null') and v['accepted'] else ''
        blind = 'blind' if t['blindness']['blind'] else 'NOT blind: ' + ', '.join(sorted({h['secret'] for h in t['blindness']['hits']}))
        print(f"{'PASS' if t['pass'] else 'FAIL'}  {n:22s} accepted={v['accepted']!s:5s} {v['ms']:6.1f} ms{sig}  | {blind}")
    sys.exit(0 if ok else 1)
