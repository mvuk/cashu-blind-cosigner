#!/usr/bin/env python3
"""Nested level 2, end to end, for one session made by session.py:

  user       prove (snarkjs, nested_policy circuit, under ~/simplicityos-zk/.heavy.lock)
  co-signer  OS core rebuilds the coin (U, its S, A, exit delta → Q, λ_S, λ_A) and the blind view from
             (c, R_S1, R_S2, Com) itself  →  SimplicityOS engine (libsimplicity C, Bitcoin jets) runs the universal
             verifier with the policy commitment C pinned, outputs_hash bound to the blind view, budget 60,000 WU
             →  on accept, s = r1 + b_S r2 + c·x
  user       s_C = nf(s + α*) + e λ_U u;  BIP327 PartialSigAgg(s_C, s_A) + e g tacc  →  BIP340 signature,
             checked with libsecp256k1 against x(Q) on the real BIP341 sighash

    cosign.py <session>            writes build/<session>.result.json
    cosign.py <session> --abort    burns the session's open nonce pair without signing
"""
import json, os, subprocess, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from protocol import BlindCoSigner, User

ROOT = os.path.dirname(os.path.dirname(HERE))
SG = os.path.join(ROOT, 'vendor', 'simple-groth16')
SNARKJS = os.path.join(ROOT, 'toolchain', 'node_modules', '.bin', 'snarkjs')
PRUNE = os.path.join(ROOT, 'tools', 'btcprune', 'target', 'release', 'btcprune')
EXEC = os.path.join(ROOT, 'tools', 'gateexec', 'target', 'release', 'gateexec')
VERIFY = os.path.join(ROOT, 'tools', 'bip340verify', 'target', 'release', 'bip340verify')
LOCK = os.path.join(ROOT, '.heavy.lock')
ZK_TIER_WU = 60_000
B = os.path.join(HERE, 'build')
COSIGNER_STATE = os.path.join(os.path.dirname(HERE), 'build', 'cosigner_state')   # the co-signer's own store


def run(*cmd, env=None, **kw):
    return subprocess.run(list(cmd), capture_output=True, text=True, check=True, cwd=HERE,
                          env={**os.environ, **(env or {})}, **kw).stdout


class heavy:
    """mkdir-lock shared with the other agents on this machine: one heavy job at a time."""
    def __enter__(self):
        while True:
            try:
                os.mkdir(LOCK); return self
            except FileExistsError:
                time.sleep(15)

    def __exit__(self, *a):
        os.rmdir(LOCK)


def user_prove(name):
    t = time.time()
    run('node', 'build/nested_policy_js/generate_witness.js', 'build/nested_policy_js/nested_policy.wasm',
        f'build/{name}.input.json', f'build/{name}.wtns')
    tw = time.time() - t
    with heavy():
        t = time.time()
        run(SNARKJS, 'groth16', 'prove', 'build/np.zkey', f'build/{name}.wtns', f'build/{name}.proof.json',
            f'build/{name}.public.json', env={'NODE_OPTIONS': '--max-old-space-size=16000'})
        tp = time.time() - t
    return round(tw, 2), round(tp, 2)


def verifier_program(C_hex, name):
    env = {'GROTH_BINDING_JET': 'outputs_hash', 'GROTH_PIN_SIBLINGS': C_hex}
    prog = f'build/prog_{C_hex[:16]}'
    if not os.path.exists(os.path.join(HERE, prog + '.simpl')):
        run('python3', f'{SG}/tools/groth16_snarkjs.py', 'program', 'build/np_vk.json', '--values', '1', '--out', prog, env=env)
    run('python3', f'{SG}/tools/groth16_snarkjs.py', 'witness', 'build/np_vk.json', f'build/{name}.proof.json',
        f'build/{name}.public.json', '--leaves', f'build/{name}.leaves.json', '--out', f'build/{name}', env=env)
    out = run(PRUNE, prog + '.simpl', f'build/{name}.w0.json', f'build/{name}.cosigner_view.json', f'build/{name}')
    return json.loads(out.strip().splitlines()[-1])


def main(name):
    sess = json.load(open(f'{B}/{name}.session.json'))
    res = {'session': name, 'app_hidden_from_cosigner': sess['app']}
    # ---- user
    res['witness_s'], res['prove_s'] = user_prove(name)

    # ---- co-signer: its coin record, its own nonces, the blind view it builds itself
    co = BlindCoSigner(state_dir=COSIGNER_STATE)       # a fresh process: its nonces and the session's Com are in its store
    coin = co.coin(tuple(sess['U']), tuple(sess['A']))
    assert coin.Qx.hex() == sess['Qx']
    c, com = sess['c'], sess['com']
    view, Rs = co.view(name, c, com, coin)
    json.dump(view, open(f'{B}/{name}.cosigner_view.json', 'w'), indent=1)
    pr = verifier_program(sess['C'], name)
    res['program'] = pr
    verdict = json.loads(run(EXEC, f'build/{name}', pr['bitcoin_cmr'], f'build/{name}.cosigner_view.json', str(ZK_TIER_WU)).strip())
    verdict.pop('cosigner_signature', None)     # gateexec's own dev signature is level 0's; here S signs blind
    res['engine'] = verdict
    try:
        s = co.sign(name, c, com, approve=lambda _c: verdict['accepted'])
    except PermissionError as e:
        res['signed'] = False; res['reason'] = str(e)
        json.dump(res, open(f'{B}/{name}.result.json', 'w'), indent=1)
        return res

    # ---- user: unblind into C's partial, aggregate with captaind's, verify
    user = User()
    st = {'nf': sess['nf'], 'e': sess['e'], 'alpha_star': sess['alpha_star'], 'sA': sess['sA'], 'm': bytes.fromhex(sess['m']),
          'agg': (tuple(sess['agg'][0]), tuple(sess['agg'][1]))}
    sig = user.finish(coin, st, s)
    res['signed'] = True
    res['signature'] = sig.hex()
    res['message_m'] = sess['m']
    res['output_key_Qx'] = sess['Qx']
    res['libsecp256k1_verifies'] = run(VERIFY, sess['Qx'], sess['m'], sig.hex()).strip() == 'true'
    res['cosigner_saw'] = {'R_S1': '%064x%064x' % tuple(sess['R_S1']), 'R_S2': '%064x%064x' % tuple(sess['R_S2']),
                           'c': '%064x' % c, 'Com': '%064x' % com, 's': '%064x' % s,
                           'program_cmr': pr['bitcoin_cmr'], 'view_outputs_hash': view['outputs_hash']}
    res['server_saw'] = sess['server_saw']
    json.dump(res, open(f'{B}/{name}.result.json', 'w'), indent=1)
    return res


if __name__ == '__main__':
    if '--abort' in sys.argv[2:]:
        print('burned' if BlindCoSigner(state_dir=COSIGNER_STATE).abort(sys.argv[1]) else 'no open nonce')
    else:
        print(json.dumps(main(sys.argv[1]), indent=1))
