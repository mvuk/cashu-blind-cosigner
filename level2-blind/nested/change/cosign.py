#!/usr/bin/env python3
"""Nested level 2 WITH CHANGE, end to end for one session made by session.py: as ../cosign.py, with the change
circuit (build/nc.zkey, build/nc_vk.json). PROVER=rapidsnark (default) or snarkjs.

    cosign.py <session>            writes build/<session>.result.json
    cosign.py <session> --abort    burns the session's open nonce pair without signing
"""
import json, os, subprocess, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
NESTED = os.path.dirname(HERE)
sys.path.insert(0, NESTED)
from protocol import BlindCoSigner, User                 # noqa: E402

ROOT = os.path.dirname(os.path.dirname(NESTED))
SG = os.path.join(ROOT, 'vendor', 'simple-groth16')
SNARKJS = os.path.join(ROOT, 'toolchain', 'node_modules', '.bin', 'snarkjs')
RAPIDSNARK = os.path.join(ROOT, 'tools', 'rapidsnark', 'bin', 'prover')
PRUNE = os.path.join(ROOT, 'tools', 'btcprune', 'target', 'release', 'btcprune')
EXEC = os.path.join(ROOT, 'tools', 'gateexec', 'target', 'release', 'gateexec')
VERIFY = os.path.join(ROOT, 'tools', 'bip340verify', 'target', 'release', 'bip340verify')
LOCK = os.path.join(ROOT, '.heavy.lock')
ZK_TIER_WU = 60_000
B = os.path.join(HERE, 'build')
COSIGNER_STATE = os.path.join(os.path.dirname(NESTED), 'build', 'cosigner_state')


def run(*cmd, env=None):
    return subprocess.run(list(cmd), capture_output=True, text=True, check=True, cwd=HERE,
                          env={**os.environ, **(env or {})}).stdout


class heavy:
    def __enter__(self):
        while True:
            try:
                os.mkdir(LOCK); return self
            except FileExistsError:
                time.sleep(10)

    def __exit__(self, *a):
        os.rmdir(LOCK)


def user_prove(name):
    t = time.time()
    run('node', 'build/nested_change_js/generate_witness.js', 'build/nested_change_js/nested_change.wasm',
        f'build/{name}.input.json', f'build/{name}.wtns')
    tw = time.time() - t
    with heavy():
        t = time.time()
        if os.environ.get('PROVER', 'rapidsnark') == 'rapidsnark':
            run(RAPIDSNARK, 'build/nc.zkey', f'build/{name}.wtns', f'build/{name}.proof.json', f'build/{name}.public.json')
            pf = os.path.join(B, f'{name}.proof.json')
            json.dump({**json.load(open(pf)), 'curve': 'bn128'}, open(pf, 'w'))
        else:
            run(SNARKJS, 'groth16', 'prove', 'build/nc.zkey', f'build/{name}.wtns', f'build/{name}.proof.json',
                f'build/{name}.public.json', env={'NODE_OPTIONS': '--max-old-space-size=16000'})
        tp = time.time() - t
    ok = 'OK' in run(SNARKJS, 'groth16', 'verify', 'build/nc_vk.json', f'build/{name}.public.json', f'build/{name}.proof.json')
    return round(tw, 2), round(tp, 2), ok


def verifier_program(C_hex, name):
    env = {'GROTH_BINDING_JET': 'outputs_hash', 'GROTH_PIN_SIBLINGS': C_hex}
    prog = f'build/prog_{C_hex[:16]}'
    if not os.path.exists(os.path.join(HERE, prog + '.simpl')):
        run('python3', f'{SG}/tools/groth16_snarkjs.py', 'program', 'build/nc_vk.json', '--values', '1', '--out', prog, env=env)
    run('python3', f'{SG}/tools/groth16_snarkjs.py', 'witness', 'build/nc_vk.json', f'build/{name}.proof.json',
        f'build/{name}.public.json', '--leaves', f'build/{name}.leaves.json', '--out', f'build/{name}', env=env)
    out = run(PRUNE, prog + '.simpl', f'build/{name}.w0.json', f'build/{name}.cosigner_view.json', f'build/{name}')
    return json.loads(out.strip().splitlines()[-1])


def main(name):
    sess = json.load(open(f'{B}/{name}.session.json'))
    res = {'session': name, 'app_hidden_from_cosigner': sess['app'], 'outputs_hidden_from_cosigner': sess['outputs']}
    res['witness_s'], res['prove_s'], res['groth16_verify'] = user_prove(name)
    co = BlindCoSigner(state_dir=COSIGNER_STATE)
    coin = co.coin(tuple(sess['U']), tuple(sess['A']))
    assert coin.Qx.hex() == sess['Qx']
    c, com = sess['c'], sess['com']
    view, Rs = co.view(name, c, com, coin)
    json.dump(view, open(f'{B}/{name}.cosigner_view.json', 'w'), indent=1)
    pr = verifier_program(sess['C'], name)
    res['program'] = pr
    verdict = json.loads(run(EXEC, f'build/{name}', pr['bitcoin_cmr'], f'build/{name}.cosigner_view.json', str(ZK_TIER_WU)).strip())
    verdict.pop('cosigner_signature', None)
    res['engine'] = verdict
    try:
        s = co.sign(name, c, com, approve=lambda _c: verdict['accepted'])
    except PermissionError as e:
        res['signed'] = False; res['reason'] = str(e)
        json.dump(res, open(f'{B}/{name}.result.json', 'w'), indent=1)
        return res
    st = {'nf': sess['nf'], 'e': sess['e'], 'alpha_star': sess['alpha_star'], 'sA': sess['sA'], 'm': bytes.fromhex(sess['m']),
          'agg': (tuple(sess['agg'][0]), tuple(sess['agg'][1]))}
    sig = User().finish(coin, st, s)
    res.update(signed=True, signature=sig.hex(), message_m=sess['m'], output_key_Qx=sess['Qx'])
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
