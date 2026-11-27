#!/usr/bin/env python3
"""Level 2, end to end: blind co-signing with a ZK proof that the blinded challenge is well formed for a
hidden, policy-compliant transaction. Runs one session (made by session.py) through:

  user       prove (snarkjs, blind_policy circuit)  →  verifier witness  →  envelope (program + witness)
  co-signer  OS core rebuilds the blind view from (c, R) itself  →  SimplicityOS engine (libsimplicity C,
             Bitcoin jets) runs the universal verifier with the policy commitment C pinned  →  on accept,
             s = r + c·x
  user       unblind s' = s + α  →  BIP340 signature (R'x, s') on the hidden transaction's sighash,
             checked with libsecp256k1

    cosign.py <session>            writes build/<session>.result.json
    cosign.py <session> --abort    burns the session's open nonce without signing

The co-signer's nonce comes from its own store (build/cosigner_state/, nonce_store.py), where session.py's
commit() put it; it is burned before the proof is checked, so a session signs at most once, across restarts.

The verifier program for a policy is generated and pruned once per policy commitment C (build/prog_<C>),
then reused for every session with that policy: only the witness changes.
"""
import json, os, subprocess, sys, time
from blind import *

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SG = os.path.join(ROOT, 'vendor', 'simple-groth16')
SNARKJS = os.path.join(ROOT, 'toolchain', 'node_modules', '.bin', 'snarkjs')
RAPIDSNARK = os.path.join(ROOT, 'tools', 'rapidsnark', 'bin', 'prover')   # opt-in: PROVER=rapidsnark
PRUNE = os.path.join(ROOT, 'tools', 'btcprune', 'target', 'release', 'btcprune')
EXEC = os.path.join(ROOT, 'tools', 'gateexec', 'target', 'release', 'gateexec')
VERIFY = os.path.join(ROOT, 'tools', 'bip340verify', 'target', 'release', 'bip340verify')
ZK_TIER_WU = 60_000
B = os.path.join(HERE, 'build')
COSIGNER_STATE = os.path.join(B, 'cosigner_state')   # the co-signer's own state dir (never the user's files)
COSIGNER_SECRET = int.from_bytes(sha(b'dev co-signer key'), 'big') % N      # dev only


def run(*cmd, env=None, **kw):
    return subprocess.run(list(cmd), capture_output=True, text=True, check=True, cwd=HERE,
                          env={**os.environ, **(env or {})}, **kw).stdout


def user_prove(name):
    t = time.time()
    run('node', 'build/blind_policy_js/generate_witness.js', 'build/blind_policy_js/blind_policy.wasm',
        f'build/{name}.input.json', f'build/{name}.wtns')
    if os.environ.get('PROVER') == 'rapidsnark':     # tools/rapidsnark/build.sh; same zkey, same proof JSON
        run(RAPIDSNARK, 'build/bp.zkey', f'build/{name}.wtns', f'build/{name}.proof.json', f'build/{name}.public.json')
        pf = os.path.join(HERE, 'build', f'{name}.proof.json')   # rapidsnark omits snarkjs's "curve" field
        json.dump({**json.load(open(pf)), 'curve': 'bn128'}, open(pf, 'w'))
    else:
        run(SNARKJS, 'groth16', 'prove', 'build/bp.zkey', f'build/{name}.wtns', f'build/{name}.proof.json', f'build/{name}.public.json')
    return time.time() - t


def verifier_program(C_hex, name):
    """The universal verifier with C pinned: generated once per policy, then pruned per session (pruning
    keeps the branches this session's witness takes; the CMR is the same for every session of a policy)."""
    env = {'GROTH_BINDING_JET': 'outputs_hash', 'GROTH_PIN_SIBLINGS': C_hex}
    prog = f'build/prog_{C_hex[:16]}'
    if not os.path.exists(prog + '.simpl'):
        run('python3', f'{SG}/tools/groth16_snarkjs.py', 'program', 'build/bp_vk.json', '--values', '1', '--out', prog, env=env)
    run('python3', f'{SG}/tools/groth16_snarkjs.py', 'witness', 'build/bp_vk.json', f'build/{name}.proof.json',
        f'build/{name}.public.json', '--leaves', f'build/{name}.leaves.json', '--out', f'build/{name}', env=env)
    out = run(PRUNE, prog + '.simpl', f'build/{name}.w0.json', f'build/{name}.cosigner_view.json', f'build/{name}')
    return json.loads(out.strip().splitlines()[-1])


def cosigner_view(c, R):
    """The OS core builds the blind view from the session's (c, R) itself: it never takes the user's word."""
    return blind_view_tx(c, R)


def main(name):
    sess = json.load(open(f'{B}/{name}.session.json'))
    R = tuple(sess['R']); c = sess['c']; C_hex = sess['C']
    res = {'session': name, 'app_hidden_from_cosigner': sess['app']}

    # ---- user
    res['prove_s'] = round(user_prove(name), 2)
    # ---- co-signer: blind view, engine, sign
    view = cosigner_view(c, R)
    json.dump(view, open(f'{B}/{name}.cosigner_view.json', 'w'), indent=1)
    pr = verifier_program(C_hex, name)
    res['program'] = pr
    verdict = json.loads(run(EXEC, f'build/{name}', pr['bitcoin_cmr'], f'build/{name}.cosigner_view.json', str(ZK_TIER_WU)).strip())
    verdict.pop('cosigner_signature', None)     # gateexec's own dev signature is for level 0; level 2 signs blind
    res['engine'] = verdict
    co = CoSigner(COSIGNER_SECRET, state_dir=COSIGNER_STATE)    # a fresh process: its nonces are in its store
    try:
        s = co.sign(name, c, approve=lambda _c: verdict['accepted'])
    except PermissionError as e:
        res['signed'] = False; res['reason'] = str(e)
        json.dump(res, open(f'{B}/{name}.result.json', 'w'), indent=1)
        return res
    # ---- user: unblind and check with libsecp256k1
    st = {'alpha': sess['alpha'], 'Rp': tuple(sess['Rp'])}
    sig = User(co.X).unblind(s, st)
    res['signed'] = True
    res['signature'] = sig.hex()
    res['message_m'] = sess['m']
    res['libsecp256k1_verifies'] = run(VERIFY, sess['X'], sess['m'], sig.hex()).strip() == 'true'
    res['cosigner_saw'] = {'c': '%064x' % c, 'R': ['%064x' % R[0], '%064x' % R[1]], 's': '%064x' % s,
                           'program_cmr': pr['bitcoin_cmr'], 'view_outputs_hash': view['outputs_hash']}
    json.dump(res, open(f'{B}/{name}.result.json', 'w'), indent=1)
    return res


if __name__ == '__main__':
    if '--abort' in sys.argv[2:]:
        print('burned' if CoSigner(COSIGNER_SECRET, state_dir=COSIGNER_STATE).abort(sys.argv[1]) else 'no open nonce')
    else:
        print(json.dumps(main(sys.argv[1]), indent=1))
