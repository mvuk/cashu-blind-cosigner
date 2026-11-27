"""Rebuild every artifact from source into tests/build/scratch/<level>/, deterministically, and run each level
end to end in the engine. Called by tests/reproduce.sh --scratch (inside `nix develop`).

Determinism: circom is deterministic; all levels use the PSE perpetual powers of tau (pinned by SHA-256 and S3 ETag in expected.json); every
phase 2 is a fixed `zkey beacon` instead of `zkey contribute` (which mixes in OS randomness); inputs come from
fixed strings (level 0/1) or a seeded RNG (level 2, zkt.l2model). Groth16 proofs are randomized by design, so
proofs and pruned WITNESS bytes are not recorded; public signals, VKs, programs, CMRs and pruned PROGRAM bytes are.

The level-1/2 setups and proofs are over 100k constraints: they run under the shared lock
~/simplicityos-zk/.heavy.lock (mkdir; retried until free).

    python3 tests/zkt/scratch.py [0] [1] [2]        default: all three; --clean to start over
"""
import contextlib, hashlib, json, os, shutil, subprocess, sys, time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from zkt.common import ROOT, EXEC, PRUNE, R_FIELD, DetRng, sha, sha_file, merkle_root, bip340verify
from zkt.manifest import SCRATCH

NM = os.path.join(ROOT, 'toolchain', 'node_modules')
SNARKJS = os.path.join(NM, '.bin', 'snarkjs')
SG = os.path.join(ROOT, 'vendor', 'simple-groth16', 'tools', 'groth16_snarkjs.py')
LOCK = os.path.join(ROOT, '.heavy.lock')
BEACON = hashlib.sha256(b'simplicityos-zk tests/reproduce beacon v1').hexdigest()
SRC = {0: ('stage0-gate/circuit/multiplier.circom', 'multiplier'),
       1: ('level1-universal/circuit/universal_policy.circom', 'universal_policy'),
       2: ('level2-blind/circuit/blind_policy.circom', 'blind_policy')}
PTAU = {1: os.path.join(ROOT, 'toolchain', 'ptau', 'ppot_0080_18.ptau'), 2: os.path.join(ROOT, 'toolchain', 'ptau', 'ppot_0080_20.ptau')}


def log(*a):
    print(time.strftime('%H:%M:%S'), *a, flush=True)


def sh(*cmd, cwd=None, env=None):
    r = subprocess.run([str(c) for c in cmd], cwd=cwd, capture_output=True, text=True,
                       env={**os.environ, 'NODE_OPTIONS': '--max-old-space-size=20000', **(env or {})})
    if r.returncode:
        raise RuntimeError(f'{cmd[0]} failed:\n{r.stdout[-1500:]}\n{r.stderr[-1500:]}')
    return r.stdout


@contextlib.contextmanager
def heavy(what):
    while True:
        try:
            os.mkdir(LOCK); break
        except FileExistsError:
            log(f'  waiting for {LOCK} ({what})'); time.sleep(20)
    log(f'  lock taken: {what}')
    try:
        yield
    finally:
        os.rmdir(LOCK); log('  lock released')


def once(path, fn):
    if not os.path.exists(path):
        fn()
    return path


def compile_circuit(level, d):
    src, name = SRC[level]
    def comp():
        with (heavy(f'circom level {level}') if level else contextlib.nullcontext()):     # large compiles are RAM-heavy
            sh('circom', os.path.join(ROOT, src), '--r1cs', '--wasm', '--O2', '-l', NM, '-o', d)
    once(f'{d}/{name}.r1cs', comp)
    return name


def setup(level, d, name, big):
    ptau = PTAU[max(level, 1)]          # level 0 too: the pinned PSE file (2^18), no local ceremony

    def zkey():
        ctx = heavy(f'groth16 setup level {level}') if big else contextlib.nullcontext()
        with ctx:
            sh(SNARKJS, 'groth16', 'setup', f'{d}/{name}.r1cs', ptau, f'{d}/{name}_0.zkey')
            sh(SNARKJS, 'zkey', 'beacon', f'{d}/{name}_0.zkey', f'{d}/{name}.zkey', BEACON, '10', '-n=reproduce')
        os.remove(f'{d}/{name}_0.zkey')
    once(f'{d}/{name}.zkey', zkey)
    once(f'{d}/vk.json', lambda: sh(SNARKJS, 'zkey', 'export', 'verificationkey', f'{d}/{name}.zkey', f'{d}/vk.json'))


def prove(d, name, tag, inp, big, level):
    json.dump(inp, open(f'{d}/{tag}.input.json', 'w'))
    sh('node', f'{d}/{name}_js/generate_witness.js', f'{d}/{name}_js/{name}.wasm', f'{d}/{tag}.input.json', f'{d}/{tag}.wtns')
    ctx = heavy(f'groth16 prove level {level} {tag}') if big else contextlib.nullcontext()
    t = time.time()
    with ctx:
        sh(SNARKJS, 'groth16', 'prove', f'{d}/{name}.zkey', f'{d}/{tag}.wtns', f'{d}/{tag}.proof.json', f'{d}/{tag}.public.json')
    secs = time.time() - t
    ok = 'OK' in sh(SNARKJS, 'groth16', 'verify', f'{d}/vk.json', f'{d}/{tag}.public.json', f'{d}/{tag}.proof.json')
    return json.load(open(f'{d}/{tag}.public.json')), ok, round(secs, 1)


def verifier(d, tag, leaves, tx_path, pin=None):
    env = {'GROTH_BINDING_JET': 'outputs_hash', **({'GROTH_PIN_SIBLINGS': pin} if pin else {})}
    json.dump(leaves, open(f'{d}/{tag}.leaves.json', 'w'))
    prog = f'{d}/prog_{pin[:16] if pin else "nopin"}'
    once(prog + '.simpl', lambda: sh('python3', SG, 'program', f'{d}/vk.json', '--values', '1', '--out', prog, env=env))
    sh('python3', SG, 'witness', f'{d}/vk.json', f'{d}/{tag}.proof.json', f'{d}/{tag}.public.json', '--leaves',
       f'{d}/{tag}.leaves.json', '--out', f'{d}/{tag}', env=env)
    pr = json.loads(sh(PRUNE, prog + '.simpl', f'{d}/{tag}.w0.json', tx_path, f'{d}/{tag}').strip().splitlines()[-1])
    v = json.loads(sh(EXEC, f'{d}/{tag}', pr['bitcoin_cmr'], tx_path, '60000').strip().splitlines()[-1])
    return {'generated_program_sha256': sha_file(prog + '.simpl'), 'bitcoin_cmr': pr['bitcoin_cmr'], 'cost_mwu': pr['cost_mwu'],
            'pruned_program_sha256': sha_file(f'{d}/{tag}.prog'), 'prog_bytes': pr['prog_bytes'], 'wit_bytes': pr['wit_bytes'],
            'engine_accepted': v['accepted']}


def level0(d):
    sys.path.insert(0, os.path.join(ROOT, 'stage0-gate'))
    from gate_tx import OUTPUTS, outputs_hash, tx_bytes
    name = compile_circuit(0, d); setup(0, d, name, big=False)
    outs = OUTPUTS['pay']; h = outputs_hash(outs); v = int.from_bytes(h, 'big')
    json.dump({'tx': tx_bytes(outs).hex(), 'outputs': [[a, s.hex()] for a, s in outs], 'outputs_hash': h.hex()}, open(f'{d}/pay.tx.json', 'w'), indent=1)
    a = int.from_bytes(sha(b'simplicityos-zk level0 a'), 'big') % R_FIELD      # stage0-gate/prove.sh's inputs
    b = int.from_bytes(sha(b'simplicityos-zk level0 b'), 'big') % R_FIELD
    c = a * b % R_FIELD
    public, ok, secs = prove(d, name, 'pay', {'a': str(a), 'b': str(b), 'c': str(c), 'sighash': [str(v >> 128), str(v & (2**128 - 1))]}, False, 0)
    out = {'public': public, 'groth16_verify': ok, 'prove_s': secs}
    out.update(verifier(d, 'pay', {'sighash': h.hex(), 'values': [str(c)]}, f'{d}/pay.tx.json'))
    return name, out


def level1(d):
    name = compile_circuit(1, d); setup(1, d, name, big=True)
    os.makedirs(f'{d}/build', exist_ok=True)
    sh('python3', os.path.join(ROOT, 'level1-universal', 'apps.py'), cwd=d)            # writes d/build/<app>.*.json
    out = {}
    for app in ('cashu_melt', 'payroll'):
        inp = json.load(open(f'{d}/build/{app}.input.json'))
        C = json.load(open(f'{d}/build/{app}.policy.json'))['commitment_C']
        public, ok, secs = prove(d, name, app, inp, True, 1)
        r = {'C': C, 'public': public, 'groth16_verify': ok, 'prove_s': secs}
        r.update(verifier(d, app, json.load(open(f'{d}/build/{app}.leaves.json')), f'{d}/build/{app}.tx.json', pin=C))
        out[app] = r
    return name, out


def level2(d, apps=('payroll',)):
    from zkt import l2model as M
    from blind import G, N, mul, xb, blind_view_tx
    name = compile_circuit(2, d); setup(2, d, name, big=True)
    out = {}
    for app in apps:
        rng = DetRng(b'reproduce/l2/' + app.encode())
        r = rng.scalar(N); R = mul(r, G)                                    # the co-signer's nonce
        inst = M.instance(app, rng, R=R)
        view = blind_view_tx(inst['c'], R)
        json.dump(view, open(f'{d}/{app}.view.json', 'w'), indent=1)
        public, ok, secs = prove(d, name, app, inst['input'], True, 2)
        C = '%064x' % inst['C']
        res = {'C': C, 'c': '%064x' % inst['c'], 'public': public, 'public_matches_model': public == [str(inst['root'])],
               'groth16_verify': ok, 'prove_s': secs}
        res.update(verifier(d, app, {'sighash': view['outputs_hash'], 'values': [str(inst['C'])]}, f'{d}/{app}.view.json', pin=C))
        co = M.cosigner()
        if res['engine_accepted']:
            s = (r + inst['c'] * co.x) % N
            sig = xb(inst['Rp']) + ((s + inst['alpha']) % N).to_bytes(32, 'big')
            res['signature'] = sig.hex()
            res['libsecp256k1_verifies'] = bip340verify(xb(co.X).hex(), inst['m'].hex(), sig.hex())
        out[app] = res
    return name, out


def main(levels, clean=False):
    summary_path = os.path.join(SCRATCH, 'summary.json')
    summary = json.load(open(summary_path)) if os.path.exists(summary_path) else {}
    for lv in levels:
        d = os.path.join(SCRATCH, f'l{lv}')
        if clean and os.path.exists(d):
            shutil.rmtree(d)
        os.makedirs(d, exist_ok=True)
        log(f'level {lv}: {d}')
        name, res = {0: level0, 1: level1, 2: level2}[lv](d)
        summary[f'level{lv}'] = {'r1cs_sha256': sha_file(f'{d}/{name}.r1cs'), 'wasm_sha256': sha_file(f'{d}/{name}_js/{name}.wasm'),
                                 'vk_sha256': sha_file(f'{d}/vk.json'), 'beacon': BEACON, 'runs': res}
        os.makedirs(SCRATCH, exist_ok=True)
        json.dump(summary, open(summary_path, 'w'), indent=1, sort_keys=True)
        log(f'level {lv}: done', json.dumps(summary[f'level{lv}'])[:300])
    return summary


if __name__ == '__main__':
    args = sys.argv[1:]
    main([int(a) for a in args if a.isdigit()] or [0, 1, 2], clean='--clean' in args)
