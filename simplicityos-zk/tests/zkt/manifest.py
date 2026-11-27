"""The artifact manifest (tests/expected.json): SHA-256 of every artifact, CMRs and public signals, in three
sections, so drift is caught and its cause is clear.

  deterministic  must never change unless a source changes: r1cs and wasm (circom), the PSE ptau files (SHA-256
                 and the S3 ETag), circuit inputs, transactions, policy commitments C, the level-0/1 public
                 signals, and seeded level-2 instances
  cached         the dev builds in stage0-gate/, level1-universal/, level2-blind/build: their phase-2 setup
                 used `snarkjs zkey contribute -e=...`, and snarkjs mixes 64 bytes of OS randomness into that
                 entropy, so these VKs (and the CMRs, programs and pruned bytes derived from them) cannot be
                 rebuilt bit-for-bit. Recorded so the cached artifacts the tests use are pinned.
  scratch        tests/build/scratch, rebuilt by tests/reproduce.sh --scratch with a fixed-beacon phase 2
                 (`zkey beacon`), so VK, generated program, CMR and pruned program bytes are reproducible.

    python3 tests/zkt/manifest.py check   [section ...]     compare with tests/expected.json
    python3 tests/zkt/manifest.py record  [section ...]     write the current values into tests/expected.json
"""
import glob, hashlib, json, os, subprocess, sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from zkt.common import ROOT, TESTS, L0, L1, L2, DetRng, sha_file, result

L1C = os.path.join(ROOT, 'level1-universal', 'change', 'build')            # level 1 with change
L2NC = os.path.join(ROOT, 'level2-blind', 'nested', 'change', 'build')     # nested level 2 with change
L1C_SPENDS = ('cashu_melt_change', 'payroll_change', 'payroll_over_change', 'payroll_thief_change')

EXPECTED = os.path.join(TESTS, 'expected.json')
SCRATCH = os.path.join(TESTS, 'build', 'scratch')
PTAU = os.path.join(ROOT, 'toolchain', 'ptau')
PTAU_ETAG = {'ppot_0080_18.ptau': '3819bfa533260b6f5dca926c7063d57e-37',       # S3 HEAD, 2026-11-06
             'ppot_0080_20.ptau': '6ff9d2ec863c7a598dee80836c38ebb6-145'}


def rel(p):
    return os.path.relpath(p, ROOT)


def etag(path, part_mib=8):
    part, ds, n = part_mib * 2**20, b'', 0
    with open(path, 'rb') as f:
        while (chunk := f.read(part)):
            ds += hashlib.md5(chunk).digest(); n += 1
    return f'{hashlib.md5(ds).hexdigest()}-{n}'


def files(paths):
    return {rel(p): sha_file(p) for p in paths if os.path.exists(p)}


def deterministic():
    from zkt import l2model as M
    d = {}
    d['r1cs'] = files([f'{L0}/multiplier.r1cs', f'{L1}/universal_policy.r1cs', f'{L2}/blind_policy.r1cs',
                       f'{L1C}/change_policy.r1cs', f'{L2NC}/nested_change.r1cs'])
    d['wasm'] = files([f'{L0}/multiplier_js/multiplier.wasm', f'{L1}/universal_policy_js/universal_policy.wasm',
                       f'{L2}/blind_policy_js/blind_policy.wasm', f'{L1C}/change_policy_js/change_policy.wasm',
                       f'{L2NC}/nested_change_js/nested_change.wasm'])
    d['circuit_sources'] = files(sorted(glob.glob(f'{ROOT}/stage0-gate/circuit/*.circom') + glob.glob(f'{ROOT}/level1-universal/circuit/*.circom')
                                        + glob.glob(f'{ROOT}/level2-blind/circuit/*.circom')
                                        + glob.glob(f'{ROOT}/level1-universal/change/circuit/*.circom')
                                        + glob.glob(f'{ROOT}/level2-blind/nested/change/circuit/*.circom')))
    # the change setups use a fixed-beacon phase 2 (setup.sh: `zkey beacon`), so their VKs are deterministic too
    d['change_vk'] = files([f'{L1C}/cp_vk.json', f'{L2NC}/nc_vk.json'])
    d['change_inputs'] = files([f'{L1C}/{s}.{k}.json' for s in L1C_SPENDS for k in ('input', 'leaves', 'policy', 'tx')])
    d['change_policy_commitments'] = {s: json.load(open(f'{L1C}/{s}.policy.json'))['commitment_C'] for s in L1C_SPENDS
                                      if os.path.exists(f'{L1C}/{s}.policy.json')}
    d['ptau'] = {}
    for name, want in PTAU_ETAG.items():
        p = os.path.join(PTAU, name)
        if os.path.exists(p):
            d['ptau'][name] = {'bytes': os.path.getsize(p), 'sha256': sha_file(p), 's3_etag': etag(p), 'etag_matches_s3': etag(p) == want}
    d['inputs'] = files([f'{L0}/input.json', f'{L0}/leaves.json', f'{L0}/pay.tx.json', f'{L0}/redirect.tx.json']
                        + [f'{L1}/{a}.{k}.json' for a in ('cashu_melt', 'payroll', 'payroll_over') for k in ('input', 'leaves', 'policy', 'tx')])
    d['policy_commitments'] = {a: json.load(open(f'{L1}/{a}.policy.json'))['commitment_C'] for a in ('cashu_melt', 'payroll')}
    d['public_signals'] = {rel(p): json.load(open(p)) for p in [f'{L0}/public.json', f'{L1}/cashu_melt.public.json', f'{L1}/payroll.public.json']}
    inst = M.instance('payroll', DetRng(b'manifest/l2'))
    d['l2_seeded_instance'] = {'input_sha256': hashlib.sha256(json.dumps(inst['input'], sort_keys=True).encode()).hexdigest(),
                               'c': '%064x' % inst['c'], 'C': '%064x' % inst['C'], 'root': str(inst['root'])}
    d['l2_policy_commitments'] = {a: '%064x' % M.commitment(M.S.APPS[a]['cap'], M.S.APPS[a]['key'], M.salt_of(M.S.APPS[a]['salt']))
                                  for a in ('cashu_melt', 'payroll')}
    return d


def cached():
    c = {}
    c['vk'] = files([f'{L0}/verification_key.json', f'{L1}/verification_key.json', f'{L2}/bp_vk.json'])
    c['generated_programs'] = files([f'{L0}/gate.simpl', f'{L1}/cashu_melt.simpl', f'{L1}/payroll.simpl']
                                    + sorted(glob.glob(f'{L2}/prog_*.simpl')))
    c['pruned_programs'] = files([f'{L0}/gate_pay.prog', f'{L1}/cashu_melt.prog', f'{L1}/payroll.prog', f'{L2}/s1.prog', f'{L2}/s2.prog'])
    c['cmr'] = {'l0_gate_pay': '2a55c6df60d3ea84bf6e5e325e91132a6146c0a57717c51559e8174833948f47'}
    for a in ('cashu_melt', 'payroll'):
        pr = json.load(open(f'{L1}/{a}.prune.json'))
        c['cmr'][f'l1_{a}'] = pr['bitcoin_cmr']
        c.setdefault('cost_mwu', {})[f'l1_{a}'] = pr['cost_mwu']
    c['change_generated_programs'] = files(sorted(glob.glob(f'{L1C}/prog_*.simpl') + glob.glob(f'{L2NC}/prog_*.simpl')))
    c['change_pruned_programs'] = files([f'{L1C}/cashu_melt_change.prog', f'{L1C}/payroll_change.prog',
                                         f'{L2NC}/nc1.prog', f'{L2NC}/nc2.prog'])
    for sp in ('cashu_melt_change', 'payroll_change'):
        if os.path.exists(f'{L1C}/{sp}.prune.json'):
            pr = json.load(open(f'{L1C}/{sp}.prune.json'))
            c['cmr'][f'l1c_{sp}'] = pr['bitcoin_cmr']
            c.setdefault('cost_mwu', {})[f'l1c_{sp}'] = pr['cost_mwu']
    for s in ('nc1', 'nc2'):
        if os.path.exists(f'{L2NC}/{s}.result.json'):
            pr = json.load(open(f'{L2NC}/{s}.result.json'))['program']
            c['cmr'][f'l2nc_{s}'] = pr['bitcoin_cmr']
            c.setdefault('cost_mwu', {})[f'l2nc_{s}'] = pr['cost_mwu']
    for s in ('s1', 's2'):
        if os.path.exists(f'{L2}/{s}.result.json'):
            pr = json.load(open(f'{L2}/{s}.result.json'))['program']
            c['cmr'][f'l2_{s}'] = pr['bitcoin_cmr']
            c.setdefault('cost_mwu', {})[f'l2_{s}'] = pr['cost_mwu']
    return c


def scratch():
    p = os.path.join(SCRATCH, 'summary.json')
    if not os.path.exists(p):
        return {}

    def strip(x):      # timings are measurements, not artifacts
        if isinstance(x, dict):
            return {k: strip(v) for k, v in x.items() if k != 'prove_s'}
        return x
    return strip(json.load(open(p)))


SECTIONS = {'deterministic': deterministic, 'cached': cached, 'scratch': scratch}


def diff(want, got, path=''):
    out = []
    if isinstance(want, dict) and isinstance(got, dict):
        for k in sorted(set(want) | set(got)):
            if k not in got:
                out.append(f'{path}/{k}: missing')
            elif k not in want:
                out.append(f'{path}/{k}: new (not in expected.json)')
            else:
                out += diff(want[k], got[k], f'{path}/{k}')
    elif want != got:
        out.append(f'{path}: expected {str(want)[:20]}.., got {str(got)[:20]}..')
    return out


def check(sections):
    exp = json.load(open(EXPECTED)) if os.path.exists(EXPECTED) else {}
    rep = {}
    for s in sections:
        got = SECTIONS[s]()
        if s == 'scratch' and not got:
            rep[s] = ['skipped: no tests/build/scratch/summary.json (run tests/reproduce.sh --scratch)']
            continue
        rep[s] = diff(exp.get(s, {}), got) if s in exp else ['not recorded in expected.json']
    return rep


def record(sections):
    exp = json.load(open(EXPECTED)) if os.path.exists(EXPECTED) else {}
    for s in sections:
        v = SECTIONS[s]()
        if v:
            exp[s] = v
    exp['_about'] = __doc__.strip().splitlines()[0]
    json.dump(exp, open(EXPECTED, 'w'), indent=1, sort_keys=True)
    return exp


def repro_manifest():
    rep = check(['deterministic', 'cached', 'scratch'])
    drift = {s: d for s, d in rep.items() if d and not d[0].startswith('skipped')}
    ptau_ok = all(v.get('etag_matches_s3') for v in deterministic()['ptau'].values())
    return result('repro_manifest', None, 'repro', 'artifacts match tests/expected.json (r1cs, wasm, ptau SHA-256 + S3 ETag, '
                  'inputs, C, public signals, VKs, CMRs, programs, pruned bytes)', not drift and ptau_ok,
                  accepted=None, error='; '.join(f'{s}: {len(d)} drift' for s, d in drift.items()), report=rep,
                  ptau_etags_match_s3=ptau_ok)


TESTS = {'repro_manifest': repro_manifest}

if __name__ == '__main__':
    cmd, secs = sys.argv[1], sys.argv[2:] or list(SECTIONS)
    if cmd == 'record':
        record(secs); print('recorded', ', '.join(secs), '->', rel(EXPECTED))
    else:
        rep = check(secs)
        for s, d in rep.items():
            print(f'{s:14s} {"OK" if not d else ""}')
            for line in d:
                print('   ', line)
        sys.exit(1 if any(d and not d[0].startswith('skipped') for d in rep.values()) else 0)
