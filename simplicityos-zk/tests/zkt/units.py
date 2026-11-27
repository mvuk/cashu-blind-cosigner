"""Unit tests: every witness vector of a circuit, no proving. One test per circuit; each vector's outcome
(root, or failing template/line/source) is in the transcript."""
import os, time
from concurrent.futures import ThreadPoolExecutor
from . import vectors, witness
from .common import result

LEVEL = {'multiplier': 0, 'universal_policy': 1, 'blind_policy': 2}


def run_circuit(circuit, name):
    vs = vectors.ALL[circuit]()
    t0 = time.time()

    def one(vec):
        got = witness.run(circuit, vec['input'])
        return {'vector': vec['name'], 'group': vec['group'], 'why': vec['why'], 'expect': list(vec['expect']),
                'got': {k: got.get(k) for k in ('ok', 'template', 'file', 'line', 'source')} |
                       ({'caller': got['stack'][1]} if len(got.get('stack') or []) > 1 else {}) |
                       ({'root': str(got['root'])} if got.get('ok') else {}),
                'pass': witness.check(vec, got, vec['expected_root'])}

    workers = int(os.environ.get('ZKT_WITNESS_JOBS', {'blind_policy': '3', 'nested_change': '2'}.get(circuit, '1')))
    with ThreadPoolExecutor(workers) as ex:
        rows = list(ex.map(one, vs))
    bad = [r['vector'] for r in rows if not r['pass']]
    findings = [f"{r['vector']}: {r['why']}" for r in rows if r['group'].startswith('finding') and r['pass']]
    return result(name, LEVEL[circuit], 'unit', f'{circuit}: {len(rows)} witness vectors (positive and negative) per constraint group',
                  not bad, accepted=None, finding='; '.join(findings) or None, ms=round((time.time() - t0) * 1000, 1), error=', '.join(bad),
                  vectors=rows, n_vectors=len(rows), n_failed=len(bad))


def u0_multiplier_vectors():
    return run_circuit('multiplier', 'u0_multiplier_vectors')


def u1_universal_policy_vectors():
    return run_circuit('universal_policy', 'u1_universal_policy_vectors')


def u2_blind_policy_vectors():
    return run_circuit('blind_policy', 'u2_blind_policy_vectors')


def u3_generator_patches():
    """The simple-groth16 fork's two patches, read off the generated programs (no generation needed):
    GROTH_BINDING_JET=outputs_hash: the binding jet is jet_outputs_hash, never Elements' sig_all_hash;
    GROTH_PIN_SIBLINGS=C: the policy commitment is a program constant, and two apps' verifiers differ in exactly
    that one line (so the CMR, which the coin commits to, fixes the policy)."""
    import glob, json, re
    from .common import L0, L1, L2
    rows = []
    progs = [f'{L0}/gate.simpl', f'{L1}/cashu_melt.simpl', f'{L1}/payroll.simpl'] + sorted(glob.glob(f'{L2}/prog_*.simpl'))
    texts = {p: open(p).read() for p in progs}
    for p, t in texts.items():
        rows.append({'program': os.path.basename(p), 'jet_outputs_hash': t.count('jet_outputs_hash'),
                     'sig_all_hash': t.count('sig_all_hash'), 'pass': t.count('jet_outputs_hash') == 1 and 'sig_all_hash' not in t})
    for app in ('cashu_melt', 'payroll'):
        C = json.load(open(f'{L1}/{app}.policy.json'))['commitment_C']
        rows.append({'program': f'{app}.simpl', 'pins_C': C[:16], 'pass': f'(const 0x{C})' in texts[f'{L1}/{app}.simpl']})
    for p in sorted(glob.glob(f'{L2}/prog_*.simpl')):
        pre = os.path.basename(p)[5:21]
        rows.append({'program': os.path.basename(p), 'pins_C_prefix': pre,
                     'pass': re.search(r'\(const 0x' + pre + r'[0-9a-f]{48}\)', texts[p]) is not None})
    a, b = texts[f'{L1}/cashu_melt.simpl'].splitlines(), texts[f'{L1}/payroll.simpl'].splitlines()
    differ = [i for i, (x, y) in enumerate(zip(a, b)) if x != y]
    rows.append({'program': 'cashu_melt vs payroll', 'lines_that_differ': len(differ), 'pass': len(a) == len(b) and len(differ) == 1})
    bad = [r['program'] for r in rows if not r['pass']]
    return result('u3_generator_patches', None, 'unit', 'generator patches: outputs_hash binding jet in every program, '
                  'C pinned as a constant, verifiers differ only in C', not bad, error=', '.join(bad), checks=rows)


TESTS = {f.__name__: f for f in (u0_multiplier_vectors, u1_universal_policy_vectors, u2_blind_policy_vectors,
                                 u3_generator_patches)}
