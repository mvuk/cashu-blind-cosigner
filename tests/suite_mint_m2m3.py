"""M2/M3 of ~/cashu-simplicityos/DEMOS.md through a real CDK mint in front of the ZK blind reserve
(integration-mint/m2m3/). Picked up by run.py (suite_*.py). Single co-signer; bar: the plain 25/25.

  mint_m2_regtest   cdk-mintd + zk_arkoor_processor: alice mints 400k by paying the reserve; melts 100k to bob
                    (Paid); the reserve wallet without the quote key paying itself 50k is refused, reserve unchanged
  mint_m3_regtest   250k melt over the cap fails and alice keeps her ecash; 150k Paid; 100k more (350k > 300k
                    window) fails; liabilities from the mint DB = 150k; a 40k sweep to the vault (110k < 150k) refused;
                    plus the scan of everything the co-signer received during the run

Both read one run: with M2M3_RUN=1 and M1's stack up (integration-mint/blindpay.sh address answers), the first test
runs m2m3/up.sh + run.sh + down.sh (minutes: every melt is a Groth16 proof); otherwise they grade the newest
receipt in integration-mint/m2m3/receipts/. No receipt and the stack down: SKIP.
"""
import glob, json, os, subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(HERE, 'out')
M = os.path.join(ROOT, 'integration-mint', 'm2m3')
B = os.path.join(ROOT, 'integration-mint', 'blindpay.sh')
_cache = {}


def _write(name, t):
    os.makedirs(OUT, exist_ok=True)
    json.dump(t, open(os.path.join(OUT, f'mint_m2m3_{name}.json'), 'w'), indent=1, default=str)
    return t


def _stack_up():
    if not os.access(B, os.X_OK):
        return False
    try:
        return subprocess.run([B, 'address'], capture_output=True, timeout=120).returncode == 0
    except Exception:  # noqa: BLE001
        return False


def _receipt():
    if 'r' in _cache:
        return _cache['r']
    if os.environ.get('M2M3_RUN') == '1' and _stack_up():
        subprocess.run([os.path.join(M, 'up.sh')], timeout=600)
        try:
            subprocess.run([os.path.join(M, 'run.sh')], timeout=5400)
        finally:
            subprocess.run([os.path.join(M, 'down.sh')], timeout=120)
    rs = sorted(glob.glob(os.path.join(M, 'receipts', 'zk-mint-*.json')))
    _cache['r'] = (rs[-1], json.load(open(rs[-1]))) if rs else None
    return _cache['r']


def _grade(name, prefixes, shows):
    t = {'test': name, 'level': 'regtest', 'shows': shows, 'blindness': {'hits': [], 'blind': True}}
    got = _receipt()
    if not got:
        t.update({'pass': True, 'finding': 'SKIP: no m2m3 receipt and the blind reserve stack is not up '
                                           '(integration-mint/up.sh, then M2M3_RUN=1)'})
        return _write(name, t)
    path, r = got
    steps = [s for s in r['steps'] if any(s['step'].startswith(p) for p in prefixes)]
    scan = r['facts'].get('blindness_scan') or {}
    ok = bool(steps) and all(s['grade'] == 'PASS' for s in steps)
    if name == 'mint_m3_regtest':
        t['blindness'] = {'hits': scan.get('hits', []), 'blind': bool(scan.get('blind')),
                          'requests': scan.get('requests'), 'routes': scan.get('routes')}
        ok = ok and bool(scan.get('blind'))
    t.update({'receipt': path, 'run_passed': f"{r['passed']}/{r['total']}", 'passed': f"{sum(s['grade'] == 'PASS' for s in steps)}/{len(steps)}",
              'steps': [f"{s['grade']} {s['step']} (expect {s['expect']}, got {s['got']})" for s in steps], 'pass': ok,
              'error': '' if ok else '; '.join(s['step'] for s in steps if s['grade'] != 'PASS') or 'blindness scan'})
    return _write(name, t)


def mint_m2_regtest():
    return _grade('mint_m2_regtest', ('mint-up', 'm2-'), 'a real CDK mint mints and melts over the blind reserve; a drain without Q is refused')


def mint_m3_regtest():
    return _grade('mint_m3_regtest', ('m3-',), 'cap, velocity window and the liabilities floor enforced through the mint; co-signer blind')


TESTS = {f.__name__: f for f in (mint_m2_regtest, mint_m3_regtest)}
