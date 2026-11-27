"""The blind Cashu reserve with a real mint in front, on regtest (integration-mint/). Picked up by run.py (suite_*.py).

  mint_m1_regtest       runs integration-mint/run-m1.sh (cashu-simplicityos DEMOS.md M1, 11 steps + checks); PASS = its receipt PASS
  mint_m2_regtest       the latest M2 receipt the M2/M3 harness wrote (integration-mint/m2m3, cdk-mintd + ark-cashu)
  mint_m3_regtest       the latest M3 receipt (same run)
  mint_cosigner_blind   integration-mint/blindscan.py over every request the reserve co-signer received since the
                        latest M1 run started: no amount, destination, balance, liabilities, window state, tx or sighash
Each skips (pass, with a SKIP finding) when the integration-mint stack is down (integration-mint/up.sh).
Every receipt names its backend (onchain-dev: an on-chain P2TR reserve; ark: not built yet, see integration-mint/BLINDPAY.md).
"""
import glob, json, os, socket, subprocess, time
from zkt.common import ROOT, result

IM = os.path.join(ROOT, 'integration-mint')


def _up():
    try:
        for p in (19800, 19810, 19820):
            socket.create_connection(('127.0.0.1', p), timeout=2).close()
        return True
    except OSError:
        return False


def _skip(name, shows):
    return result(name, 'mint', 'regtest', shows, True, finding='SKIP: the integration-mint stack is not up (integration-mint/up.sh)')


def _latest(pattern, since=0):
    fs = [f for f in glob.glob(os.path.join(IM, pattern)) if os.path.getmtime(f) >= since]
    return max(fs, key=os.path.getmtime) if fs else None


def mint_m1_regtest():
    shows = 'M1 on regtest: deposit, drain/replay/over-quote refused, melt, velocity, window roll, sweep floor, vault-only, recovery exit'
    if not _up():
        return _skip('mint_m1_regtest', shows)
    t0 = time.time()
    r = subprocess.run(['bash', os.path.join(IM, 'run-m1.sh')], capture_output=True, text=True, timeout=3600)
    rec = _latest('receipts/m1-*.json', t0 - 1)
    if not rec:
        return result('mint_m1_regtest', 'mint', 'regtest', shows, False, error='no receipt: ' + (r.stdout + r.stderr)[-400:])
    d = json.load(open(rec))
    return result('mint_m1_regtest', 'mint', 'regtest', shows, d['result'] == 'PASS', accepted=d['result'] == 'PASS',
                  ms=(time.time() - t0) * 1000, receipt=rec, backend=d.get('backend'), score=f"{d['passed']}/{d['total']}",
                  failed=[s['step'] for s in d['steps'] if s['grade'] != 'PASS'])


def _m2m3(name, which):
    shows = f'{which} with cdk-mintd + ark-cashu in front of the blind reserve (the M2/M3 harness receipt)'
    if not _up():
        return _skip(name, shows)
    rec = _latest('m2m3/receipts/*.json') or _latest('receipts/m2m3-*.json')
    if not rec:
        return result(name, 'mint', 'regtest', shows, False, error='no M2/M3 receipt yet (integration-mint/m2m3)')
    d = json.load(open(rec))
    steps = [s for s in d.get('steps', []) if str(s.get('step', '')).lower().startswith(which.lower())]
    ok = bool(steps) and all(s.get('grade') == 'PASS' for s in steps)
    return result(name, 'mint', 'regtest', shows, ok, accepted=ok, receipt=rec, backend=d.get('backend'),
                  score=f"{sum(s.get('grade') == 'PASS' for s in steps)}/{len(steps)}",
                  failed=[s['step'] for s in steps if s.get('grade') != 'PASS'])


def mint_m2_regtest():
    return _m2m3('mint_m2_regtest', 'm2')


def mint_m3_regtest():
    return _m2m3('mint_m3_regtest', 'm3')


def mint_cosigner_blind():
    shows = 'everything the reserve co-signer received carries no melt amount, destination, balance, liabilities, window state, tx or sighash'
    if not _up() or not os.path.exists(os.path.join(IM, 'build', 'cosigner-received.jsonl')):
        return _skip('mint_cosigner_blind', shows)
    rec = _latest('receipts/m1-*.json')
    since = os.path.getmtime(rec) - 3600 if rec else 0
    if rec:
        since = json.load(open(rec)).get('facts', {}).get('started_at', since)
    r = subprocess.run(['python3', os.path.join(IM, 'blindscan.py'), str(since)], capture_output=True, text=True)
    try:
        s = json.loads(r.stdout.strip().splitlines()[-1])
    except Exception:  # noqa: BLE001
        return result('mint_cosigner_blind', 'mint', 'regtest', shows, False, error=(r.stderr or r.stdout)[-400:])
    ok = s['blind'] and s['hidden_spends_checked'] > 0
    t = result('mint_cosigner_blind', 'mint', 'regtest', shows, ok, accepted=ok, scan=s)
    return t


# mint_m2_regtest / mint_m3_regtest are owned by the M2/M3 harness (tests/suite_mint_m2m3.py), which overrides these readers
TESTS = {f.__name__: f for f in (mint_m1_regtest, mint_cosigner_blind)}
