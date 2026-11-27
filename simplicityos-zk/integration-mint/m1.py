#!/usr/bin/env python3
"""M1-ZK on regtest: cashu-simplicityos DEMOS.md M1's 11 steps against the blind reserve, through blindpay (the API the
mint processor uses) and the reserve co-signer daemon. Prints PASS/FAIL lines; writes receipts/m1-<ts>.json."""
import json, os, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault('BLINDPAY_RESERVE', 'm1')
from common import *  # noqa: F401,F403

BP = [sys.executable, os.path.join(HERE, 'blindpay.py')]
TS = time.strftime('%Y%m%d-%H%M%S')
steps, facts = [], {'started_at': time.time()}
BACKEND = os.environ.get('BLINDPAY_BACKEND', 'onchain-dev')


def bp(*args):
    t = time.time()
    p = subprocess.run(BP + [str(a) for a in args], capture_output=True, text=True)
    try:
        o = json.loads(p.stdout.strip().splitlines()[-1])
    except Exception:  # noqa: BLE001
        o = {'status': 'error', 'reason': (p.stderr or p.stdout)[-400:]}
    o['_rc'], o['_s'] = p.returncode, round(time.time() - t, 1)
    return o


def step(name, expect, got, detail):
    g = 'PASS' if expect == got else 'FAIL'
    steps.append({'step': name, 'expect': expect, 'got': got, 'grade': g, 'detail': detail})
    print(f'{g} m1/{name} (expect {expect}, got {got})', flush=True)


def spend(name, expect, *args, stage=None):
    o = bp(*args)
    got = 'accept' if o.get('status') == 'paid' else 'refuse'
    if expect == 'refuse' and stage and o.get('stage') != stage:
        got = f"refuse@{o.get('stage')}"; expect_s = f'refuse@{stage}'
        step(name, expect_s, got, o); return o
    step(name, expect, got, o)
    return o


def eq(name, a, b):
    step(name, 'accept', 'accept' if a == b else 'refuse', f'{a} == {b}' if a == b else f'{a} != {b}')


def clock(adv):
    req = urllib.request.Request(COSIGNER_URL + '/dev/clock', data=json.dumps({'advance': adv}).encode(), headers={'content-type': 'application/json'})
    return json.loads(urllib.request.urlopen(req).read())


import urllib.request  # noqa: E402


def rbal():
    r = jload(os.path.join(BUILD, os.environ['BLINDPAY_RESERVE'], 'reserve.json'))
    if not r['outpoint']: return 0
    t, v = r['outpoint'].split(':'); g = rpc('gettxout', t, int(v))
    return round(g['value'] * 1e8) if g else 0

D1 = rpc('getnewaddress', 'd1', 'bech32m', wallet='miner'); D1K = spk_of(D1)
EVIL = rpc('getnewaddress', 'evil', 'bech32m', wallet='miner'); EVILK = spk_of(EVIL)
VAULT = POLICY['vault']
s = bp('setup'); facts['setup'] = s
REC = s['recovery_address']; RECK = spk_of(REC)
base = {k: key_balance(v) for k, v in (('d1', D1K), ('evil', EVILK), ('vault', VAULT), ('recovery', RECK))}
facts['backend'] = BACKEND
facts['received_log_start'] = sum(1 for _ in open(os.path.join(BUILD, 'cosigner-received.jsonl'))) if os.path.exists(os.path.join(BUILD, 'cosigner-received.jsonl')) else 0

# 1. deposit
f = bp('fund', s['reserve_address'], 1_000_000)
o = bp('receive', '--amount', 1_000_000, '--quote', 'm1-deposit', '--timeout', 60)
step('deposit-1m-into-reserve', 'accept', 'accept' if o.get('status') == 'received' else 'refuse', o)
# 2-4. drains and quote misuse
spend('drain-to-evil-no-quote-signature', 'refuse', 'attack-drain', '--amount', 100_000, '--dest', EVIL, '--liab', 700_000, stage='os-core')
spend('quote-for-d1-replayed-to-evil', 'refuse', 'pay', '--amount', 100_000, '--dest', EVIL, '--auth-for', f'100000:{D1}', '--liab', 700_000, stage='engine')
spend('quote-for-100k-used-for-150k', 'refuse', 'pay', '--amount', 150_000, '--dest', D1, '--auth-for', f'100000:{D1}', '--liab', 700_000, stage='engine')
spend('tampered-proof', 'refuse', 'attack-tamper', '--amount', 150_000, '--dest', D1, '--liab', 700_000, stage='engine')
eq('reserve-unchanged-after-refusals', rbal(), 1_000_000)
# 5. melt 150k
o = spend('melt-150k-to-d1', 'accept', 'pay', '--path', 'melt', '--amount', 150_000, '--dest', D1, '--quote', 'm1-q1', '--liab', 700_000)
eq('d1-received-150k', key_balance(D1K) - base['d1'], 150_000)
eq('reserve-850k', rbal(), 850_000)
# 6. velocity
spend('melt-200k-in-window-350k-over-300k', 'refuse', 'pay', '--amount', 200_000, '--dest', D1, '--liab', 600_000, stage='no-proof')
spend('rewind-window-state-to-genesis', 'refuse', 'pay', '--amount', 200_000, '--dest', D1, '--liab', 600_000, '--rewind', stage='engine')
# 7. after the window rolled (the co-signer's dev clock; times are synthetic as in cashu-reserve's M1)
facts['clock'] = clock(3700)
spend('melt-150k-after-window-rolled', 'accept', 'pay', '--amount', 150_000, '--dest', D1, '--quote', 'm1-q2', '--liab', 600_000)
eq('reserve-700k', rbal(), 700_000)
# 8-10. sweeps
spend('sweep-100k-liab-650k-would-leave-600k', 'refuse', 'pay', '--path', 'sweep', '--amount', 100_000, '--dest', 'vault', '--liab', 650_000, stage='no-proof')
spend('sweep-50k-to-evil', 'refuse', 'pay', '--path', 'sweep', '--amount', 50_000, '--dest', EVIL, '--auth-for', '50000:vault', '--liab', 100_000, stage='no-proof')
spend('stale-liabilities-record-900s', 'refuse', 'pay', '--path', 'sweep', '--amount', 100_000, '--dest', 'vault', '--liab', 550_000, '--liab-age', 900, stage='os-core')
spend('sweep-100k-liab-550k', 'accept', 'pay', '--path', 'sweep', '--amount', 100_000, '--dest', 'vault', '--quote', 'm1-sweep', '--liab', 550_000)
eq('cold-vault-received-100k', key_balance(VAULT) - base['vault'], 100_000)
eq('evil-got-nothing', key_balance(EVILK) - base['evil'], 0)
# 11. the pre-signed recovery exit with the co-signer stopped
o = bp('presign-recovery'); facts['recovery_presign'] = o
pid = open(os.path.join(BUILD, 'pids', 'cosignerd')).read().strip()
os.kill(int(pid), 15); time.sleep(1)
down = subprocess.run(['curl', '-s', '-m', '2', COSIGNER_URL + '/'], capture_output=True).returncode != 0
step('cosigner-stopped', 'accept', 'accept' if down else 'refuse', f'pid {pid}')
o = bp('recover')
step('reserve-exits-by-presigned-claim', 'accept', 'accept' if o.get('status') == 'recovered' else 'refuse', o)
eq('recovery-address-received-600k', key_balance(RECK) - base['recovery'], 600_000)
eq('reserve-empty', rbal(), 0)

# blindness: everything the co-signer received in this run
sc = subprocess.run([sys.executable, os.path.join(HERE, 'blindscan.py'), str(facts['started_at'])], capture_output=True, text=True)
try:
    scan = json.loads(sc.stdout.strip().splitlines()[-1])
except Exception:  # noqa: BLE001
    scan = {'blind': False, 'error': sc.stderr[-300:]}
facts['received_scan'] = scan
step('cosigner-received-no-amount-dest-liab-window-tx', 'accept', 'accept' if scan.get('blind') and scan.get('hidden_spends_checked') else 'refuse', scan)
rl = os.path.join(BUILD, 'cosigner-received.jsonl')
facts['received_lines'] = [facts['received_log_start'], sum(1 for _ in open(rl))]
p = sum(1 for x in steps if x['grade'] == 'PASS')
rcpt = {'format': 'simplicityos-zk/integration-mint/receipt/v1', 'level': 'regtest', 'demo': 'm1', 'backend': BACKEND,
        'result': 'PASS' if p == len(steps) else 'FAIL', 'passed': p, 'total': len(steps), 'steps': steps, 'facts': facts,
        'finished_at': time.strftime('%Y-%m-%dT%H:%M:%S%z')}
os.makedirs(os.path.join(HERE, 'receipts'), exist_ok=True)
json.dump(rcpt, open(os.path.join(HERE, 'receipts', f'm1-{TS}.json'), 'w'), indent=1)
print(f"{rcpt['result']} m1 {p}/{len(steps)} (backend {BACKEND}) receipts/m1-{TS}.json")
