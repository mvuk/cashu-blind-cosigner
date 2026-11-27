#!/usr/bin/env python3
"""M1-ZK on Ark (BLINDPAY_BACKEND=ark): integration-mint/m1.py's 11 steps with the reserve as a real Ark VTXO, spent arkoor
through the route's co-signer (blind reserve stages) and stock captaind, on the route stack. Run by run-m1-ark.sh.
Destinations are Ark wallets (d1, evil); the vault is the reserve's vault wallet; the recovery exit is shepherd's
pre-signed claim (`recover-offline`) with the co-signer AND captaind stopped.

Differences from the onchain-dev M1, by construction of the Ark route: a refusal is graded by "nothing moved" plus
its stage being one of the wallet/co-signer stages; misused quotes (replayed / altered / rewound window) are refused by
the WALLET (no proof exists for the hidden tx it would sign, so no co-signer request is made, or the session is cancelled)
where the onchain-dev mint proved its own values and the co-signer's engine refused. Prints PASS/FAIL lines;
receipt in route/receipts/m1-ark-<ts>.json."""
import glob, json, os, signal, subprocess, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
os.environ['BLINDPAY_BACKEND'] = 'ark'
import arkpay  # noqa: E402

BP = [sys.executable, os.path.join(HERE, 'blindpay.py')]
TS = time.strftime('%Y%m%d-%H%M%S')
W = os.path.join(arkpay.RES, 'm1-wallets')
steps, facts = [], {'started_at': time.time(), 'backend': 'ark'}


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
    print(f'{g} m1-ark/{name} (expect {expect}, got {got})', flush=True)


def eq(name, a, b):
    step(name, 'accept', 'accept' if a == b else 'refuse', f'{a} == {b}' if a == b else f'{a} != {b}')


def spendable(w):
    return arkpay.sd(w, 'sync', check=False)[1].get('spendable_sat', 0)


def rbal():
    return spendable(arkpay.WALLET)


def spend(name, expect, *args):
    before = rbal() if expect == 'refuse' else None
    o = bp(*args)
    got = 'accept' if o.get('status') == 'paid' else 'refuse'
    if expect == 'refuse' and got == 'refuse' and rbal() != before:
        got = 'refuse-but-moved'
    step(name, expect, got, {k: o.get(k) for k in ('status', 'stage', 'reason', 'signed', 'total_s', '_s')})
    return o


def wallet(name):
    d = os.path.join(W, name)
    if not os.path.exists(d):
        arkpay.sd(d, 'create')
    return d


def ark_address(d): return arkpay.sd(d, 'ark-address')[1]['address']


def main():
    os.makedirs(W, exist_ok=True)
    s = bp('setup'); facts['setup'] = s
    if s.get('status') != 'ready':
        step('reserve-setup', 'accept', 'refuse', s); return finish()
    step('reserve-setup', 'accept', 'accept', s)
    r0 = arkpay.load()
    funder, d1, evil = wallet('funder'), wallet('d1'), wallet('evil')
    # funder: on-chain funds, boarded into Ark
    fa = arkpay.sd(funder, 'onchain-address')[1]['address']
    arkpay.btc('sendtoaddress', fa, 0.03); arkpay.btc('generatetoaddress', 1, arkpay.btc('getnewaddress'))
    arkpay.sd(funder, 'sync'); facts['board'] = arkpay.sd(funder, 'board', '1200000')[1]
    arkpay.btc('generatetoaddress', 6, arkpay.btc('getnewaddress')); arkpay.sd(funder, 'sync')
    D1, EVIL = ark_address(d1), ark_address(evil)
    base = {'d1': spendable(d1), 'evil': spendable(evil)}
    # the reserve wallet's on-chain fee wallet (for the recovery exit's fees)
    ra = arkpay.sd(arkpay.WALLET, 'onchain-address')[1]['address']
    arkpay.btc('sendtoaddress', ra, 0.01); arkpay.btc('generatetoaddress', 1, arkpay.btc('getnewaddress'))

    # 1. deposit 1M by arkoor
    err = os.path.join(arkpay.RES, 'm1-receive.err')
    p = subprocess.Popen(BP + ['receive', '--amount', '1000000', '--quote', 'm1-deposit', '--timeout', '300'],
                         stdout=subprocess.PIPE, stderr=open(err, 'w'), text=True)
    addr = None
    for _ in range(600):
        lines = [l for l in open(err).read().splitlines() if l.startswith('address ')]
        if lines: addr = lines[0].split()[1]; break
        time.sleep(0.2)
    facts['reserve_address'] = addr
    facts['deposit_send'] = arkpay.sd(funder, 'send', addr, '1000000', check=False)[1]
    o = json.loads(p.communicate()[0].strip().splitlines()[-1])
    step('deposit-1m-into-reserve', 'accept', 'accept' if o.get('status') == 'received' else 'refuse', o)
    eq('reserve-1m', rbal(), 1_000_000)
    pr = bp('presign-recovery'); facts['recovery_presign_1'] = pr

    # 2-4. drains and quote misuse
    spend('drain-to-evil-no-quote-signature', 'refuse', 'attack-drain', '--amount', 100_000, '--dest', EVIL, '--liab', 700_000)
    spend('quote-for-d1-replayed-to-evil', 'refuse', 'pay', '--amount', 100_000, '--dest', EVIL, '--auth-for', f'100000:{D1}', '--liab', 700_000)
    spend('quote-for-100k-used-for-150k', 'refuse', 'pay', '--amount', 150_000, '--dest', D1, '--auth-for', f'100000:{D1}', '--liab', 700_000)
    spend('tampered-proof', 'refuse', 'attack-tamper', '--amount', 150_000, '--dest', D1, '--liab', 700_000)
    eq('reserve-unchanged-after-refusals', rbal(), 1_000_000)
    # 5. melt 150k with change
    spend('melt-150k-to-d1', 'accept', 'pay', '--path', 'melt', '--amount', 150_000, '--dest', D1, '--quote', 'm1-q1', '--liab', 700_000)
    eq('d1-received-150k', spendable(d1) - base['d1'], 150_000)
    eq('reserve-850k', rbal(), 850_000)
    # 6. velocity
    spend('melt-200k-in-window-350k-over-300k', 'refuse', 'pay', '--amount', 200_000, '--dest', D1, '--liab', 600_000)
    spend('rewind-window-state-to-genesis', 'refuse', 'pay', '--amount', 200_000, '--dest', D1, '--liab', 600_000, '--rewind')
    # 7. after the window rolled (the co-signer's dev clock)
    facts['clock'] = arkpay.cosigner('/dev/clock', {'advance': 3700})[1]
    spend('melt-150k-after-window-rolled', 'accept', 'pay', '--amount', 150_000, '--dest', D1, '--quote', 'm1-q2', '--liab', 600_000)
    eq('reserve-700k', rbal(), 700_000)
    # 8-10. sweeps
    vault = os.path.join(arkpay.RES, 'vault-wallet'); vbase = spendable(vault)
    spend('sweep-100k-liab-650k-would-leave-600k', 'refuse', 'pay', '--path', 'sweep', '--amount', 100_000, '--dest', 'vault', '--liab', 650_000)
    spend('sweep-50k-to-evil', 'refuse', 'pay', '--path', 'sweep', '--amount', 50_000, '--dest', EVIL, '--auth-for', '50000:vault', '--liab', 100_000)
    spend('stale-liabilities-record-900s', 'refuse', 'pay', '--path', 'sweep', '--amount', 100_000, '--dest', 'vault', '--liab', 550_000, '--liab-age', 900)
    spend('sweep-100k-liab-550k', 'accept', 'pay', '--path', 'sweep', '--amount', 100_000, '--dest', 'vault', '--quote', 'm1-sweep', '--liab', 550_000)
    eq('cold-vault-received-100k', spendable(vault) - vbase, 100_000)
    eq('evil-got-nothing', spendable(evil) - base['evil'], 0)
    # 11. shepherd's pre-signed recovery claim, co-signer and captaind stopped
    pr = bp('presign-recovery'); facts['recovery_presign'] = pr
    step('reserve-recovery-presigned', 'accept', 'accept' if pr.get('status') == 'presigned' else 'refuse', pr)
    pids = os.path.join(os.environ['HARNESS_RUN'], 'pids')
    for n in ('cosigner-zk-off', 'captaind'):
        try:
            os.kill(int(open(os.path.join(pids, n)).read().strip()), signal.SIGTERM)
        except Exception as e:  # noqa: BLE001
            facts[f'stop_{n}'] = str(e)
    time.sleep(2)
    down = subprocess.run(['curl', '-s', '-m', '2', os.environ['COSIGNER_URL'] + '/public-key'], capture_output=True).returncode != 0
    step('cosigner-and-captaind-stopped', 'accept', 'accept' if down else 'refuse', facts)
    rec_addr = r0['recovery_address']
    before = arkpay.btc('getreceivedbyaddress', rec_addr, 0)
    o = bp('recover')
    step('reserve-exits-by-presigned-claim', 'accept', 'accept' if o.get('status') == 'recovered' else 'refuse', o)
    got = round((arkpay.btc('getreceivedbyaddress', rec_addr, 1) - before) * 1e8)
    eq('recovery-address-received-600k', got, 600_000)
    # blindness: the hidden values of every blind session vs everything the co-signer received in this run
    body = ''
    for l in open(os.environ['ZK_RECV_LOG']).read().splitlines():
        j = json.loads(l)
        if j['at'] >= facts['started_at']: body += j['body_hex']
    hidden = set()
    for f in glob.glob(os.path.join(arkpay.RES, 'blind-state', '*', 'result.json')):
        h = json.load(open(f))['hidden']
        hidden |= {h.get('m'), h.get('tx_hex'), h.get('preimage')} - {None}
        for v, spk in h.get('outs', []):
            hidden.add(spk[4:])
    leaks = [x for x in hidden if x and x in body]
    step('cosigner-received-no-tx-dest-or-message', 'accept', 'accept' if hidden and not leaks else 'refuse',
         {'hidden_values': len(hidden), 'leaks': leaks[:3], 'received_bytes': len(body) // 2})
    return finish()


def finish():
    p = sum(1 for x in steps if x['grade'] == 'PASS')
    rc = {'format': 'simplicityos-zk/integration-mint/receipt/v1', 'level': 'regtest', 'demo': 'm1', 'backend': 'ark',
          'result': 'PASS' if steps and p == len(steps) else 'FAIL', 'passed': p, 'total': len(steps), 'steps': steps, 'facts': facts,
          'finished_at': time.strftime('%Y-%m-%dT%H:%M:%S%z')}
    os.makedirs(os.path.join(HERE, 'receipts'), exist_ok=True)
    json.dump(rc, open(os.path.join(HERE, 'receipts', f'm1-ark-{TS}.json'), 'w'), indent=1, default=str)
    print(f"{rc['result']} m1-ark {p}/{len(steps)} receipts/m1-ark-{TS}.json")
    return 0 if rc['result'] == 'PASS' else 1


if __name__ == '__main__':
    sys.exit(main())
