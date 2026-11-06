#!/usr/bin/env python3
"""Level 1 with change (spends.py): real payments with TWO outputs, one universal change circuit (circuit/change_policy.circom).

    output 0   pay to the allowed destination (pay <= cap)
    output 1   change back to the coin's home script (pinned in C)

Writes, per spend, build/<name>.tx.json (the spend, gate_tx.py's format), build/<name>.input.json (circuit input),
build/<name>.leaves.json (binding leaves) and build/<name>.policy.json (the secrets, and the commitment C).

    spends.py               all spends
"""
import hashlib, json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', '..', 'stage0-gate'))
from gate_tx import outputs_hash, tx_bytes
import importlib.util as _u
_s = _u.spec_from_file_location("l1_apps", os.path.join(HERE, "..", "apps.py")); _a = _u.module_from_spec(_s); _s.loader.exec_module(_a)
poseidon, h, R = _a.poseidon, _a.h, _a.R

def sha(b): return hashlib.sha256(b).digest()
def p2tr(tag): return bytes.fromhex('5120') + h(tag).to_bytes(32, 'big')

COIN = 200_000
POLICIES = {
    # a Cashu mint's reserve coin: melts to its Lightning gateway, at most 200,000 sat each, change back home
    'cashu_melt': dict(cap=200_000, allow=p2tr('lightning-gateway'), home=p2tr('cashu-reserve-coin'), salt=h('cashu change salt') % R),
    # a payroll coin: pays one employee, at most 50,000 sat per payout, change back home
    'payroll':    dict(cap=50_000, allow=p2tr('employee-7'), home=p2tr('payroll-coin'), salt=h('payroll change salt') % R),
}
SPENDS = {
    #  name                policy        pay      change    outputs (default: [pay -> allow, change -> home])
    'cashu_melt_change':   ('cashu_melt', 150_000, 50_000, None),
    'payroll_change':      ('payroll',     40_000, 160_000, None),
    'payroll_over_change': ('payroll',     60_000, 140_000, None),                       # over the cap: no witness
    'payroll_thief_change': ('payroll',    40_000, 160_000, ['allow', 'thief']),          # change elsewhere
}


def policy(name):
    a = POLICIES[name]
    allow, home = int.from_bytes(sha(a['allow']), 'big'), int.from_bytes(sha(a['home']), 'big')
    C = poseidon([a['cap'], allow >> 128, allow & (2**128 - 1), home >> 128, home & (2**128 - 1), a['salt']])
    return a, allow, home, C


def spend(name):
    pol, pay, change, shape = SPENDS[name]
    a, allow, home, C = policy(pol)
    spk = {'allow': a['allow'], 'home': a['home'], 'thief': p2tr('thief')}
    shape = shape or ['allow', 'home']
    outs = [(pay, spk[shape[0]]), (change, spk[shape[1]])]
    vh = outputs_hash(outs)
    v = int.from_bytes(vh, 'big')
    tx = {'tx': tx_bytes(outs).hex(), 'outputs': [[x, s.hex()] for x, s in outs], 'outputs_hash': vh.hex()}
    inp = {'pay': str(pay), 'change': str(change), 'cap': str(a['cap']),
           'allowHi': str(allow >> 128), 'allowLo': str(allow & (2**128 - 1)),
           'homeHi': str(home >> 128), 'homeLo': str(home & (2**128 - 1)), 'salt': str(a['salt']),
           'sighash': [str(v >> 128), str(v & (2**128 - 1))]}
    pj = {'policy': pol, 'cap': a['cap'], 'allow_spk': a['allow'].hex(), 'home_spk': a['home'].hex(),
          'allow_hi': allow >> 128, 'allow_lo': allow & (2**128 - 1), 'home_hi': home >> 128, 'home_lo': home & (2**128 - 1),
          'salt': a['salt'], 'coin_value': COIN, 'commitment_C': '%064x' % C}
    return tx, inp, {'sighash': vh.hex(), 'values': [str(C)]}, pj


if __name__ == '__main__':
    os.makedirs('build', exist_ok=True)
    for name in SPENDS:
        tx, inp, leaves, pj = spend(name)
        for k, d in (('tx', tx), ('input', inp), ('leaves', leaves), ('policy', pj)):
            json.dump(d, open(f'build/{name}.{k}.json', 'w'), indent=1)
        print(f'{name:22s} C={pj["commitment_C"]} vh={tx["outputs_hash"]}')
