#!/usr/bin/env python3
"""Level 1 apps: different policies, ONE universal circuit. Writes, per app, build/<app>.tx.json (the spend),
build/<app>.input.json (circuit input), build/<app>.leaves.json (binding leaves) and build/<app>.policy.json
(the secrets: cap, allowed spk, salt; and the commitment C, which the co-signer does see).

    apps.py                 all apps
Poseidon is computed by circomlibjs (node), the same function the circuit uses.
"""
import hashlib, json, os, subprocess, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'stage0-gate'))
from gate_tx import outputs_hash, tx_bytes

def sha(b): return hashlib.sha256(b).digest()
def h(tag): return int.from_bytes(sha(tag.encode()), 'big')

R = 21888242871839275222246405745257275088548364400416034343698204186575808495617
APPS = {
    # a Cashu mint's reserve: melts only to its Lightning gateway, at most 200,000 sat each
    'cashu_melt':   dict(cap=200_000, allow=bytes.fromhex('5120' + h('lightning-gateway').to_bytes(32, 'big').hex()),
                         pay=150_000, salt=h('cashu salt') % R),
    # a payroll coin: pays one employee, at most 50,000 sat per payout
    'payroll':      dict(cap=50_000, allow=bytes.fromhex('5120' + h('employee-7').to_bytes(32, 'big').hex()),
                         pay=40_000, salt=h('payroll salt') % R),
    # the payroll policy, broken: 60,000 sat is over its cap, so no proof can exist
    'payroll_over': dict(cap=50_000, allow=bytes.fromhex('5120' + h('employee-7').to_bytes(32, 'big').hex()),
                         pay=60_000, salt=h('payroll salt') % R),
}

def poseidon(xs):
    js = "const {buildPoseidon}=require('circomlibjs');buildPoseidon().then(p=>{console.log(p.F.toString(p(%s.map(BigInt))))})" % json.dumps([str(x) for x in xs])
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'toolchain')
    return int(subprocess.run(['node', '-e', js], capture_output=True, text=True, check=True, cwd=root).stdout.strip())

if __name__ == '__main__':
    os.makedirs('build', exist_ok=True)
    for name, a in APPS.items():
        outs = [(a['pay'], a['allow'])]
        vh = outputs_hash(outs)
        v = int.from_bytes(vh, 'big')
        allow = int.from_bytes(sha(a['allow']), 'big')
        hi, lo = allow >> 128, allow & (2**128 - 1)
        C = poseidon([a['cap'], hi, lo, a['salt']])
        json.dump({'tx': tx_bytes(outs).hex(), 'outputs': [[a['pay'], a['allow'].hex()]], 'outputs_hash': vh.hex()},
                  open(f'build/{name}.tx.json', 'w'), indent=1)
        json.dump({'value': str(a['pay']), 'spk': [str(x) for x in a['allow']], 'cap': str(a['cap']),
                   'allowHi': str(hi), 'allowLo': str(lo), 'salt': str(a['salt']),
                   'sighash': [str(v >> 128), str(v & (2**128 - 1))]}, open(f'build/{name}.input.json', 'w'))
        json.dump({'sighash': vh.hex(), 'values': [str(C)]}, open(f'build/{name}.leaves.json', 'w'))
        json.dump({'cap': a['cap'], 'allow_spk': a['allow'].hex(), 'allow_hi': hi, 'allow_lo': lo, 'salt': a['salt'],
                   'commitment_C': '%064x' % C}, open(f'build/{name}.policy.json', 'w'), indent=1)
        print(f'{name:13s} C={C:064x} vh={vh.hex()}')
