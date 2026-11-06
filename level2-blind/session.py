#!/usr/bin/env python3
"""One level-2 session, end to end on the user's side: the co-signer's nonce R, a hidden payment, the
blinding, and the circuit input. Writes build/<name>.{input,leaves,view,session}.json (the USER's files).

The co-signer draws the nonce in its own store (build/cosigner_state/, nonce_store.py): r never reaches the
user's files, and the store refuses a second open session for the key, so run cosign.py <name> (which signs or
burns the nonce) before the next session.py, or `cosign.py <name> --abort`.

    session.py <name> <app>     app: cashu_melt | payroll | payroll_over
"""
import json, os, sys
from blind import *

def limbs(v): return [str((v >> (64 * i)) & (2**64 - 1)) for i in range(4)]
def hilo(b): v = int.from_bytes(b, 'big'); return [str(v >> 128), str(v & (2**128 - 1))]

R_FIELD = 21888242871839275222246405745257275088548364400416034343698204186575808495617
COSIGNER_SECRET = int.from_bytes(sha(b'dev co-signer key'), 'big') % N      # dev only
COSIGNER_STATE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'build', 'cosigner_state')   # the co-signer's own
APPS = {
    'cashu_melt':   dict(cap=200_000, key=sha(b'lightning-gateway'), pay=150_000, salt=b'cashu salt'),
    'payroll':      dict(cap=50_000,  key=sha(b'employee-7'),        pay=40_000,  salt=b'payroll salt'),
    'payroll_over': dict(cap=50_000,  key=sha(b'employee-7'),        pay=60_000,  salt=b'payroll salt'),
}

def poseidon(xs):
    import subprocess
    js = "const {buildPoseidon}=require('circomlibjs');buildPoseidon().then(p=>{console.log(p.F.toString(p(%s.map(BigInt))))})" % json.dumps([str(x) for x in xs])
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'toolchain')
    return int(subprocess.run(['node', '-e', js], capture_output=True, text=True, check=True, cwd=root).stdout.strip())

def make(name, app, state_dir=COSIGNER_STATE, out_dir=None):
    out_dir = out_dir or os.path.join(os.path.dirname(os.path.abspath(__file__)), 'build')
    a = APPS[app]
    co = CoSigner(COSIGNER_SECRET, state_dir=state_dir)   # the co-signer's side: only commit() runs here
    Xx = xb(co.X)
    spk_in = bytes.fromhex('5120') + Xx                    # the coin: P2TR key path to X
    outs = [(a['pay'], bytes.fromhex('5120') + a['key'])]
    m = bip341_sighash(200_000, spk_in, outs)
    R = co.commit(name)                                    # the co-signer's nonce (r stays in ITS store)
    c, st = User(co.X).blind(R, m)
    view = blind_view_tx(c, R)
    salt = int.from_bytes(sha(a['salt']), 'big') % R_FIELD
    kh, kl = hilo(a['key'])
    C = poseidon([a['cap'], int(kh), int(kl), salt])
    outpoint = bytes(32) + b'\xff\xff\xff\xff'
    inp = {
        'value': str(a['pay']), 'key': [kh, kl], 'locktime': '0',
        'shaPrevouts': hilo(sha(outpoint)), 'shaAmounts': hilo(sha((200_000).to_bytes(8, 'little'))),
        'shaSpks': hilo(sha(bytes([len(spk_in)]) + spk_in)), 'shaSeqs': hilo(sha((0xffffffff).to_bytes(4, 'little'))),
        'cap': str(a['cap']), 'salt': str(salt),
        'alpha': limbs(st['alpha']), 'beta': limbs(st['beta']),
        'R': [limbs(R[0]), limbs(R[1])], 'c': limbs(c),
    }
    os.makedirs(out_dir, exist_ok=True)
    b = lambda f: os.path.join(out_dir, f)
    json.dump(inp, open(b(f'{name}.input.json'), 'w'))
    json.dump({'sighash': view['outputs_hash'], 'values': [str(C)]}, open(b(f'{name}.leaves.json'), 'w'))
    json.dump(view, open(b(f'{name}.view.json'), 'w'), indent=1)
    # the user's private session state (to unblind later). The co-signer's nonce secret is NOT here.
    json.dump({'app': app, 'm': m.hex(), 'c': c, 'R': [R[0], R[1]], 'alpha': st['alpha'], 'beta': st['beta'],
               'Rp': [st['Rp'][0], st['Rp'][1]], 'C': '%064x' % C, 'X': Xx.hex(),
               'outputs': [[o[0], o[1].hex()] for o in outs]},
              open(b(f'{name}.session.json'), 'w'), indent=1)
    print(f'{name}: app={app} C={C:064x} view outputs_hash={view["outputs_hash"]}')
    return b(f'{name}.session.json')


if __name__ == '__main__':
    make(sys.argv[1], sys.argv[2])
