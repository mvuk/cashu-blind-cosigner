#!/usr/bin/env python3
"""simplicityos-zk integration: build the co-signer evidence (SMPL\\x01 envelope) for a REAL Ark spend.

What the co-signer's engine evaluates for an arkoor spend of a solo program key (C = S') is the LOGICAL
view (shepherd-cosigner view::logical, ark_cosign::view::LogicalView): one input (the VTXO) to the
requested destinations, version ARKL, locktime 0, no fee anchor. For a full-amount payment with
change_policy plain that is exactly ONE output: (amount, destination VTXO scriptPubKey). The Groth16
gate's binding jet is outputs_hash, which depends only on the outputs, so the proof is made for
outputs_hash([(amount, dest_spk)]) and the program is pruned against a transaction with those outputs.
Every signing stage of the arkoor package (checkpoint tx, arkoor tx) is judged on that same logical
view, so one envelope serves all of them.

  zkprove.py l0 OUTDIR VALUE SPK_HEX                       Level 0 (stage0-gate: a*b=c, bound to vh)
  zkprove.py l1-policy OUTDIR APP CAP ALLOW_SPK_HEX SALT_TAG   Level 1 policy: C, and the pinned verifier text
  zkprove.py l1 OUTDIR POLICY_DIR VALUE SPK_HEX            Level 1 proof for a payment under that policy
  zkprove.py tamper IN_ENVELOPE OUT_ENVELOPE               flip one witness bit (a wrong proof)
  zkprove.py vh VALUE SPK_HEX                              print outputs_hash

Needs prunesrv running on $PRUNESRV_PORT with the program names used here ('gate', or the app names).
Every command prints one JSON line (and writes OUTDIR/meta.json).
"""
import hashlib, json, os, socket, subprocess, sys, time

ZK = os.environ.get('ZK') or os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
G0 = os.path.join(ZK, 'stage0-gate', 'build')
L1 = os.path.join(ZK, 'level1-universal', 'build')
SG = os.path.join(ZK, 'vendor', 'simple-groth16')
SNARKJS = os.path.join(ZK, 'toolchain', 'node_modules', '.bin', 'snarkjs')
LOCK = os.path.join(os.path.expanduser('~'), 'simplicityos-zk', '.heavy.lock')
R = 21888242871839275222246405745257275088548364400416034343698204186575808495617


def sha(b): return hashlib.sha256(b).digest()


def outputs_hash(outs):
    vals = sha(b''.join(v.to_bytes(8, 'big') for v, _ in outs))
    spks = sha(b''.join(sha(s) for _, s in outs))
    return sha(vals + spks)


def tx_bytes(outs):
    # the shape the pruner runs against: version 2, one input, these outputs (outputs_hash is all the gate reads)
    vi = lambda n: bytes([n])
    t = (2).to_bytes(4, 'little') + vi(1) + bytes(32) + (0xffffffff).to_bytes(4, 'little') + vi(0) + (0).to_bytes(4, 'little')
    t += vi(len(outs)) + b''.join(v.to_bytes(8, 'little') + vi(len(s)) + s for v, s in outs)
    return t + (0).to_bytes(4, 'little')


def run(cmd, **kw):
    r = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if r.returncode != 0:
        raise RuntimeError(f"{' '.join(map(str, cmd))[:200]} failed: {(r.stdout + r.stderr)[-800:]}")
    return r.stdout


def prune(name, w0, txj, prefix):
    port = int(os.environ.get('PRUNESRV_PORT', '19738'))
    with socket.create_connection(('127.0.0.1', port), timeout=600) as s:
        s.sendall(f'{name} {w0} {txj} {prefix}\n'.encode())
        out = b''
        while not out.endswith(b'\n'):
            chunk = s.recv(65536)
            if not chunk:
                break
            out += chunk
    res = json.loads(out)
    if 'error' in res:
        raise RuntimeError('prune: ' + res['error'])
    return res


def envelope(prefix):
    p, w = open(prefix + '.prog', 'rb').read(), open(prefix + '.wit', 'rb').read()
    return b'SMPL\x01' + len(p).to_bytes(4, 'little') + p + w


class heavy:
    """~/simplicityos-zk/.heavy.lock around a prove over 100k constraints"""
    def __enter__(self):
        while True:
            try:
                os.mkdir(LOCK); return self
            except FileExistsError:
                time.sleep(5)
    def __exit__(self, *a):
        os.rmdir(LOCK)


def finish(outdir, meta, env_bytes):
    open(os.path.join(outdir, 'envelope.hex'), 'w').write(env_bytes.hex())
    meta['envelope_bytes'] = len(env_bytes)
    meta['envelope_sha256'] = hashlib.sha256(env_bytes).hexdigest()
    json.dump(meta, open(os.path.join(outdir, 'meta.json'), 'w'), indent=1)
    print(json.dumps(meta))


def write_tx(outdir, outs):
    vh = outputs_hash(outs)
    json.dump({'tx': tx_bytes(outs).hex(), 'outputs': [[v, s.hex()] for v, s in outs], 'outputs_hash': vh.hex()},
              open(os.path.join(outdir, 'tx.json'), 'w'), indent=1)
    return vh


def l0(outdir, value, spk):
    os.makedirs(outdir, exist_ok=True)
    t0 = time.time()
    outs = [(value, spk)]
    vh = write_tx(outdir, outs)
    v = int.from_bytes(vh, 'big')
    base = json.load(open(os.path.join(G0, 'input.json')))   # the prover's fixed private factors a, b (c = a*b)
    json.dump({'a': base['a'], 'b': base['b'], 'c': base['c'], 'sighash': [str(v >> 128), str(v & (2**128 - 1))]},
              open(os.path.join(outdir, 'input.json'), 'w'))
    json.dump({'sighash': vh.hex(), 'values': [base['c']]}, open(os.path.join(outdir, 'leaves.json'), 'w'))
    run(['node', os.path.join(G0, 'multiplier_js', 'generate_witness.js'), os.path.join(G0, 'multiplier_js', 'multiplier.wasm'),
         os.path.join(outdir, 'input.json'), os.path.join(outdir, 'witness.wtns')])
    t1 = time.time()
    run([SNARKJS, 'groth16', 'prove', os.path.join(G0, 'mult.zkey'), os.path.join(outdir, 'witness.wtns'),
         os.path.join(outdir, 'proof.json'), os.path.join(outdir, 'public.json')])     # 60,047 constraints: no lock
    t2 = time.time()
    env = dict(os.environ, GROTH_BINDING_JET='outputs_hash')
    run(['python3', os.path.join(SG, 'tools', 'groth16_snarkjs.py'), 'witness', os.path.join(G0, 'verification_key.json'),
         os.path.join(outdir, 'proof.json'), os.path.join(outdir, 'public.json'), '--leaves', os.path.join(outdir, 'leaves.json'),
         '--out', os.path.join(outdir, 'gate')], env=env)
    t3 = time.time()
    pr = prune('gate', os.path.join(outdir, 'gate.w0.json'), os.path.join(outdir, 'tx.json'), os.path.join(outdir, 'gate'))
    t4 = time.time()
    finish(outdir, {'level': 0, 'outputs': [[value, spk.hex()]], 'outputs_hash': vh.hex(), 'cmr': pr['bitcoin_cmr'],
                    'cost_mwu': int(pr['cost_mwu']), 'prog_bytes': pr['prog_bytes'], 'wit_bytes': pr['wit_bytes'],
                    'constraints': 60047, 'public': json.load(open(os.path.join(outdir, 'public.json'))),
                    'seconds': {'witness': round(t1 - t0, 2), 'prove': round(t2 - t1, 2), 'simplicity_witness': round(t3 - t2, 2),
                                'prune': round(t4 - t3, 2)}}, envelope(os.path.join(outdir, 'gate')))


def poseidon(xs):
    js = "const {buildPoseidon}=require('circomlibjs');buildPoseidon().then(p=>{console.log(p.F.toString(p(%s.map(BigInt))))})" % json.dumps([str(x) for x in xs])
    return int(run(['node', '-e', js], cwd=os.path.join(ZK, 'toolchain')).strip())


def l1_policy(outdir, app, cap, allow_spk, salt_tag):
    os.makedirs(outdir, exist_ok=True)
    allow = int.from_bytes(sha(allow_spk), 'big')
    hi, lo = allow >> 128, allow & (2**128 - 1)
    salt = int.from_bytes(sha(salt_tag.encode()), 'big') % R
    C = poseidon([cap, hi, lo, salt])
    # the pinned verifier: the universal circuit's ONE verifier text with this app's C as the pinned constant
    # (level1-universal/prove.sh, GROTH_PIN_SIBLINGS=C); the reference texts differ in exactly that line
    ref = open(os.path.join(L1, 'cashu_melt.simpl')).read()
    old = json.load(open(os.path.join(L1, 'cashu_melt.policy.json')))['commitment_C']
    assert ref.count(f'(const 0x{old})') == 1
    open(os.path.join(outdir, f'{app}.simpl'), 'w').write(ref.replace(f'(const 0x{old})', f'(const 0x{C:064x})'))
    pol = {'app': app, 'cap': cap, 'allow_spk': allow_spk.hex(), 'allow_hi': hi, 'allow_lo': lo, 'salt': salt,
           'commitment_C': f'{C:064x}', 'program_text': os.path.join(outdir, f'{app}.simpl')}
    json.dump(pol, open(os.path.join(outdir, 'policy.json'), 'w'), indent=1)
    print(json.dumps({'app': app, 'commitment_C': pol['commitment_C'], 'cap': cap}))


def l1(outdir, poldir, value, spk):
    os.makedirs(outdir, exist_ok=True)
    pol = json.load(open(os.path.join(poldir, 'policy.json')))
    app = pol['app']
    t0 = time.time()
    outs = [(value, spk)]
    vh = write_tx(outdir, outs)
    v = int.from_bytes(vh, 'big')
    json.dump({'value': str(value), 'spk': [str(x) for x in spk], 'cap': str(pol['cap']), 'allowHi': str(pol['allow_hi']),
               'allowLo': str(pol['allow_lo']), 'salt': str(pol['salt']), 'sighash': [str(v >> 128), str(v & (2**128 - 1))]},
              open(os.path.join(outdir, 'input.json'), 'w'))
    json.dump({'sighash': vh.hex(), 'values': [str(int(pol['commitment_C'], 16))]}, open(os.path.join(outdir, 'leaves.json'), 'w'))
    r = subprocess.run(['node', os.path.join(L1, 'universal_policy_js', 'generate_witness.js'),
                        os.path.join(L1, 'universal_policy_js', 'universal_policy.wasm'),
                        os.path.join(outdir, 'input.json'), os.path.join(outdir, 'witness.wtns')], capture_output=True, text=True)
    if r.returncode != 0:
        meta = {'level': 1, 'app': app, 'outputs': [[value, spk.hex()]], 'proof': None,
                'error': 'no witness: ' + ('Assert Failed (the payment is outside the committed policy)' if 'Assert Failed' in r.stdout + r.stderr else (r.stdout + r.stderr)[-300:])}
        json.dump(meta, open(os.path.join(outdir, 'meta.json'), 'w'), indent=1)
        print(json.dumps(meta)); sys.exit(3)
    t1 = time.time()
    with heavy():   # 207,879 constraints
        t1b = time.time()
        run([SNARKJS, 'groth16', 'prove', os.path.join(L1, 'up.zkey'), os.path.join(outdir, 'witness.wtns'),
             os.path.join(outdir, 'proof.json'), os.path.join(outdir, 'public.json')])
    t2 = time.time()
    env = dict(os.environ, GROTH_BINDING_JET='outputs_hash', GROTH_PIN_SIBLINGS=pol['commitment_C'])
    run(['python3', os.path.join(SG, 'tools', 'groth16_snarkjs.py'), 'witness', os.path.join(L1, 'verification_key.json'),
         os.path.join(outdir, 'proof.json'), os.path.join(outdir, 'public.json'), '--leaves', os.path.join(outdir, 'leaves.json'),
         '--out', os.path.join(outdir, app)], env=env)
    t3 = time.time()
    pr = prune(app, os.path.join(outdir, f'{app}.w0.json'), os.path.join(outdir, 'tx.json'), os.path.join(outdir, app))
    t4 = time.time()
    finish(outdir, {'level': 1, 'app': app, 'commitment_C': pol['commitment_C'], 'outputs': [[value, spk.hex()]],
                    'outputs_hash': vh.hex(), 'cmr': pr['bitcoin_cmr'], 'cost_mwu': int(pr['cost_mwu']),
                    'prog_bytes': pr['prog_bytes'], 'wit_bytes': pr['wit_bytes'], 'constraints': 207879,
                    'public': json.load(open(os.path.join(outdir, 'public.json'))),
                    'seconds': {'witness': round(t1 - t0, 2), 'lock_wait': round(t1b - t1, 2), 'prove': round(t2 - t1b, 2),
                                'simplicity_witness': round(t3 - t2, 2), 'prune': round(t4 - t3, 2)}},
           envelope(os.path.join(outdir, app)))


def tamper(src, dst):
    e = bytearray(bytes.fromhex(open(src).read().strip()))
    plen = int.from_bytes(e[5:9], 'little')
    w0 = 9 + plen
    i = w0 + (len(e) - w0) // 2      # a bit in the middle of the witness (the proof's points)
    e[i] ^= 1
    open(dst, 'w').write(e.hex())
    print(json.dumps({'tampered_byte': i, 'envelope_sha256': hashlib.sha256(bytes(e)).hexdigest()}))


if __name__ == '__main__':
    a = sys.argv[1:]
    if not a:
        print(__doc__); sys.exit(2)
    if a[0] == 'l0':
        l0(a[1], int(a[2]), bytes.fromhex(a[3]))
    elif a[0] == 'l1-policy':
        l1_policy(a[1], a[2], int(a[3]), bytes.fromhex(a[4]), a[5])
    elif a[0] == 'l1':
        l1(a[1], a[2], int(a[3]), bytes.fromhex(a[4]))
    elif a[0] == 'tamper':
        tamper(a[1], a[2])
    elif a[0] == 'vh':
        print(outputs_hash([(int(a[1]), bytes.fromhex(a[2]))]).hex())
    else:
        print(__doc__); sys.exit(2)
