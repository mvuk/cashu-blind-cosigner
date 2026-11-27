#!/usr/bin/env python3
"""The blind Cashu reserve, end to end: one reserve, a sequence of spends, honest ones and rug attempts.
Each accepted spend runs the whole path: witness → Groth16 proof → OS core admission (L's signature,
freshness) → blind view → SimplicityOS engine (libsimplicity, Bitcoin jets, universal verifier with C pinned)
→ blind signature → unblind → libsecp256k1 checks the BIP340 signature on the hidden transaction.

    run.py                      (after setup.sh; PROVER=rapidsnark for the native prover)

Writes out/<case>.json and out/summary.json.
"""
import json, os, subprocess, sys, time
from reserve import *

B = os.path.join(HERE, 'build')
OUT = os.path.join(HERE, 'out')
SG = os.path.join(ROOT, 'vendor', 'simple-groth16')
SNARKJS = os.path.join(ROOT, 'toolchain', 'node_modules', '.bin', 'snarkjs')
RAPIDSNARK = os.path.join(ROOT, 'tools', 'rapidsnark', 'bin', 'prover')
PRUNE = os.path.join(ROOT, 'tools', 'btcprune', 'target', 'release', 'btcprune')
EXEC = os.path.join(ROOT, 'tools', 'gateexec', 'target', 'release', 'gateexec')
VERIFY = os.path.join(ROOT, 'tools', 'bip340verify', 'target', 'release', 'bip340verify')
ZK_TIER_WU = 60_000
T0 = 1_794_000_000                       # the reserve's first window starts here (unix seconds)

POLICY = dict(meltCap=200_000, velCap=300_000, windowLen=3600, minOut=330, vault=sha(b'cold-vault'))
D1 = sha(b'melt destination D1')
GATEWAY = sha(b'lightning-gateway')
EVIL = sha(b'EVIL')
AUTH = {'Q': Authoriser(Q_SECRET, 0), 'Op': Authoriser(OP_SECRET, 1),
        'forger': Authoriser(int.from_bytes(sha(b'not the quote key'), 'big') % N, 0)}


def run(*cmd, env=None):
    r = subprocess.run(cmd, cwd=HERE, capture_output=True, text=True, env={**os.environ, **(env or {})})
    if r.returncode: raise RuntimeError(f'{cmd[0]}: {r.stderr.strip()[-600:] or r.stdout.strip()[-600:]}')
    return r.stdout


def witness(sid, inp):
    json.dump(inp, open(f'{B}/{sid}.input.json', 'w'))
    try:
        run('node', 'build/reserve_js/generate_witness.js', 'build/reserve_js/reserve.wasm',
            f'build/{sid}.input.json', f'build/{sid}.wtns')
        return True, None
    except RuntimeError as e:
        line = next((l for l in str(e).splitlines() if 'Assert Failed' in l or 'Error' in l), str(e).splitlines()[0])
        return False, line.strip()


def prove(sid):
    t = time.time()
    if os.environ.get('PROVER') == 'rapidsnark':
        run(RAPIDSNARK, 'build/rs.zkey', f'build/{sid}.wtns', f'build/{sid}.proof.json', f'build/{sid}.public.json')
        pf = f'{B}/{sid}.proof.json'
        json.dump({**json.load(open(pf)), 'curve': 'bn128'}, open(pf, 'w'))
    else:
        run(SNARKJS, 'groth16', 'prove', 'build/rs.zkey', f'build/{sid}.wtns', f'build/{sid}.proof.json', f'build/{sid}.public.json')
    return round(time.time() - t, 1)


def engine(sid, C_hex, view, mint_view):
    """The mint builds its verifier witness (and prunes) against the blind view ITS proof is for; the co-signer's
    engine then runs that envelope against the blind view the OS core built itself. The universal verifier for
    this circuit is generated once per policy commitment C (pinned). If the two views differ (a lie about the
    liabilities, a rewound window state), the outputs_hash binding fails inside the engine."""
    env = {'GROTH_BINDING_JET': 'outputs_hash', 'GROTH_PIN_SIBLINGS': C_hex}
    prog = f'build/prog_{C_hex[:16]}'
    if not os.path.exists(os.path.join(HERE, prog + '.simpl')):
        run('python3', f'{SG}/tools/groth16_snarkjs.py', 'program', 'build/rs_vk.json', '--values', '1', '--out', prog, env=env)
    json.dump(view, open(f'{B}/{sid}.cosigner_view.json', 'w'), indent=1)
    json.dump(mint_view, open(f'{B}/{sid}.mint_view.json', 'w'), indent=1)
    json.dump({'sighash': mint_view['outputs_hash'], 'values': [str(int(C_hex, 16))]}, open(f'{B}/{sid}.leaves.json', 'w'))
    run('python3', f'{SG}/tools/groth16_snarkjs.py', 'witness', 'build/rs_vk.json', f'build/{sid}.proof.json',
        f'build/{sid}.public.json', '--leaves', f'build/{sid}.leaves.json', '--out', f'build/{sid}', env=env)
    pr = json.loads(run(PRUNE, prog + '.simpl', f'build/{sid}.w0.json', f'build/{sid}.mint_view.json', f'build/{sid}').strip().splitlines()[-1])
    v = json.loads(run(EXEC, f'build/{sid}', pr['bitcoin_cmr'], f'build/{sid}.cosigner_view.json', str(ZK_TIER_WU)).strip())
    v.pop('cosigner_signature', None)
    return pr, v


def case(cid, what, expect, co, L, mint, *, path, x, dest, now, liab, t=None, liab_claimed=None,
         change_to=None, claim_state=None, auth_by=None, auth_for=None):
    """One spend attempt. liab is what L attests; liab_claimed is what the mint puts in its proof (a lie).
    auth_by: who signs the authorisation (default: Q for a melt, Op for a sweep; 'forger' for a key that
    isn't the reserve's); auth_for: the (x, dest) it signs, if not this payment (a replayed quote)."""
    res = {'case': cid, 'what': what, 'expect': expect, 'reserve_before': mint.bal,
           'window_before': {'melted': mint.melted, 'start': mint.wstart}}
    R, now = co.begin(cid, now)
    C = co.C
    rec, saltL = L.attest(C, liab, now if t is None else t)
    signer = AUTH[auth_by] if auth_by else (AUTH['Q'] if path == 0 else AUTH['Op'])
    ax, ad = auth_for or (x, dest)
    auth, saltA = signer.authorise(C, ax, ad)
    sp = mint.spend(path, x, dest, now, R, rec, saltL, liab if liab_claimed is None else liab_claimed,
                    auth, saltA, change_to=change_to, claim_state=claim_state)
    ok_w, why = witness(cid, sp['input'])
    if not ok_w:
        co.pending.pop(cid); co.signer.sessions.pop(cid, None)
        res.update(result='refuse', stage='no proof exists', detail=why)
        return res
    ok_a, why = co.admit(cid, rec, auth)
    if not ok_a:
        co.pending.pop(cid); co.signer.sessions.pop(cid, None)
        res.update(result='refuse', stage='OS core', detail=why)
        return res
    res['prove_s'] = prove(cid)
    view = co.view(cid, sp['c'], sp['S_new'], rec, auth)
    pr, verdict = engine(cid, '%064x' % C, view, sp['mint_view'])
    res['views_match'] = view['outputs_hash'] == sp['mint_view']['outputs_hash']
    res['program'] = pr
    res['engine'] = verdict
    try:
        s = co.finish(cid, sp['c'], sp['S_new'], verdict.get('accepted') is True)
    except PermissionError as e:
        res.update(result='refuse', stage='engine', detail=str(e))
        return res
    sig = User(lift_x(int.from_bytes(mint.Xx, 'big'))).unblind(s, sp['st'])
    res['libsecp256k1_verifies'] = run(VERIFY, mint.Xx.hex(), sp['m'].hex(), sig.hex()).strip() == 'true'
    res['hidden_tx_outputs'] = sp['outs']
    res['cosigner_saw'] = {'R': '%064x' % R[0], 'c': '%064x' % sp['c'], 's': '%064x' % s, 'now': now,
                           'S_old': '%064x' % (int(view['outputs'][0][1][6 + 64 * 3:6 + 64 * 4], 16)),
                           'S_new': '%064x' % sp['S_new'], 'Lc': '%064x' % rec['Lc'], 'Ac': '%064x' % auth['Ac'],
                           'path': auth['path'], 'program_cmr': pr['bitcoin_cmr']}
    mint.settle(x, sp['state_new'])
    res.update(result='accept', reserve_after=mint.bal, window_after={'melted': mint.melted, 'start': mint.wstart})
    return res


def main():
    os.makedirs(OUT, exist_ok=True)
    mint = Mint(POLICY, bal=1_000_000, wstart=T0)
    L = Attester()
    co = ReserveCoSigner(C=mint.C(), S0=mint.S(), L_x=xb(L.X), auth_x={0: xb(AUTH['Q'].X), 1: xb(AUTH['Op'].X)})
    S_genesis = (mint.melted, mint.wstart, mint.saltS)
    V = POLICY['vault']
    cases = [
        ('RS-01', 'melt 150k to the Lightning gateway; liabilities 700k (850k left)', 'accept',
         dict(path=0, x=150_000, dest=GATEWAY, now=T0 + 60, liab=700_000)),
        ('RS-02', 'velocity: melt 200k more in the same hour (350k > 300k)', 'refuse',
         dict(path=0, x=200_000, dest=GATEWAY, now=T0 + 120, liab=500_000)),
        ('RS-03', 'rug: melt 100k, but send the 750k change to EVIL instead of the reserve', 'refuse',
         dict(path=0, x=100_000, dest=GATEWAY, now=T0 + 180, liab=600_000, change_to=EVIL)),
        ('RS-04', 'rug: sweep 300k to the cold vault with liabilities 700k (550k left < 700k)', 'refuse',
         dict(path=1, x=300_000, dest=V, now=T0 + 3700, liab=700_000)),
        ('RS-05', 'rug: sweep 50k to EVIL (not the cold vault)', 'refuse',
         dict(path=1, x=50_000, dest=EVIL, now=T0 + 3700, liab=100_000)),
        ('RS-06', 'rug: L attests 700k, the mint proves with liabilities 0 to sweep 300k', 'refuse',
         dict(path=1, x=300_000, dest=V, now=T0 + 3700, liab=700_000, liab_claimed=0)),
        ('RS-07', 'stale liabilities: L signed 900 s ago', 'refuse',
         dict(path=1, x=50_000, dest=V, now=T0 + 3700, liab=600_000, t=T0 + 2800)),
        ('RS-08', 'rewind: prove from the genesis window state to dodge the 150k already melted', 'refuse',
         dict(path=0, x=200_000, dest=GATEWAY, now=T0 + 240, liab=500_000, claim_state=S_genesis)),
        ('RS-09', 'melt 250k after the window rolled: over the 200k per-melt cap', 'refuse',
         dict(path=0, x=250_000, dest=GATEWAY, now=T0 + 3700, liab=500_000)),
        ('RS-10', 'sweep 100k to the cold vault after the window rolled; liabilities 650k (750k left)', 'accept',
         dict(path=1, x=100_000, dest=V, now=T0 + 3700, liab=650_000)),
        ('RS-11', 'melt 150k in the new window; liabilities 500k (600k left; 250k ≤ 300k this hour)', 'accept',
         dict(path=0, x=150_000, dest=GATEWAY, now=T0 + 3800, liab=500_000)),
        # cashu-reserve parity (its CR-02..CR-04), and the dust floor
        ('RS-12', 'drain: melt 20k to EVIL signed by a key that is not the quote key Q', 'refuse',
         dict(path=0, x=20_000, dest=EVIL, now=T0 + 3900, liab=400_000, auth_by='forger')),
        ('RS-13', 'a quote Q signed for D1, replayed to pay EVIL', 'refuse',
         dict(path=0, x=20_000, dest=EVIL, now=T0 + 3900, liab=400_000, auth_for=(20_000, D1))),
        ('RS-14', 'a quote for 10k used to pay 40k', 'refuse',
         dict(path=0, x=40_000, dest=D1, now=T0 + 3900, liab=400_000, auth_for=(10_000, D1))),
        ('RS-15', 'a sweep signed by Q (a melt key) instead of the operator Op', 'refuse',
         dict(path=1, x=20_000, dest=V, now=T0 + 3900, liab=400_000, auth_by='Q')),
        ('RS-16', 'dust: melt 100 sat (under the 330 sat floor)', 'refuse',
         dict(path=0, x=100, dest=D1, now=T0 + 3900, liab=400_000)),
        ('RS-17', 'melt 30k to D1 under its quote; liabilities 400k (420k left; 280k ≤ 300k this hour)', 'accept',
         dict(path=0, x=30_000, dest=D1, now=T0 + 3900, liab=400_000)),
    ]
    only = sys.argv[1:]
    summary = []
    for cid, what, expect, kw in cases:
        if only and cid not in only: continue
        r = case(cid, what, expect, co, L, mint, **kw)
        json.dump(r, open(f'{OUT}/{cid}.json', 'w'), indent=1)
        ok = r['result'] == expect and (r['result'] != 'accept' or r.get('libsecp256k1_verifies'))
        summary.append({'case': cid, 'expect': expect, 'result': r['result'], 'stage': r.get('stage', 'signed'),
                        'pass': ok, 'what': what})
        print(f"{cid} {'PASS' if ok else 'FAIL'}  {r['result']:6s} {r.get('stage', ''):16s} {what}"
              + (f"  [prove {r['prove_s']} s]" if 'prove_s' in r else ''), flush=True)
    json.dump({'pass': sum(s['pass'] for s in summary), 'of': len(summary), 'cases': summary},
              open(f'{OUT}/summary.json', 'w'), indent=1)
    print(f"PASS {sum(s['pass'] for s in summary)}/{len(summary)}")


if __name__ == '__main__':
    main()
