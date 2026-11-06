#!/usr/bin/env python3
"""The reserve stages of the wallet helper (integration-mint/ark/route): one melt with change on Ark is four blind
sessions (ARK-BACKEND.md, ../CIRCUITS.md), called by blindwallet.py when the program's policy file says "reserve":

  own    ownership attestation, 156-byte preimage (2 outputs)          stage own-reserve,  circuit own_policy2
  begin  prevout = the reserve VTXO key   -> VTXO -> checkpoint tx      stage vtxo-reserve, circuit vtxo_reserve
         prevout = the checkpoint key     -> checkpoint:vout -> arkoor  stage cp-reserve (output = vout), cp_reserve
  finish c, the stage's witness (as model.melt builds it), rapidsnark, the verifier envelope, POST /v1/blind/sign with
         the reserve fields (S_new, L's record, Q's/Op's authorisation) -> the blind partial

The payment context comes from the mint (blindpay.py ark pay) in the file the policy names (ctx):
  {x, dest (x-only payment VTXO output key, hex), path, saltA, auth {Ac, path, sig}, liab, saltL, rec {Lc, t, sig},
   window {melted, wstart, saltS}, saltS2}
and the helper writes back window_new {melted, wstart, saltS} once the VTXO stage is signed (S advanced there).

Policy file (ZK_BLIND_POLICY_DIR/<program id>.json):
  {reserve: true, Cpol, pol {meltCap, velCap, windowLen, minOut, vault, saltP}, prunesrv {own, vtxo, cp}, ctx}

Environment: PROVER=rapidsnark (default; PROVER=snarkjs for the slow path), ZK_ARK_BUILD (default ../../build).
"""
import json, os, subprocess, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
ARK = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, ARK)
import blindwallet as bw                                                            # noqa: E402
import keys                                                                         # noqa: E402
import model                                                                        # noqa: E402  (read-only: the circuits' input model)
from blindlib import Coin, OwnCoin, user_prepare, user_blind, user_unblind, lift33, ser, mul, add, G, N, R_FIELD, rnd, \
    commitment, blind_noncecoef, even, s4, pt, hilo, OWN_PREFIX, parse_tx, P2A        # noqa: E402
from blind import tagged, xb, sha, bip340_verify                                    # noqa: E402
from protocol import poseidon                                                       # noqa: E402
import importlib.util as _ilu                                                        # noqa: E402
# this directory's cosigner_view (integration/l2 has a same-named script, and `import blindwallet` puts it first on sys.path)
_spec = _ilu.spec_from_file_location('route_cosigner_view', os.path.join(HERE, 'cosigner_view.py'))
_cv = _ilu.module_from_spec(_spec); _spec.loader.exec_module(_cv)
reserve_view = _cv.reserve_view

BUILD = os.environ.get('ZK_ARK_BUILD', os.path.join(ARK, 'build'))
RAPIDSNARK = os.path.join(bw.ZK, 'tools', 'rapidsnark', 'bin', 'prover')
CIRCUIT = {'own-reserve': 'own_policy2', 'vtxo-reserve': 'vtxo_reserve', 'cp-reserve': 'cp_reserve'}
PRUNE = {'own-reserve': 'own', 'vtxo-reserve': 'vtxo', 'cp-reserve': 'cp'}


def policy(pid):
    return json.load(open(os.path.join(os.environ['ZK_BLIND_POLICY_DIR'], pid.hex() + '.json')))


def ctx_of(pol):
    return json.load(open(pol['ctx']))


def h(v): return '%064x' % v


def outs_of(tx_hex):
    _, ins, outs, _ = parse_tx(bytes.fromhex(tx_hex))
    return ins, outs


def reserve_fields(stage, d):
    """What the co-signer puts in the view (it builds it itself; the wallet mirrors it to bind its proof)."""
    c = d['ctx']
    return {'S_old': d['window_S'], 'S_new': d.get('S_new', d['window_S']), 'Lc': c['rec']['Lc'], 'Ac': c['auth']['Ac'],
            'now': d['now'], 'path': c['path'], 'output': d.get('output', 0)}


def begin(q, pid):
    key = q['key']; pol = policy(pid); c = ctx_of(pol)
    K, T, sigma, S = keys.derive(key['root'], pid)
    U = lift33(bytes.fromhex(key['user_pubkey'])); A = lift33(bytes.fromhex(q['server']))
    u = int(q['user_secret'], 16)
    assert mul(u, G) == U, 'user secret does not match U'
    ed, ex = int(q['exit_delta']), int(q['expiry'])
    vtxo, cp = Coin(U, S, A, ed, ex, 'vtxo'), Coin(U, S, A, ed, ex, 'checkpoint')
    prev = (int(q['prevout'][0]), bytes.fromhex(q['prevout'][1]))
    ins, outs = outs_of(q['tx_hex'])
    x, path, dest = int(c['x']), int(c['path']), bytes.fromhex(c['dest'])
    if prev[1] == vtxo.spk:
        stage, coin, output = 'vtxo-reserve', vtxo, 0
        bal = prev[0]
        want = [(x, model.p2tr(vtxo.kreq)), (bal - x, model.p2tr(vtxo.kreq)), (0, P2A)]
    elif prev[1] == cp.spk:
        stage, coin = 'cp-reserve', cp
        output = int.from_bytes(ins[0][0][32:36], 'little')
        want = [(x, model.p2tr(dest)), (0, P2A)] if output == 0 else [(prev[0], model.p2tr(vtxo.Qx)), (0, P2A)]
    else:
        return {'refused': 'the prevout is neither the reserve VTXO key nor its checkpoint key'}
    if list(outs) != want:
        # the honest wallet cannot prove this transaction: refuse before any nonce is opened
        return {'refused': f'no proof possible: the {stage} transaction (output {output}) is not the authorised melt '
                           f'(want pay {x} + change back; bark change_vtxo_split_factor must be 1)'}
    m = model.sighash(ins[0][0], prev[0], prev[1], outs)
    assert m.hex() == q['message'], "sighash mismatch with bark's message"
    bw.cancel_open('stale', only=(stage, key['user_pubkey'], output))
    beta, rho = rnd(), rnd() % R_FIELD
    com = commitment(m, beta, rho)
    r = bw.post(q['cosigner'], '/v1/blind/commit', {'protocol': bw.PROTOCOL, 'key': key, 'server': q['server'], 'exit_delta': ed,
                                                    'expiry': ex, 'stage': stage, 'output': output, 'com': h(com)})
    if 'error' in r:
        return {'refused': f"co-signer: {r['error']}"}
    if r['S'] != ser(S).hex():
        bw.cancel(q['cosigner'], r['session']); raise RuntimeError('co-signer key differs from the derivation (K + T G)')
    RS1, RS2 = lift33(bytes.fromhex(r['R_S1'])), lift33(bytes.fromhex(r['R_S2']))
    st = user_prepare(coin, RS1, RS2, m, beta, rho, com)
    cl1, U2 = st['client_nonce']
    d = {'reserve': True, 'q': {k: v for k, v in q.items() if k != 'op'}, 'stage': stage, 'output': output, 'session': r['session'],
         'now': r['now'], 'window_S': r['window_S'], 'T': h(T), 'sigma': sigma, 'm': m.hex(), 'pid': pid.hex(),
         'prev_point': ins[0][0].hex(), 'outs': [[v, s.hex()] for v, s in outs],
         'st': {k: v for k, v in st.items() if k not in ('m', 'client_nonce')}, 'client_nonce': [list(cl1), list(U2)], 'started': time.time()}
    json.dump(d, open(bw.state_path(q['handle']), 'w'))
    bw.log(f'reserve begin {q["handle"][:12]} stage={stage} output={output} session={r["session"][:12]}')
    return {'nonce': (ser(cl1) + ser(U2)).hex()}


def sess_input(coin, st, sigma, T):
    sgn = 1 if sigma == 0 else N - 1
    return {'beta': s4(st['beta']), 'rho': str(st['rho']), 'alpha': s4((st['alpha_star'] + sgn * st['beta'] * T) % N), 'W': pt(st['W']),
            'nfOdd': '0' if st['nf'] == 1 else '1', 'sA': s4(st['sA']), 'c': s4(st['c']), 'Rs': pt(st['Rs']),
            'Qx': s4(int.from_bytes(coin.Qx, 'big')), 'lamS': s4(coin.lam['S']), 'lamA': s4(coin.lam['A']), 'sigma': str(sigma)}


def pol_input(p):
    return {'meltCap': str(p['meltCap']), 'velCap': str(p['velCap']), 'windowLen': str(p['windowLen']), 'minOut': str(p['minOut']),
            'vault': hilo(bytes.fromhex(p['vault'])), 'saltP': str(p['saltP'])}


def prove_and_envelope(stage, w, inp, view, Cpol, prune_name):
    """witness -> Groth16 proof -> the Simplicity verifier witness -> pruned envelope. None if no proof can exist."""
    circ = CIRCUIT[stage]
    json.dump(inp, open(f'{w}/input.json', 'w'))
    json.dump({'tx': view['tx'], 'outputs_hash': view['outputs_hash']}, open(f'{w}/view.json', 'w'))
    json.dump({'sighash': view['outputs_hash'], 'values': [str(Cpol)]}, open(f'{w}/leaves.json', 'w'))
    t = {}
    t0 = time.time()
    g = subprocess.run(['node', f'{BUILD}/{circ}_js/generate_witness.js', f'{BUILD}/{circ}_js/{circ}.wasm', f'{w}/input.json', f'{w}/witness.wtns'],
                       capture_output=True, text=True)
    if g.returncode:
        line = next((l for l in (g.stdout + g.stderr).splitlines() if 'Assert Failed' in l), 'witness generation failed')
        return None, line.strip()[:200]
    t['witness'] = round(time.time() - t0, 1)
    with bw.heavy():
        t1 = time.time()
        if os.environ.get('PROVER', 'rapidsnark') == 'rapidsnark':
            bw.run([RAPIDSNARK, f'{BUILD}/{circ}.zkey', f'{w}/witness.wtns', f'{w}/proof.json', f'{w}/public.json'])
            json.dump({**json.load(open(f'{w}/proof.json')), 'curve': 'bn128'}, open(f'{w}/proof.json', 'w'))
        else:
            bw.run([bw.SNARKJS, 'groth16', 'prove', f'{BUILD}/{circ}.zkey', f'{w}/witness.wtns', f'{w}/proof.json', f'{w}/public.json'],
                   env={**os.environ, 'NODE_OPTIONS': '--max-old-space-size=16000'})
        t['prove'] = round(time.time() - t1, 1)
    env = dict(os.environ, GROTH_BINDING_JET='outputs_hash', GROTH_PIN_SIBLINGS=h(Cpol))
    bw.run(['python3', f'{bw.SG}/tools/groth16_snarkjs.py', 'witness', f'{BUILD}/{circ}_vk.json', f'{w}/proof.json', f'{w}/public.json',
            '--leaves', f'{w}/leaves.json', '--out', f'{w}/v'], env=env)
    t2 = time.time()
    pr = bw.prune(prune_name, f'{w}/v.w0.json', f'{w}/view.json', f'{w}/v')
    t['prune'] = round(time.time() - t2, 1); t['cost_mwu'] = pr.get('cost_mwu')
    p, wi = open(f'{w}/v.prog', 'rb').read(), open(f'{w}/v.wit', 'rb').read()
    return (b'SMPL\x01' + len(p).to_bytes(4, 'little') + p + wi, t, pr), None


def finish(q, d, sp):
    key = d['q']['key']; pid = bytes.fromhex(d['pid']); pol = policy(pid); c = ctx_of(pol); d['ctx'] = c
    _, T, sigma, S = keys.derive(key['root'], pid)
    U = lift33(bytes.fromhex(key['user_pubkey'])); A = lift33(bytes.fromhex(d['q']['server']))
    ed, ex = int(d['q']['exit_delta']), int(d['q']['expiry'])
    stage = d['stage']
    coin = Coin(U, S, A, ed, ex, 'vtxo' if stage == 'vtxo-reserve' else 'checkpoint')
    vtxo = Coin(U, S, A, ed, ex, 'vtxo')
    st = dict(d['st']); st['Rs'] = tuple(st['Rs']); st['m'] = bytes.fromhex(d['m'])
    st['client_nonce'] = (tuple(d['client_nonce'][0]), tuple(d['client_nonce'][1]))
    sn = bytes.fromhex(q['server_nonce'])
    cval = user_blind(coin, st, (lift33(sn[:33]), lift33(sn[33:])), int(q['server_partial'], 16))
    p = pol['pol']; Cpol = int(pol['Cpol'], 16)
    x, path, now = int(c['x']), int(c['path']), int(d['now'])
    dest = bytes.fromhex(c['dest']); dh, dl = hilo(dest)
    point = bytes.fromhex(d['prev_point'])
    outs = [(v, bytes.fromhex(s)) for v, s in d['outs']]
    body = {}
    if stage == 'vtxo-reserve':
        win = c['window']
        if h(poseidon([int(win['melted']), int(win['wstart']), int(win['saltS'])])) != d['window_S']:
            bw.cancel(d['q']['cosigner'], d['session']); os.remove(sp)
            return {'refused': "the reserve's window state differs from the co-signer's S (another melt moved it)"}
        roll = now >= int(win['wstart']) + int(p['windowLen'])
        mN, wN = (x, now) if roll else (int(win['melted']) + x, int(win['wstart']))
        saltS2 = int(c['saltS2'])
        S_new = poseidon([mN, wN, saltS2]); d['S_new'] = h(S_new)
        bal = int(d['q']['prevout'][0])
        inp = {'x': str(x), 'bal': str(bal), 'shaPrevouts': hilo(sha(point)), **pol_input(p),
               'melted': str(win['melted']), 'wstart': str(win['wstart']), 'saltS': str(win['saltS']), 'saltS2': str(saltS2),
               'liab': str(c['liab']), 'saltL': str(c['saltL']), 'path': str(path), 'dest': [dh, dl], 'saltA': str(c['saltA']),
               'now': str(now), **sess_input(coin, st, sigma, T), 'Kreq': s4(int.from_bytes(coin.kreq, 'big'))}
        body['S_new'] = h(S_new)
    else:
        out0 = outs[0]
        inp = {'value': str(out0[0]), 'outKey': hilo(out0[1][2:]), 'cpTxid': hilo(point[:32]), 'shaSpks': hilo(sha(bytes([34]) + coin.spk)), 'saltA': str(c['saltA']), **pol_input(p),
               'Kres': s4(int.from_bytes(vtxo.Qx, 'big')), 'Ac': str(int(c['auth']['Ac'], 16)), 'vout': str(d['output']), 'path': str(path),
               **sess_input(coin, st, sigma, T)}
    view, _ = reserve_view({'stage': stage, 'exit_delta': ed, 'expiry': ex, 'reserve': reserve_fields(stage, d)},
                           cval, st['Rs'], st['com'], U, S, A, sigma)
    w = os.path.join(os.environ['ZK_BLIND_STATE_DIR'], q['handle']); os.makedirs(w, exist_ok=True)
    res, why = prove_and_envelope(stage, w, inp, view, Cpol, pol['prunesrv'][PRUNE[stage]])
    if res is None:
        bw.cancel(d['q']['cosigner'], d['session']); os.remove(sp)
        return {'refused': f'no proof: the {stage} transaction breaks a reserve rule ({why})'}
    envelope, timing, pr = res
    body.update({'protocol': bw.PROTOCOL, 'session': d['session'], 'c': h(cval), 'envelope': envelope.hex(),
                 'rec': {'Lc': c['rec']['Lc'], 't': int(c['rec']['t']), 'sig': c['rec']['sig']},
                 'auth': {'Ac': c['auth']['Ac'], 'path': int(c['auth']['path']), 'sig': c['auth']['sig']}})
    s_resp = bw.post(d['q']['cosigner'], '/v1/blind/sign', body)
    if 'error' in s_resp:
        os.remove(sp)
        json.dump({'handle': q['handle'], 'stage': stage, 'output': d['output'], 'refused': s_resp['error']}, open(f'{w}/refused.json', 'w'))
        return {'refused': f"co-signer: {s_resp['error']}"}
    sC = user_unblind(coin, st, int(s_resp['s'], 16), int(d['q']['user_secret'], 16))
    if stage == 'vtxo-reserve':                       # the co-signer advanced S: the mint keeps the new opening
        c2 = ctx_of(pol); c2['window_new'] = {'melted': mN, 'wstart': wN, 'saltS': saltS2, 'S': h(S_new)}
        json.dump(c2, open(pol['ctx'], 'w'), indent=1)
    c3 = ctx_of(pol); c3.setdefault('signed', []).append([stage, d['output']]); json.dump(c3, open(pol['ctx'], 'w'), indent=1)
    json.dump({'handle': q['handle'], 'stage': stage, 'output': d['output'], 'session': d['session'], 'timing': timing, 'cmr': pr.get('bitcoin_cmr'),
               'hidden': {'m': d['m'], 'tx_hex': d['q']['tx_hex'], 'outs': d['outs'], 'prevout': d['q']['prevout']}},
              open(f'{w}/result.json', 'w'), indent=1)
    os.remove(sp)
    bw.log(f'reserve finish {q["handle"][:12]} stage={stage} output={d["output"]} {timing}')
    return {'partial': h(sC)}


def own(q, pid):
    """The 2-output ownership attestation (own_policy2): C alone, single shot."""
    key = q['key']; pol = policy(pid); c = ctx_of(pol)
    _, T, sigma, S = keys.derive(key['root'], pid)
    U = lift33(bytes.fromhex(key['user_pubkey'])); u = int(q['user_secret'], 16)
    assert mul(u, G) == U
    pre = bytes.fromhex(q['preimage']); m = bytes.fromhex(q['message'])
    coin = OwnCoin(U, S)
    x = int(c['x'])
    ok = (len(pre) == 156 and pre[:32] == OWN_PREFIX and sha(pre) == m and pre[68:72] == (2).to_bytes(4, 'little')
          and int.from_bytes(pre[72:80], 'little') == x and pre[122:156] == b'\x00' + ser(coin.C))
    if not ok:
        return {'refused': 'no proof possible: not a 2-output arkoor attestation paying x with the change to the reserve key'}
    bw.cancel_open('stale', only=('own-reserve', key['user_pubkey'], 0))
    beta, rho = rnd(), rnd() % R_FIELD
    com = commitment(m, beta, rho)
    r = bw.post(q['cosigner'], '/v1/blind/commit', {'protocol': bw.PROTOCOL, 'key': key, 'server': q['server'], 'exit_delta': 0,
                                                    'expiry': 0, 'stage': 'own-reserve', 'com': h(com)})
    if 'error' in r:
        return {'refused': f"co-signer: {r['error']}"}
    RS1, RS2 = lift33(bytes.fromhex(r['R_S1'])), lift33(bytes.fromhex(r['R_S2']))
    Rs = add(RS1, mul(blind_noncecoef(RS1, RS2, com), RS2))
    alpha = rnd()
    R = add(add(Rs, mul(alpha, G)), mul(beta, S))
    nf = 1 if even(R) else N - 1
    e = int.from_bytes(tagged('BIP0340/challenge', xb(R), coin.Qx, m), 'big') % N
    cval = (nf * coin.lam['S'] * e + beta) % N
    sgn = 1 if sigma == 0 else N - 1
    inp = {'pre': [str(b) for b in pre], 'beta': s4(beta), 'rho': str(rho), 'alpha': s4((alpha + sgn * beta * T) % N),
           'nfOdd': '0' if nf == 1 else '1', 'c': s4(cval), 'Rs': pt(Rs), 'Cx': s4(int.from_bytes(coin.Qx, 'big')),
           'lamS': s4(coin.lam['S']), 'sigma': str(sigma)}
    view, _ = reserve_view({'stage': 'own-reserve'}, cval, Rs, com, U, S, None, sigma)
    w = os.path.join(os.environ['ZK_BLIND_STATE_DIR'], 'own-' + q['handle']); os.makedirs(w, exist_ok=True)
    res, why = prove_and_envelope('own-reserve', w, inp, view, 0, pol['prunesrv']['own'])
    if res is None:
        bw.cancel(q['cosigner'], r['session'])
        return {'refused': f'no proof: {why}'}
    envelope, timing, pr = res
    s_resp = bw.post(q['cosigner'], '/v1/blind/sign', {'protocol': bw.PROTOCOL, 'session': r['session'], 'c': h(cval), 'envelope': envelope.hex()})
    if 'error' in s_resp:
        return {'refused': f"co-signer: {s_resp['error']}"}
    sC = (nf * (int(s_resp['s'], 16) + alpha) + e * coin.lam['U'] * u) % N
    sig = xb(R) + sC.to_bytes(32, 'big')
    assert bip340_verify(coin.Qx, m, sig), 'unblinded ownership signature does not verify'
    json.dump({'handle': q['handle'], 'stage': 'own-reserve', 'session': r['session'], 'timing': timing,
               'hidden': {'m': m.hex(), 'preimage': pre.hex()}}, open(f'{w}/result.json', 'w'), indent=1)
    bw.log(f'reserve own {q["handle"][:12]} signed blind')
    return {'signature': sig.hex()}
