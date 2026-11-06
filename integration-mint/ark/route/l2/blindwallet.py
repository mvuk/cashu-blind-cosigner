#!/usr/bin/env python3
"""Wallet side of Level 2 (run by the overlaid ProgramCustody, $ZK_BLIND_WALLET): one JSON object in, one out.

  {"op": "begin", handle, cosigner, key, user_secret, server, tx_hex, input_index, prevout, message, exit_delta, expiry}
      -> {"nonce": 66-byte hex}   (the client's ordinary BIP327 public nonce, sent to captaind by bark)
      Finds the stage (which of the coin's two keys the prevout is), commits Com = Poseidon(m, beta, rho) to the
      co-signer (POST /v1/blind/commit), then blinds its nonce: (U1 + R_S* + alpha G + beta S, U2).
  {"op": "finish", handle, server_nonce, server_partial}
      -> {"partial": 32-byte hex}  (C's ordinary partial; bark aggregates it with captaind's)
      c = nf*lamS*e + beta; proves circuit/ark_policy.circom (under ~/simplicityos-zk/.heavy.lock), prunes the
      verifier against the blind view, POST /v1/blind/sign {session, c, envelope} -> s; s_C = nf(s + alpha*) + e lamU u.

The co-signer receives only: the coin record (ProgramKey, server key, exit delta, expiry, stage), Com, c and the
proof envelope. Never the transaction, m, outputs or amounts.

Environment: ZK_BLIND_POLICY_DIR (<program id>.json: the app's private policy), ZK_BLIND_STATE_DIR (session
state, regtest: holds the blinding secrets until finish), PRUNESRV_PORT, ZK_BLIND_ATTACK (tamper | none).
"""
import hashlib, json, os, subprocess, sys, time, urllib.request
HERE = os.path.dirname(os.path.abspath(__file__))
# integration-mint/ark/route copy: integration/l2's library (unchanged) + this directory's reserve stages
L2 = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(HERE)))), 'integration', 'l2')
sys.path.insert(0, L2)
sys.path.insert(0, HERE)
from blindlib import *  # noqa
from blind import tagged, xb, sha                              # noqa: F401,F403
from blindlib import Coin, OwnCoin, blind_view_own, own_circuit_input, OWN_PREFIX, even, lift33, sighash_parts, blind_view, circuit_input, user_prepare, user_blind, user_unblind, \
    commitment, ser, mul, add, G, N, R_FIELD, rnd, policy_commitment
import keys

ZK = os.path.dirname(os.path.dirname(L2))
SNARKJS = os.path.join(ZK, 'toolchain', 'node_modules', '.bin', 'snarkjs')
SG = os.path.join(ZK, 'vendor', 'simple-groth16')
B = os.path.join(L2, 'build')
LOCK = os.path.join(ZK, '.heavy.lock')
PROTOCOL = 'simplicityos-zk/blind/1'


def log(*a):
    print('[blindwallet]', *a, file=sys.stderr, flush=True)


def post(url, path, body):
    req = urllib.request.Request(url.rstrip('/') + path, data=json.dumps(body).encode(), headers={'content-type': 'application/json'})
    try:
        return json.loads(urllib.request.urlopen(req, timeout=600).read())
    except urllib.error.HTTPError as e:
        body = e.read().decode()[:600]
        if e.code in (403, 409):
            try:
                return {'error': json.loads(body).get('error', body), 'http': e.code}
            except ValueError:
                return {'error': body, 'http': e.code}
        raise RuntimeError(f'co-signer {path}: {e.code} {body}')


def cancel(url, session):
    try:
        post(url, '/v1/blind/cancel', {'protocol': PROTOCOL, 'session': session})
    except Exception:  # noqa: BLE001
        pass


def program_id(key) -> bytes:
    p = key['program']
    tag = hashlib.sha256(b'Sapio/Emulation/Program/v1').digest()
    prog, par = bytes(p['program']), bytes(p['parameters'])
    return hashlib.sha256(tag + tag + bytes.fromhex(p['evaluator']) + len(prog).to_bytes(4, 'little') + prog
                          + len(par).to_bytes(4, 'little') + par).digest()


def state_path(handle):
    d = os.environ['ZK_BLIND_STATE_DIR']; os.makedirs(d, exist_ok=True)
    return os.path.join(d, f'{handle}.json')


def pts(p): return [p[0], p[1]]


def begin(q):
    key = q['key']
    pid = program_id(key)
    if json.load(open(os.path.join(os.environ['ZK_BLIND_POLICY_DIR'], pid.hex() + '.json'))).get('reserve'):
        import reservewallet
        return reservewallet.begin(q, pid)
    K, T, sigma, S = keys.derive(key['root'], pid)
    U = lift33(bytes.fromhex(key['user_pubkey'])); A = lift33(bytes.fromhex(q['server']))
    u = int(q['user_secret'], 16)
    assert mul(u, G) == U, 'user secret does not match U'
    prevout = (int(q['prevout'][0]), bytes.fromhex(q['prevout'][1]))
    stage = None
    for s in ('vtxo', 'checkpoint'):
        coin = Coin(U, S, A, int(q['exit_delta']), int(q['expiry']), s)
        if coin.spk == prevout[1]:
            stage = s; break
    assert stage, 'the prevout is neither this coin\'s VTXO key nor its checkpoint key'
    tx = bytes.fromhex(q['tx_hex'])
    m, parts = sighash_parts(tx, [prevout])
    assert m.hex() == q['message'], 'sighash mismatch with bark\'s message'
    pol = json.load(open(os.path.join(os.environ['ZK_BLIND_POLICY_DIR'], pid.hex() + '.json')))
    want = coin.kreq if stage == 'vtxo' else bytes.fromhex(pol['allow_key'])
    if parts['outKey'] != want or parts['value'] > pol['cap']:
        # the honest wallet cannot prove this spend: refuse before any nonce is opened
        return {'refused': f'no proof possible: the {stage} transaction is outside the committed policy (no co-signer request made)'}
    cancel_open('stale', only=(stage, key['user_pubkey']))
    beta, rho = rnd(), rnd() % R_FIELD
    com = commitment(m, beta, rho)
    r = post(q['cosigner'], '/v1/blind/commit', {'protocol': PROTOCOL, 'key': key, 'server': q['server'],
                                                 'exit_delta': q['exit_delta'], 'expiry': q['expiry'], 'stage': stage, 'com': '%064x' % com})
    if 'error' in r:
        return {'refused': f"co-signer: {r['error']}"}
    if r['S'] != ser(S).hex():
        cancel(q['cosigner'], r['session'])
        raise RuntimeError('co-signer key differs from the derivation (K + T G)')
    RS1, RS2 = lift33(bytes.fromhex(r['R_S1'])), lift33(bytes.fromhex(r['R_S2']))
    st = user_prepare(coin, RS1, RS2, m, beta, rho, com)
    cl1, U2 = st['client_nonce']
    json.dump({'q': {k: v for k, v in q.items() if k != 'op'}, 'stage': stage, 'session': r['session'], 'T': '%064x' % T, 'sigma': sigma,
               'm': m.hex(), 'parts': {k: (v.hex() if isinstance(v, bytes) else v) for k, v in parts.items()},
               'st': {k: v for k, v in st.items() if k not in ('m', 'client_nonce')},
               'client_nonce': [pts(cl1), pts(U2)], 'started': time.time()}, open(state_path(q['handle']), 'w'))
    json.dump(key, open(os.path.join(os.environ['ZK_BLIND_STATE_DIR'], 'programkey.json'), 'w'))
    log(f'begin {q["handle"][:12]} stage={stage} session={r["session"][:12]}')
    return {'nonce': (ser(cl1) + ser(U2)).hex()}


class heavy:
    def __enter__(self):
        while True:
            try:
                os.mkdir(LOCK); return self
            except FileExistsError:
                time.sleep(3)
    def __exit__(self, *a):
        os.rmdir(LOCK)


def run(cmd, **kw):
    r = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if r.returncode != 0:
        raise RuntimeError(f'{os.path.basename(str(cmd[0]))} failed: {(r.stdout + r.stderr)[-600:]}')
    return r.stdout


def prune(name, w0, txj, prefix):
    import socket
    with socket.create_connection(('127.0.0.1', int(os.environ.get('PRUNESRV_PORT', '19738'))), timeout=900) as s:
        s.sendall(f'{name} {w0} {txj} {prefix}\n'.encode())
        out = b''
        while not out.endswith(b'\n'):
            ch = s.recv(65536)
            if not ch: break
            out += ch
    r = json.loads(out)
    if 'error' in r:
        raise RuntimeError('prune: ' + r['error'])
    return r


def finish(q):
    sp = state_path(q['handle'])
    d = json.load(open(sp))
    if d.get('reserve'):
        import reservewallet
        return reservewallet.finish(q, d, sp)
    key = d['q']['key']; pid = program_id(key)
    pol = json.load(open(os.path.join(os.environ['ZK_BLIND_POLICY_DIR'], pid.hex() + '.json')))
    _, T, sigma, S = keys.derive(key['root'], pid)
    U = lift33(bytes.fromhex(key['user_pubkey'])); A = lift33(bytes.fromhex(d['q']['server']))
    coin = Coin(U, S, A, int(d['q']['exit_delta']), int(d['q']['expiry']), d['stage'])
    st = dict(d['st'])
    for k in ('Rs',):
        st[k] = tuple(st[k])
    st['m'] = bytes.fromhex(d['m'])
    st['client_nonce'] = (tuple(d['client_nonce'][0]), tuple(d['client_nonce'][1]))
    sn = bytes.fromhex(q['server_nonce'])
    pub = (lift33(sn[:33]), lift33(sn[33:]))
    sA = int(q['server_partial'], 16)
    c = user_blind(coin, st, pub, sA)
    parts = {k: (bytes.fromhex(v) if isinstance(v, str) else v) for k, v in d['parts'].items()}
    inp = circuit_input(parts, pol, st, coin, sigma, int(d['T'], 16))
    view = blind_view(c, st['Rs'], st['com'], coin, sigma)
    w = os.path.join(os.environ['ZK_BLIND_STATE_DIR'], q['handle'])
    os.makedirs(w, exist_ok=True)
    json.dump(inp, open(f'{w}/input.json', 'w'))
    json.dump({'tx': view['tx'], 'outputs_hash': view['outputs_hash']}, open(f'{w}/view.json', 'w'))
    json.dump({'sighash': view['outputs_hash'], 'values': [str(int(pol['C'], 16))]}, open(f'{w}/leaves.json', 'w'))
    t0 = time.time()
    r = subprocess.run(['node', f'{B}/ark_policy_js/generate_witness.js', f'{B}/ark_policy_js/ark_policy.wasm', f'{w}/input.json', f'{w}/witness.wtns'],
                       capture_output=True, text=True)
    if r.returncode != 0:
        cancel(d['q']['cosigner'], d['session']); os.remove(sp)
        return {'refused': 'no proof: the hidden transaction does not satisfy the policy' + (' (Assert Failed)' if 'Assert' in r.stdout + r.stderr else '')}
    t1 = time.time()
    with heavy():
        t1b = time.time()
        run([SNARKJS, 'groth16', 'prove', f'{B}/ap.zkey', f'{w}/witness.wtns', f'{w}/proof.json', f'{w}/public.json'],
            env={**os.environ, 'NODE_OPTIONS': '--max-old-space-size=16000'})
    t2 = time.time()
    env = dict(os.environ, GROTH_BINDING_JET='outputs_hash', GROTH_PIN_SIBLINGS=pol['C'])
    run(['python3', f'{SG}/tools/groth16_snarkjs.py', 'witness', f'{B}/ap_vk.json', f'{w}/proof.json', f'{w}/public.json',
         '--leaves', f'{w}/leaves.json', '--out', f'{w}/blind'], env=env)
    t3 = time.time()
    pr = prune(pol['prunesrv_name'], f'{w}/blind.w0.json', f'{w}/view.json', f'{w}/blind')
    t4 = time.time()
    p, wi = open(f'{w}/blind.prog', 'rb').read(), open(f'{w}/blind.wit', 'rb').read()
    env_b = bytearray(b'SMPL\x01' + len(p).to_bytes(4, 'little') + p + wi)
    attack = os.environ.get('ZK_BLIND_ATTACK', 'none')
    if attack == 'tamper':
        env_b[9 + len(p) + len(wi) // 2] ^= 1
    s_resp = post(d['q']['cosigner'], '/v1/blind/sign', {'protocol': PROTOCOL, 'session': d['session'], 'c': '%064x' % c, 'envelope': bytes(env_b).hex()})
    if 'error' in s_resp:
        os.remove(sp)
        json.dump({'handle': q['handle'], 'stage': d['stage'], 'session': d['session'], 'refused': s_resp['error']}, open(f'{w}/refused.json', 'w'))
        return {'refused': f"co-signer: {s_resp['error']}"}
    s = int(s_resp['s'], 16)
    sC = user_unblind(coin, st, s, int(d['q']['user_secret'], 16))
    timing = {'witness': round(t1 - t0, 1), 'lock_wait': round(t1b - t1, 1), 'prove': round(t2 - t1b, 1),
              'simplicity_witness': round(t3 - t2, 1), 'prune': round(t4 - t3, 1), 'cost_mwu': pr['cost_mwu']}
    json.dump({'handle': q['handle'], 'stage': d['stage'], 'session': d['session'], 'timing': timing, 'cmr': pr['bitcoin_cmr'],
               # the hidden payment (wallet-only knowledge), kept for the blindness scan
               'hidden': {'m': d['m'], 'tx_hex': d['q']['tx_hex'], 'value': parts['value'], 'outKey': parts['outKey'].hex(),
                          'prevout': d['q']['prevout']}},
              open(f'{w}/result.json', 'w'), indent=1)
    os.remove(sp)                                   # the blinding secrets are not kept
    log(f'finish {q["handle"][:12]} stage={d["stage"]} {timing}')
    return {'partial': '%064x' % sC}


def cancel_open(reason, only=None):
    """Cancel the co-signer sessions this wallet still holds (all, or those for one key and stage): a refusal
    ends the whole arkoor package, and a stale session from an abandoned attempt must never stay open."""
    d0 = os.environ['ZK_BLIND_STATE_DIR']
    for f in os.listdir(d0):
        if not f.endswith('.json') or f == 'programkey.json':
            continue
        try:
            d = json.load(open(os.path.join(d0, f)))
        except ValueError:
            continue
        if only and (d['stage'], d['q']['key']['user_pubkey']) != only[:2]:
            continue
        if only and len(only) > 2 and d.get('output', 0) != only[2]:
            continue
        cancel(d['q']['cosigner'], d['session']); os.remove(os.path.join(d0, f))
        log(f'{reason}: cancelled session {d["session"][:12]} ({d["stage"]})')


def own(q):
    """The ownership attestation, single shot: m = SHA256(preimage) (Bark's ArkoorCosignAttestation), signed by
    C = KeyAgg(U, S) alone. The co-signer gets Com, c and a proof that m is an attestation (circuit own_policy);
    never the preimage (the VTXO id, the outputs, the amount)."""
    key = q['key']; pid = program_id(key)
    if json.load(open(os.path.join(os.environ['ZK_BLIND_POLICY_DIR'], pid.hex() + '.json'))).get('reserve'):
        import reservewallet
        return reservewallet.own(q, pid)
    _, T, sigma, S = keys.derive(key['root'], pid)
    U = lift33(bytes.fromhex(key['user_pubkey'])); u = int(q['user_secret'], 16)
    assert mul(u, G) == U
    pre = bytes.fromhex(q['preimage']); m = bytes.fromhex(q['message'])
    assert len(pre) == 114 and pre[:32] == OWN_PREFIX and sha(pre) == m, 'not a one-output arkoor attestation'
    coin = OwnCoin(U, S)
    cancel_open('stale', only=('ownership', key['user_pubkey']))
    beta, rho = rnd(), rnd() % R_FIELD
    com = commitment(m, beta, rho)
    r = post(q['cosigner'], '/v1/blind/commit', {'protocol': PROTOCOL, 'key': key, 'server': q['server'], 'exit_delta': 0,
                                                 'expiry': 0, 'stage': 'ownership', 'com': '%064x' % com})
    if 'error' in r:
        return {'refused': f"co-signer: {r['error']}"}
    RS1, RS2 = lift33(bytes.fromhex(r['R_S1'])), lift33(bytes.fromhex(r['R_S2']))
    bS = blind_noncecoef(RS1, RS2, com); Rs = add(RS1, mul(bS, RS2))
    alpha = rnd()
    R = add(add(Rs, mul(alpha, G)), mul(beta, S))
    nf = 1 if even(R) else N - 1
    e = int.from_bytes(tagged('BIP0340/challenge', xb(R), coin.Qx, m), 'big') % N
    c = (nf * coin.lam['S'] * e + beta) % N
    st = {'beta': beta, 'rho': rho, 'alpha': alpha, 'nf': nf, 'c': c, 'Rs': Rs}
    w = os.path.join(os.environ['ZK_BLIND_STATE_DIR'], 'own-' + q['handle']); os.makedirs(w, exist_ok=True)
    view = blind_view_own(c, Rs, com, coin, sigma)
    json.dump(own_circuit_input(pre, st, coin, sigma, T), open(f'{w}/input.json', 'w'))
    json.dump({'tx': view['tx']}, open(f'{w}/view.json', 'w'))
    json.dump({'sighash': view['outputs_hash'], 'values': ['0']}, open(f'{w}/leaves.json', 'w'))
    t0 = time.time()
    run(['node', f'{B}/own_policy_js/generate_witness.js', f'{B}/own_policy_js/own_policy.wasm', f'{w}/input.json', f'{w}/witness.wtns'])
    t1 = time.time()
    with heavy():
        t1b = time.time()
        run([SNARKJS, 'groth16', 'prove', f'{B}/op.zkey', f'{w}/witness.wtns', f'{w}/proof.json', f'{w}/public.json'],
            env={**os.environ, 'NODE_OPTIONS': '--max-old-space-size=16000'})
    t2 = time.time()
    env = dict(os.environ, GROTH_BINDING_JET='outputs_hash', GROTH_PIN_SIBLINGS='%064x' % 0)
    run(['python3', f'{SG}/tools/groth16_snarkjs.py', 'witness', f'{B}/op_vk.json', f'{w}/proof.json', f'{w}/public.json',
         '--leaves', f'{w}/leaves.json', '--out', f'{w}/own'], env=env)
    t3 = time.time()
    pr = prune('own', f'{w}/own.w0.json', f'{w}/view.json', f'{w}/own')
    p_, wi = open(f'{w}/own.prog', 'rb').read(), open(f'{w}/own.wit', 'rb').read()
    s_resp = post(q['cosigner'], '/v1/blind/sign', {'protocol': PROTOCOL, 'session': r['session'], 'c': '%064x' % c,
                                                    'envelope': (b'SMPL\x01' + len(p_).to_bytes(4, 'little') + p_ + wi).hex()})
    if 'error' in s_resp:
        return {'refused': f"co-signer: {s_resp['error']}"}
    s = int(s_resp['s'], 16)
    sC = (nf * (s + alpha) + e * coin.lam['U'] * u) % N
    sig = xb(R) + sC.to_bytes(32, 'big')
    from blind import bip340_verify
    assert bip340_verify(coin.Qx, m, sig), 'unblinded ownership signature does not verify'
    json.dump({'handle': q['handle'], 'stage': 'ownership', 'session': r['session'], 'cmr': pr['bitcoin_cmr'],
               'timing': {'witness': round(t1 - t0, 1), 'lock_wait': round(t1b - t1, 1), 'prove': round(t2 - t1b, 1), 'simplicity_witness': round(t3 - t2, 1)},
               'hidden': {'m': m.hex(), 'preimage': pre.hex(), 'value': int.from_bytes(pre[72:80], 'little')}}, open(f'{w}/result.json', 'w'), indent=1)
    log(f'own {q["handle"][:12]} signed blind')
    return {'signature': sig.hex()}


def abort(q):
    sp = state_path(q['handle'])
    if os.path.exists(sp):
        d = json.load(open(sp)); cancel(d['q']['cosigner'], d['session']); os.remove(sp)
        log(f'abort {q["handle"][:12]}: session {d["session"][:12]} cancelled')
    return {'aborted': True}


if __name__ == '__main__':
    q = json.loads(sys.stdin.read())
    try:
        out = {'begin': begin, 'finish': finish, 'own': own}.get(q['op'], abort)(q)
        if 'refused' in out:
            cancel_open('refusal')
    except Exception as e:  # noqa: BLE001
        import traceback; traceback.print_exc()
        out = {'error': f'{type(e).__name__}: {e}'}
    print(json.dumps(out))
