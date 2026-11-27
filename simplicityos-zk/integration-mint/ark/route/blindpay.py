#!/usr/bin/env python3
"""blindpay: the mint side (the USER) of the blind Cashu reserve, on regtest. See BLINDPAY.md.
One JSON object on stdout; exit 0 done, 3 refused (nothing moved), 2 error."""
import argparse, hashlib, json, os, socket, sqlite3, subprocess, sys, time, urllib.request
# integration-mint/ark/route copy: the onchain-dev backend is integration-mint's (unchanged); BLINDPAY_BACKEND=ark -> arkpay.py
ROUTE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.abspath(os.path.join(ROUTE_DIR, '..', '..')))
from common import *  # noqa: F401,F403
from blind import User, bip340_verify, bip341_sighash, N, rnd  # noqa: E402

RID = os.environ.get('BLINDPAY_RESERVE', 'reserve')
RES = os.path.join(BUILD, RID)
RJ = os.path.join(RES, 'reserve.json')
LB = os.path.join(LR, 'build')
SG = os.path.join(ZK, 'vendor', 'simple-groth16')
RAPIDSNARK = os.path.join(ZK, 'tools', 'rapidsnark', 'bin', 'prover')
LOCK = os.path.join(ZK, '.heavy.lock')
FORGER = int.from_bytes(sha(b'not the quote key'), 'big') % N
X = x_of_cosigner()
RESERVE_SPK = bytes.fromhex('5120') + X


def log(*a): print('[blindpay]', *a, file=sys.stderr, flush=True)


def post(path, body):
    req = urllib.request.Request(COSIGNER_URL + path, data=json.dumps(body).encode(), headers={'content-type': 'application/json'})
    try:
        return 200, json.loads(urllib.request.urlopen(req, timeout=300).read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b'{}')


def run(*cmd, env=None):
    r = subprocess.run(cmd, capture_output=True, text=True, env={**os.environ, **(env or {})})
    if r.returncode:
        raise RuntimeError(f'{os.path.basename(cmd[0])}: {(r.stderr or r.stdout).strip()[-500:]}')
    return r.stdout


def address():
    return addr_of_key(X)


def addr_of_key(k: bytes):
    return rpc('deriveaddresses', rpc('getdescriptorinfo', f'rawtr({k.hex()})')['descriptor'])[0]


def policy_C(saltP):
    p = POLICY
    vh, vl = map(int, hilo(p['vault'])); rh, rl = map(int, hilo(X))
    return poseidon([p['meltCap'], p['velCap'], p['windowLen'], p['minOut'], vh, vl, rh, rl, saltP])


def load():
    r = jload(RJ)
    if not r:
        raise SystemExit(out({'status': 'error', 'reason': 'no reserve: run `blindpay.sh setup`'}, 2))
    return r


def out(o, code=0):
    print(json.dumps(o)); sys.stdout.flush(); return code


# ---------------------------------------------------------------- setup / receive
def cmd_setup(a):
    """A new reserve: the policy (C), the genesis window state S0, registered with the co-signer (one reserve per C)."""
    saltP = fe(b'reserve policy salt')
    C = policy_C(saltP)
    prog = verifier_program(C)
    if not os.path.exists(prog):
        log('generating the verifier with C pinned (once per C)')
        run('python3', f'{SG}/tools/groth16_snarkjs.py', 'program', f'{LB}/rs_vk.json', '--values', '1', '--out', prog[:-6],
            env={'GROTH_BINDING_JET': 'outputs_hash', 'GROTH_PIN_SIBLINGS': '%064x' % C})
    co = jload(os.path.join(BUILD, 'cosigner', 'state.json'), {'clock_offset': 0})
    wstart = int(time.time()) + co.get('clock_offset', 0)
    saltS = rnd() % R_FIELD
    S0 = poseidon([0, wstart, saltS])
    rec_addr = a.recovery or rpc('getnewaddress', 'recovery', 'bech32m', wallet='recovery')
    rspk = rpc('validateaddress', rec_addr)['scriptPubKey']
    L, Q, Op = Attester(), Authoriser(Q_SECRET, 0), Authoriser(OP_SECRET, 1)
    code, r = post('/v1/reserve/register', {'reserve': RID, 'C': '%064x' % C, 'S0': '%064x' % S0, 'L_x': xb(L.X).hex(), 'Q_x': xb(Q.X).hex(),
                                             'Op_x': xb(Op.X).hex(), 'recovery_spk': rspk})
    if code != 200:
        return out({'status': 'error', 'reason': r}, 2)
    jsave(RJ, {'C': '%064x' % C, 'saltP': saltP, 'melted': 0, 'wstart': wstart, 'saltS': saltS, 'bal': 0, 'outpoint': None,
               'recovery_address': rec_addr, 'cmr': r['cmr'], 'history': [], 'genesis': [wstart, saltS]})
    return out({'status': 'ready', 'C': '%064x' % C, 'cmr': r['cmr'], 'reserve_address': address(), 'recovery_address': rec_addr,
                'vault_address': addr_of_key(POLICY['vault'])})


def cmd_address(a):
    return out({'address': address()})


def cmd_receive(a):
    r = load()
    if r['outpoint']:
        return out({'status': 'error', 'reason': 'this demo reserve holds one coin; it is already funded'}, 2)
    addr = address()
    print(f'address {addr}', file=sys.stderr, flush=True)
    deadline = time.time() + a.timeout
    while time.time() < deadline:
        for u in rpc('scantxoutset', 'start', [f'raw({RESERVE_SPK.hex()})'])['unspents']:
            v = round(u['amount'] * 1e8)
            op = f"{u['txid']}:{u['vout']}"
            if v == a.amount and u['height'] > 0 and op not in r.get('spent', []) and op not in taken():
                r.update(bal=v, outpoint=f"{u['txid']}:{u['vout']}")
                r['history'].append({'kind': 'deposit', 'amount': v, 'quote': a.quote, 'outpoint': r['outpoint']})
                jsave(RJ, r)
                return out({'status': 'received', 'amount_sat': v, 'outpoint': r['outpoint'], 'quote': a.quote, 'address': addr})
        time.sleep(1)
    return out({'status': 'error', 'reason': f'no payment of {a.amount} sat within {a.timeout} s'}, 2)


def taken():
    """Coins at X already adopted by any reserve (all reserves share the co-signer key X's address)."""
    t = set()
    for f in os.listdir(BUILD):
        o = jload(os.path.join(BUILD, f, 'reserve.json')) if os.path.isdir(os.path.join(BUILD, f)) else None
        if o:
            t.update(o.get('spent', [])); o.get('outpoint') and t.add(o['outpoint'])
            t.update(h.get('outpoint') for h in o.get('history', []) if h.get('outpoint'))
    return t


def liabilities(db):
    con = sqlite3.connect(f'file:{db}?mode=ro', uri=True)
    v = con.execute('select coalesce(sum(total_issued) - sum(total_redeemed), 0) from keyset_amounts').fetchone()[0]
    con.close()
    return int(v)


def cmd_liabilities(a):
    return out({'liab_sat': liabilities(a.liab_db)})


# ---------------------------------------------------------------- pay
def prune(w0, view, prefix):
    with socket.create_connection(('127.0.0.1', PRUNE_PORT), timeout=900) as s:
        s.sendall(f'reserve {w0} {view} {prefix}\n'.encode())
        b = b''
        while not b.endswith(b'\n'):
            ch = s.recv(65536)
            if not ch: break
            b += ch
    r = json.loads(b)
    if 'error' in r: raise RuntimeError('prune: ' + r['error'])
    return r


class heavy:
    def __enter__(self):
        while True:
            try: os.mkdir(LOCK); return self
            except FileExistsError: time.sleep(2)
    def __exit__(self, *e): os.rmdir(LOCK)


def cmd_pay(a, attack=None):
    holder = {}
    try:
        return _pay(a, attack, holder)
    except Exception:
        if holder.get('sid'): post('/v1/reserve/cancel', {'session': holder['sid']})
        raise


def _pay(a, attack, holder):
    r = load()
    if not r['outpoint']:
        return out({'status': 'refused', 'stage': 'no-coin', 'reason': 'the reserve holds no coin yet', 'quote': a.quote}, 3)
    path = 0 if a.path == 'melt' else 1
    dest = POLICY['vault'] if a.dest == 'vault' else spk_of(a.dest)
    x, C = int(a.amount), int(r['C'], 16)
    t0 = time.time()
    code, cm = post('/v1/reserve/commit', {'reserve': RID})
    if code != 200:
        return out({'status': 'refused', 'stage': 'os-core', 'reason': cm.get('error'), 'quote': a.quote}, 3)
    sid, R, now = cm['session'], (int(cm['R'][0], 16), int(cm['R'][1], 16)), cm['now']
    holder['sid'] = sid

    def cancel(): post('/v1/reserve/cancel', {'session': sid})
    # 1. L's record (from the mint's database), signed over a salted commitment
    liab = a.liab if a.liab is not None else (liabilities(a.liab_db) if a.liab_db else 0)
    rec, saltL = Attester().attest(C, liab, now - (a.liab_age or 0))
    # 2. Q's (or Op's) authorisation of exactly (path, x, dest)
    who = Authoriser(FORGER, path) if attack == 'drain' else Authoriser(Q_SECRET if path == 0 else OP_SECRET, path)
    if a.auth_by == 'Q': who = Authoriser(Q_SECRET, path)
    ax, ad = (int(a.auth_for.split(':')[0]), spk_of(a.auth_for.split(':')[1]) if a.auth_for.split(':')[1] != 'vault' else POLICY['vault']) \
        if a.auth_for else (x, dest)
    auth, saltA = who.authorise(C, ax, ad)
    # 3. the hidden transaction and the circuit input
    txid, vout = r['outpoint'].split(':')
    outpoint = bytes.fromhex(txid)[::-1] + int(vout).to_bytes(4, 'little')
    melted, wstart, saltS = (0, r['genesis'][0], r['genesis'][1]) if a.rewind else (r['melted'], r['wstart'], r['saltS'])
    bal = r['bal']
    outs = [(x, bytes.fromhex('5120') + dest), (bal - x, RESERVE_SPK)]
    if bal - x < 0:
        cancel(); return out({'status': 'refused', 'stage': 'no-proof', 'reason': 'more than the reserve holds', 'quote': a.quote}, 3)
    m = bip341_sighash(bal, RESERVE_SPK, outs, outpoint=outpoint)
    c, st = User(lift_x(int.from_bytes(X, 'big'))).blind(R, m)
    mN, wN = (x, now) if now >= wstart + POLICY['windowLen'] else (melted + x, wstart)
    saltS2 = rnd() % R_FIELD
    S_new = poseidon([mN, wN, saltS2])
    p = POLICY
    inp = {'path': str(path), 'x': str(x), 'dest': hilo(dest), 'bal': str(bal), 'locktime': '0',
           'shaPrevouts': hilo(sha(outpoint)), 'shaSpks': hilo(sha(bytes([len(RESERVE_SPK)]) + RESERVE_SPK)),
           'shaSeqs': hilo(sha((0xffffffff).to_bytes(4, 'little'))),
           'meltCap': str(p['meltCap']), 'velCap': str(p['velCap']), 'windowLen': str(p['windowLen']), 'minOut': str(p['minOut']),
           'vault': hilo(p['vault']), 'reserve': hilo(X), 'saltP': str(r['saltP']),
           'melted': str(melted), 'wstart': str(wstart), 'saltS': str(saltS), 'saltS2': str(saltS2),
           'liab': str(liab), 'saltL': str(saltL), 'saltA': str(saltA), 'now': str(now),
           'alpha': limbs(st['alpha']), 'beta': limbs(st['beta']), 'R': [limbs(R[0]), limbs(R[1])], 'c': limbs(c)}
    # the blind view the mint's PROOF is for (its own x, dest, state, liabilities): if any of them differs from what
    # Q/L signed or from the co-signer's own S, the co-signer's view differs and its engine refuses
    dh, dl = map(int, hilo(dest))
    mint_view = blind_view(c, R, poseidon([melted, wstart, saltS]), S_new, poseidon([liab, saltL]),
                           poseidon([path, x, dh, dl, saltA]), now, path)
    w = os.path.join(RES, 'work', f'{int(time.time())}-{sid[:8]}'); os.makedirs(w)
    json.dump(inp, open(f'{w}/input.json', 'w'))
    # 4. witness: fails if the spend breaks a rule (no proof can exist)
    g = subprocess.run(['node', f'{LB}/reserve_js/generate_witness.js', f'{LB}/reserve_js/reserve.wasm', f'{w}/input.json', f'{w}/w.wtns'],
                       capture_output=True, text=True)
    if g.returncode:
        cancel()
        line = next((l for l in (g.stdout + g.stderr).splitlines() if 'Assert Failed' in l), 'witness generation failed')
        return out({'status': 'refused', 'stage': 'no-proof', 'reason': f'no proof can exist: {line.strip()[:160]}', 'quote': a.quote}, 3)
    # 5. proof (rapidsnark), verifier witness, pruned envelope
    with heavy():
        tp = time.time()
        run(RAPIDSNARK, f'{LB}/rs.zkey', f'{w}/w.wtns', f'{w}/proof.json', f'{w}/public.json')
        tp = round(time.time() - tp, 1)
    json.dump({**json.load(open(f'{w}/proof.json')), 'curve': 'bn128'}, open(f'{w}/proof.json', 'w'))
    json.dump(mint_view, open(f'{w}/mint_view.json', 'w'))
    json.dump({'sighash': mint_view['outputs_hash'], 'values': [str(C)]}, open(f'{w}/leaves.json', 'w'))
    run('python3', f'{SG}/tools/groth16_snarkjs.py', 'witness', f'{LB}/rs_vk.json', f'{w}/proof.json', f'{w}/public.json',
        '--leaves', f'{w}/leaves.json', '--out', f'{w}/v', env={'GROTH_BINDING_JET': 'outputs_hash', 'GROTH_PIN_SIBLINGS': r['C']})
    pr = prune(f'{w}/v.w0.json', f'{w}/mint_view.json', f'{w}/v')
    prog, wit = open(f'{w}/v.prog', 'rb').read(), open(f'{w}/v.wit', 'rb').read()
    envelope = b'SMPL\x01' + len(prog).to_bytes(4, 'little') + prog + wit
    if attack == 'tamper':
        envelope = bytearray(envelope); envelope[9 + len(prog) + len(wit) // 2] ^= 1; envelope = bytes(envelope)
    # 6. the co-signer: OS core, blind view, engine, blind signature
    code, sg = post('/v1/reserve/sign', {'protocol': PROTOCOL, 'session': sid, 'c': '%064x' % c, 'S_new': '%064x' % S_new,
                                         'rec': {'Lc': '%064x' % rec['Lc'], 't': rec['t'], 'sig': rec['sig']},
                                         'auth': {'Ac': '%064x' % auth['Ac'], 'path': auth['path'], 'sig': auth['sig']},
                                         'envelope': envelope.hex()})
    hidden = {'x': x, 'dest': dest.hex(), 'bal': bal, 'liab': liab, 'melted': melted, 'wstart': wstart, 'm': m.hex(),
              'outs': [[v, s.hex()] for v, s in outs]}
    json.dump(hidden, open(f'{w}/hidden.json', 'w'))
    if code != 200:
        return out({'status': 'refused', 'stage': sg.get('stage', 'cosigner'), 'reason': sg.get('error'), 'quote': a.quote,
                    'proof_s': tp}, 3)
    # 7. unblind -> BIP340 signature on the real transaction -> broadcast, mine
    sig = User(lift_x(int.from_bytes(X, 'big'))).unblind(int(sg['s'], 16), st)
    assert bip340_verify(X, m, sig), 'unblinded signature does not verify'
    tx = ((2).to_bytes(4, 'little') + b'\x00\x01' + b'\x01' + outpoint + b'\x00' + (0xffffffff).to_bytes(4, 'little')
          + bytes([len(outs)]) + b''.join(v.to_bytes(8, 'little') + bytes([len(s)]) + s for v, s in outs)
          + b'\x01\x40' + sig + (0).to_bytes(4, 'little'))
    ntxid = rpc('sendrawtransaction', tx.hex(), 0)
    mine(1)
    r.setdefault('spent', []).append(r['outpoint'])
    r.update(bal=bal - x, outpoint=f'{ntxid}:1', melted=mN, wstart=wN, saltS=saltS2)
    r['history'].append({'kind': a.path, 'amount': x, 'quote': a.quote, 'txid': ntxid})
    jsave(RJ, r)
    return out({'status': 'paid', 'backend': 'onchain-dev', 'txid': ntxid, 'quote': a.quote, 'amount_sat': x, 'reserve_after_sat': bal - x,
                'proof_s': tp, 'total_s': round(time.time() - t0, 1), 'engine': sg.get('engine'), 'cost_mwu': pr.get('cost_mwu')})


def cmd_info(a):
    r = load()
    code, i = 200, {}
    try:
        code, i = 200, json.loads(urllib.request.urlopen(f"{COSIGNER_URL}/v1/reserve/info?reserve={RID}", timeout=10).read())
    except Exception as e:  # noqa: BLE001
        i = {'error': str(e)}
    coin = None
    if r['outpoint']:
        t_, v_ = r['outpoint'].split(':'); g = rpc('gettxout', t_, int(v_))
        coin = round(g['value'] * 1e8) if g else 0
    return out({'reserve_address': address(), 'reserve_key': X.hex(), 'balance_sat': r['bal'], 'outpoint': r['outpoint'],
                'coin_onchain_sat': coin,
                'window': {'melted': r['melted'], 'start': r['wstart']}, 'C': r['C'], 'cosigner': i,
                'onchain_sat': key_balance(X)})


def cmd_presign_recovery(a):
    """The pre-signed recovery claim for the current coin: all of it to the committed recovery address, timelocked."""
    r = load()
    txid, vout = r['outpoint'].split(':')
    outpoint = bytes.fromhex(txid)[::-1] + int(vout).to_bytes(4, 'little')
    lt = rpc('getblockcount') + RECOVERY_DELAY
    rspk = bytes.fromhex(rpc('validateaddress', r['recovery_address'])['scriptPubKey'])
    body = ((2).to_bytes(4, 'little') + b'\x01' + outpoint + b'\x00' + (0xfffffffe).to_bytes(4, 'little')
            + b'\x01' + r['bal'].to_bytes(8, 'little') + bytes([len(rspk)]) + rspk + lt.to_bytes(4, 'little'))
    code, s = post('/v1/reserve/recovery', {'reserve': RID, 'tx_hex': body.hex(), 'prevout_value': r['bal']})
    if code != 200:
        return out({'status': 'refused', 'reason': s.get('error')}, 3)
    sig = bytes.fromhex(s['sig'])
    full = (body[:4] + b'\x00\x01' + body[4:-4] + b'\x01\x40' + sig + body[-4:]).hex()
    jsave(os.path.join(RES, 'recovery.json'), {'tx': full, 'locktime': lt, 'amount': r['bal'], 'to': r['recovery_address']})
    return out({'status': 'presigned', 'locktime': lt, 'amount_sat': r['bal'], 'to': r['recovery_address']})


def cmd_recover(a):
    rc = jload(os.path.join(RES, 'recovery.json'))
    h = rpc('getblockcount')
    if h < rc['locktime']:
        mine(rc['locktime'] - h)            # nLockTime < the next block's height
    txid = rpc('sendrawtransaction', rc['tx'], 0)
    mine(1)
    return out({'status': 'recovered', 'txid': txid, 'amount_sat': rc['amount'], 'to': rc['to']})


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest='cmd', required=True)
    s = sub.add_parser('setup'); s.add_argument('--recovery')
    sub.add_parser('address'); sub.add_parser('info'); sub.add_parser('presign-recovery'); sub.add_parser('recover')
    s = sub.add_parser('receive'); s.add_argument('--amount', type=int, required=True); s.add_argument('--quote', default='')
    s.add_argument('--timeout', type=int, default=900)
    s = sub.add_parser('liabilities'); s.add_argument('--liab-db', required=True)
    for name in ('pay', 'attack-drain', 'attack-tamper'):
        s = sub.add_parser(name)
        s.add_argument('--path', choices=['melt', 'sweep'], default='melt'); s.add_argument('--amount', type=int, required=True)
        s.add_argument('--dest', required=True); s.add_argument('--quote', default='')
        s.add_argument('--liab-db'); s.add_argument('--liab', type=int); s.add_argument('--liab-age', type=int)
        s.add_argument('--auth-for', help='X:DEST the authorisation was signed for (a replayed / altered quote)')
        s.add_argument('--auth-by', choices=['Q']); s.add_argument('--rewind', action='store_true')
    s = sub.add_parser('mine'); s.add_argument('n', type=int)
    s = sub.add_parser('fund'); s.add_argument('address'); s.add_argument('sats', type=int)
    a = ap.parse_args()
    backend = os.environ.get('BLINDPAY_BACKEND', 'onchain-dev')
    if backend == 'ark':
        sys.path.insert(0, ROUTE_DIR)
        import arkpay
        try:
            return arkpay.main(a)
        except SystemExit as e:
            return e.code if isinstance(e.code, int) else 2
        except Exception as e:  # noqa: BLE001
            import traceback; traceback.print_exc()
            return out({'status': 'error', 'backend': 'ark', 'reason': f'{type(e).__name__}: {e}'}, 2)
    if backend != 'onchain-dev':
        return out({'status': 'error', 'reason': 'BLINDPAY_BACKEND: onchain-dev | ark'}, 2)
    try:
        if a.cmd == 'pay': return cmd_pay(a)
        if a.cmd == 'attack-drain': return cmd_pay(a, attack='drain')
        if a.cmd == 'attack-tamper': return cmd_pay(a, attack='tamper')
        if a.cmd == 'mine': mine(a.n); return out({'height': rpc('getblockcount')})
        if a.cmd == 'fund':
            t = rpc('sendtoaddress', a.address, a.sats / 1e8, wallet='miner'); mine(1); return out({'txid': t})
        return {'setup': cmd_setup, 'address': cmd_address, 'info': cmd_info, 'receive': cmd_receive,
                'liabilities': cmd_liabilities, 'presign-recovery': cmd_presign_recovery, 'recover': cmd_recover}[a.cmd](a)
    except SystemExit as e:
        return e.code if isinstance(e.code, int) else 2
    except Exception as e:  # noqa: BLE001
        import traceback; traceback.print_exc()
        return out({'status': 'error', 'reason': f'{type(e).__name__}: {e}'}, 2)


if __name__ == '__main__':
    sys.exit(main())
