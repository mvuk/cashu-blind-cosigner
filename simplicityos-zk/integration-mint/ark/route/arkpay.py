#!/usr/bin/env python3
"""blindpay's `ark` backend (BLINDPAY_BACKEND=ark): the reserve is an Ark VTXO under the reserve's joint key
C = KeyAgg(U, S) (U a FIXED user share, so the change of every melt lands on the same C), spent arkoor through the
shepherd co-signer's blind route (this route's demo-cosigner) and STOCK captaind, on the route stack (route/up.sh,
ports 19900-19939). Same commands and JSON as the onchain-dev backend (BLINDPAY.md); every receipt says "backend": "ark".

  setup [--recovery ADDR]   a new reserve: fixed share u, the vault (an Ark wallet's VTXO key), the policy Cpol,
                            the three verifiers (own_policy2 / vtxo_reserve / cp_reserve, Cpol pinned) in prunesrv,
                            the program (SHA256(cmr_own||cmr_vtxo||cmr_cp), recovery spk), registered with S0
  receive --amount N        `sdemo receive` for the reserve program (--state-secret u); stderr line 1: "address <ark addr>"
  pay --path melt|sweep --amount X --dest ARK_ADDR|vault [--liab N | --liab-db DB]
                            L signs (Lc, t) on the co-signer's clock, Q (or Op) signs Ac over (path, x, dest key);
                            the change share u at index last+1 (state-keys.json); SDEMO_CHANGE_SPLIT_FACTOR=1 `sdemo send`;
                            the wallet helper (route/l2) runs the four blind sessions
  presign-recovery / recover   shepherd's pre-signed recovery claim: `sdemo bundle`, then `recover-offline`
  info / liabilities / mine N
State: route/build/ark-reserve/ (reserve.json, the wallet, policy/, ctx.json). Regtest only; dev keys L, Q, Op.
"""
import hashlib, json, os, secrets, socket, subprocess, sys, time, urllib.request
HERE = os.path.dirname(os.path.abspath(__file__))
ZK = os.path.abspath(os.path.join(HERE, '..', '..', '..'))
sys.path.insert(0, os.path.join(ZK, 'integration', 'l2'))
sys.path.insert(0, os.path.join(ZK, 'level2-reserve'))
from reserve import poseidon, Attester, Authoriser, Q_SECRET, OP_SECRET, L_SECRET, R_FIELD, hilo  # noqa: E402
from blind import mul, G, xb, N  # noqa: E402

ARK = os.path.dirname(HERE)
RES = os.path.join(HERE, 'build', 'ark-reserve')
RJ = os.path.join(RES, 'reserve.json')
WALLET = os.path.join(RES, 'wallet')
VAULT = os.path.join(RES, 'vault-wallet')
POLDIR = os.path.join(RES, 'policy')
CTX = os.path.join(RES, 'ctx.json')
SG = os.path.join(ZK, 'vendor', 'simple-groth16')
BUILD = os.environ.get('ZK_ARK_BUILD', os.path.join(ARK, 'build'))
PROTOCOL = 'simplicityos-zk/blind/1'
POLICY = dict(meltCap=200_000, velCap=300_000, windowLen=3600, minOut=330)
RECEIVE_PORT = os.environ.get('SDEMO_RECEIVE_PORT', '19909')


def log(*a): print('[arkpay]', *a, file=sys.stderr, flush=True)
def out(o, code=0): print(json.dumps({**o, 'backend': 'ark'})); sys.stdout.flush(); return code
def jload(p, d=None): return json.load(open(p)) if os.path.exists(p) else d
def jsave(p, o):
    os.makedirs(os.path.dirname(p), exist_ok=True); json.dump(o, open(p + '.tmp', 'w'), indent=1); os.replace(p + '.tmp', p)
def h(v): return '%064x' % v


def env():
    e = dict(os.environ, ZK_BLIND_POLICY_DIR=POLDIR, ZK_BLIND_STATE_DIR=os.path.join(RES, 'blind-state'),
             SDEMO_CHANGE_SPLIT_FACTOR='1', SDEMO_RECEIVE_PORT=RECEIVE_PORT)
    os.makedirs(e['ZK_BLIND_STATE_DIR'], exist_ok=True); os.makedirs(POLDIR, exist_ok=True)
    return e


def sd(wallet, *args, check=True, timeout=1800):
    r = subprocess.run([os.environ['SDEMO'], wallet, *args], capture_output=True, text=True, env=env(), timeout=timeout)
    with open(os.path.join(RES, 'sdemo.stderr'), 'a') as f:
        f.write(f'--- {wallet} {args}\n{r.stderr}')
    try:
        j = json.loads(r.stdout.strip().splitlines()[-1]) if r.stdout.strip() else {}
    except ValueError:
        j = {'raw': r.stdout[-400:]}
    if check and r.returncode:
        raise RuntimeError(f'sdemo {args[0]}: {j.get("error") or r.stderr.strip()[-400:]}')
    return r.returncode, j


def btc(method, *params, wallet='demos'):
    port = os.environ.get('BTC_RPC_PORT', '19900')
    req = urllib.request.Request(f'http://127.0.0.1:{port}/wallet/{wallet}', data=json.dumps({'method': method, 'params': list(params)}).encode(),
                                 headers={'Authorization': 'Basic ZGVtb3M6ZGVtb3M=', 'content-type': 'application/json'})
    return json.loads(urllib.request.urlopen(req, timeout=60).read())['result']


def cosigner(path, body):
    url = os.environ['COSIGNER_URL'].rstrip('/') + path
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers={'content-type': 'application/json'})
    try:
        return 200, json.loads(urllib.request.urlopen(req, timeout=60).read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b'{}')


def prunesrv(cmd):
    with socket.create_connection(('127.0.0.1', int(os.environ.get('PRUNESRV_PORT', '19938'))), timeout=30) as s:
        s.sendall((cmd + '\n').encode()); return json.loads(s.recv(65536))


def program_id(engine: str, prog: bytes, par: bytes) -> bytes:
    t = hashlib.sha256(b'Sapio/Emulation/Program/v1').digest()
    return hashlib.sha256(t + t + bytes.fromhex(engine) + len(prog).to_bytes(4, 'little') + prog + len(par).to_bytes(4, 'little') + par).digest()


def Cpol_of(p, saltP):
    vh, vl = map(int, hilo(bytes.fromhex(p['vault'])))
    return poseidon([p['meltCap'], p['velCap'], p['windowLen'], p['minOut'], vh, vl, saltP])


def verifier_programs(Cpol):
    """The three verifier texts (simple-groth16, outputs_hash binding): each circuit's text is generated ONCE with the
    placeholder pin 1 (as integration/run-l2-blind.sh), then Cpol is substituted (vtxo, cp); own pins 0."""
    d = os.path.join(RES, 'verifiers'); os.makedirs(d, exist_ok=True)
    base_dir = os.path.join(HERE, 'build', 'verifier-base'); os.makedirs(base_dir, exist_ok=True)
    progs = {}
    for name, circ, pin in (('own', 'own_policy2', 0), ('vtxo', 'vtxo_reserve', Cpol), ('cp', 'cp_reserve', Cpol)):
        base = os.path.join(base_dir, f'{circ}-pin{1 if pin else 0}')
        vk = f'{BUILD}/{circ}_vk.json'
        if not os.path.exists(base + '.simpl') or os.path.getmtime(base + '.simpl') < os.path.getmtime(vk):
            r = subprocess.run(['python3', f'{SG}/tools/groth16_snarkjs.py', 'program', vk, '--values', '1', '--out', base],
                               capture_output=True, text=True, env=dict(os.environ, GROTH_BINDING_JET='outputs_hash', GROTH_PIN_SIBLINGS=h(1 if pin else 0)))
            if r.returncode:
                raise RuntimeError(f'verifier {name}: {r.stderr[-400:]}')
        o = os.path.join(d, f'{name}-{h(pin)[:16]}.simpl')
        t = open(base + '.simpl').read()
        if pin:
            old = '(const 0x%064x)' % 1
            assert t.count(old) == 1, f'{circ}: pin placeholder found {t.count(old)} times'
            t = t.replace(old, '(const 0x%s)' % h(pin))
        open(o, 'w').write(t)
        progs[name] = o
    return progs


def cmd_setup(a):
    for c in ('own_policy2', 'vtxo_reserve', 'cp_reserve'):
        if not os.path.exists(f'{BUILD}/{c}.zkey'):
            return out({'status': 'error', 'reason': f'circuit setup missing: {BUILD}/{c}.zkey (integration-mint/ark/setup_all.sh)'}, 2)
    os.makedirs(RES, exist_ok=True)
    pend = os.path.join(RES, 'setup-pending.json')
    p0 = jload(pend)
    if not p0:                                             # phase 1 (kept until registration, so a rerun reuses it)
        sd(WALLET, 'create'); sd(VAULT, 'create')
        _, va = sd(VAULT, 'ark-address')
        p0 = {'u': secrets.randbelow(N - 1) + 1, 'saltP': secrets.randbelow(R_FIELD), 'vault': va['vtxo_script_hex'][4:], 'vault_addr': va['address']}
        jsave(pend, p0)
    vault_key, u, saltP = p0['vault'], p0['u'], p0['saltP']   # u: the reserve's fixed user share (wallet-only secret)
    U = mul(u, G)
    pol = dict(POLICY, vault=vault_key, saltP=saltP)
    Cpol = Cpol_of(pol, saltP)
    progs = verifier_programs(Cpol)
    # the route's prunesrv must serve these three names (route/lib/prunesrv.sh, started by the run script)
    names = {k: f'{k}_{h(Cpol)[:12]}' for k in progs}
    jsave(os.path.join(RES, 'prunesrv.json'), {names[k]: progs[k] for k in progs})
    try:
        cmrs = {k: prunesrv(f'cmr {names[k]}')['cmr'] for k in progs}
    except Exception as e:  # noqa: BLE001
        return out({'status': 'error', 'reason': f'prunesrv does not serve the reserve verifiers yet ({e}); start it with '
                    + ' '.join(f'{n}={p}' for n, p in ((names[k], progs[k]) for k in progs))}, 2)
    program = hashlib.sha256(bytes.fromhex(cmrs['own'] + cmrs['vtxo'] + cmrs['cp'])).hexdigest()
    rec_addr = a.recovery or btc('getnewaddress', 'reserve-recovery', 'bech32m')
    rspk = btc('getaddressinfo', rec_addr)['scriptPubKey']
    engine = os.environ['ZK_RESERVE_ENGINE']
    prog = {'cosigner': os.environ['COSIGNER_URL'], 'engine': engine, 'program_hex': program, 'parameters_hex': rspk,
            'recovery': {'address': rec_addr}, 'claim_witness_hex': '00', 'evidence': {'hex': '00'}}
    jsave(os.path.join(RES, 'prog.json'), prog)
    pid = program_id(engine, bytes.fromhex(program), bytes.fromhex(rspk))
    jsave(os.path.join(POLDIR, pid.hex() + '.json'), {'reserve': True, 'Cpol': h(Cpol), 'pol': pol, 'prunesrv': names, 'ctx': CTX})
    # register with the co-signer: its own clock for the genesis window
    from blindlib import ser
    root = os.environ['COSIGNER_ROOT']
    key = {'program': {'evaluator': engine, 'program': list(bytes.fromhex(program)), 'parameters': list(bytes.fromhex(rspk))},
           'root': root, 'user_pubkey': ser(U).hex()}
    _, i0 = cosigner('/v1/reserve/info', {'key': ''})
    wstart = int(i0.get('now') or time.time())
    saltS = secrets.randbelow(R_FIELD)
    S0 = poseidon([0, wstart, saltS])
    L, Q, Op = Attester(), Authoriser(Q_SECRET, 0), Authoriser(OP_SECRET, 1)
    code, r = cosigner('/v1/reserve/register', {'protocol': PROTOCOL, 'key': key, 'C': h(Cpol), 'S0': h(S0), 'L_x': xb(L.X).hex(),
                                                 'Q_x': xb(Q.X).hex(), 'Op_x': xb(Op.X).hex(), 'recovery_spk': rspk, 'cmrs': cmrs})
    if code != 200:
        return out({'status': 'error', 'reason': r.get('error', r)}, 2)
    os.remove(pend)
    jsave(RJ, {'u': h(u), 'U': ser(U).hex(), 'joint_key': r['registered'], 'Cpol': h(Cpol), 'pol': pol, 'program_id': pid.hex(),
               'window': {'melted': 0, 'wstart': wstart, 'saltS': saltS}, 'genesis': [wstart, saltS], 'bal': 0, 'vtxo': None,
               'recovery_address': rec_addr, 'vault_addr': p0['vault_addr'], 'cmrs': cmrs, 'history': []})
    return out({'status': 'ready', 'C': h(Cpol), 'joint_key': r['registered'], 'cmrs': cmrs, 'program_id': pid.hex(),
                'recovery_address': rec_addr, 'vault_key': vault_key})


def load():
    r = jload(RJ)
    if not r:
        raise SystemExit(out({'status': 'error', 'reason': 'no reserve: run `blindpay.sh setup` (BLINDPAY_BACKEND=ark)'}, 2))
    return r


def cmd_receive(a):
    r = load()
    addr_file = os.path.join(RES, 'receive.addr')
    if os.path.exists(addr_file): os.remove(addr_file)
    p = subprocess.Popen([os.environ['SDEMO'], WALLET, 'receive', os.path.join(RES, 'prog.json'), addr_file, '--timeout', str(a.timeout),
                          '--port', RECEIVE_PORT, '--state-secret', r['u']], stdout=subprocess.PIPE, stderr=open(os.path.join(RES, 'sdemo.stderr'), 'a'),
                         text=True, env=env())
    for _ in range(300):
        if os.path.exists(addr_file): break
        time.sleep(0.2)
    else:
        p.kill(); return out({'status': 'error', 'reason': 'sdemo receive gave no address'}, 2)
    addr = open(addr_file).read().strip()
    print(f'address {addr}', file=sys.stderr, flush=True)
    o, _ = p.communicate()
    if p.returncode:
        return out({'status': 'error', 'reason': f'no payment of {a.amount} sat: {o[-300:]}'}, 2)
    j = json.loads(o.strip().splitlines()[-1])
    r['bal'] += j['amount_sat']; r['vtxo'] = j['vtxo']
    r['history'].append({'kind': 'deposit', 'amount': j['amount_sat'], 'quote': a.quote, 'vtxo': j['vtxo']})
    jsave(RJ, r)
    return out({'status': 'received', 'amount_sat': j['amount_sat'], 'vtxo': j['vtxo'], 'vtxos': j['vtxos'], 'quote': a.quote, 'address': addr})


def set_change_share(u_hex):
    """The change key: bark derives the change at index last+1 and the allocator assigns it the inherited program
    ("inherit"); its user share must be u so the change pays the same C. sdemo's StateKeys file maps index -> share.
    Do NOT assign-next: the inherited config differs from prog.json's (the receive coordinator), and the allocator then
    refuses ("key N is already assigned to another program"). bark keys VTXO keys by public key with
    ON CONFLICT DO NOTHING, so index last+1 = C again is not stored and the change resolves to index 0's record."""
    import sqlite3
    con = sqlite3.connect(f'file:{os.path.join(WALLET, "db.sqlite")}?mode=ro', uri=True)
    last = con.execute('select coalesce(max(idx), -1) from bark_vtxo_key').fetchone()[0]; con.close()
    f = os.path.join(WALLET, 'state-keys.json')
    m = jload(f, {}); m[str(last + 1)] = u_hex
    json.dump(m, open(f, 'w'), indent=2)
    return last + 1


def liabilities(db):
    import sqlite3
    con = sqlite3.connect(f'file:{db}?mode=ro', uri=True)
    v = con.execute('select coalesce(sum(total_issued) - sum(total_redeemed), 0) from keyset_amounts').fetchone()[0]
    con.close(); return int(v)


def cmd_pay(a, attack=None):
    r = load()
    t0 = time.time()
    path = 0 if a.path == 'melt' else 1
    dest_addr = r['vault_addr'] if a.dest == 'vault' else a.dest
    _, ds = sd(WALLET, 'address-script', dest_addr)
    dest = bytes.fromhex(ds['vtxo_script_hex'][4:])
    x, Cpol = int(a.amount), int(r['Cpol'], 16)
    code, info = cosigner('/v1/reserve/info', {'key': r['joint_key']})
    if code != 200:
        return out({'status': 'refused', 'stage': 'os-core', 'reason': info.get('error'), 'quote': a.quote}, 3)
    now = int(info['now'])
    liab = a.liab if a.liab is not None else (liabilities(a.liab_db) if a.liab_db else 0)
    rec, saltL = Attester().attest(Cpol, liab, now - (a.liab_age or 0))
    signer = {None: Q_SECRET if path == 0 else OP_SECRET, 'drain': int.from_bytes(hashlib.sha256(b'not the quote key').digest(), 'big') % N}[attack]
    if a.auth_by == 'Q': signer = Q_SECRET
    ax, ad = x, dest
    if a.auth_for:                                   # a replayed / altered quote: Q signed (X', DEST'), the mint pays (x, dest)
        fx, fd = a.auth_for.split(':', 1)
        fd_addr = r['vault_addr'] if fd == 'vault' else fd
        ax, ad = int(fx), bytes.fromhex(sd(WALLET, 'address-script', fd_addr)[1]['vtxo_script_hex'][4:])
    auth, saltA = Authoriser(signer, path).authorise(Cpol, ax, ad)
    win = r['window'] if not a.rewind else {'melted': 0, 'wstart': r['genesis'][0], 'saltS': r['genesis'][1]}
    ctx = {'x': x, 'dest': dest.hex(), 'path': path, 'saltA': saltA, 'liab': liab, 'saltL': saltL,
           'rec': {'Lc': h(rec['Lc']), 't': rec['t'], 'sig': rec['sig']}, 'auth': {'Ac': h(auth['Ac']), 'path': path, 'sig': auth['sig']},
           'window': win, 'saltS2': secrets.randbelow(R_FIELD), 'quote': a.quote, 'signed': []}
    jsave(CTX, ctx)
    set_change_share(r['u'])
    e = env()
    if attack == 'tamper': e['ZK_BLIND_ATTACK'] = 'tamper'
    rc = subprocess.run([os.environ['SDEMO'], WALLET, 'send', dest_addr, str(x)], capture_output=True, text=True, env=e, timeout=3600)
    open(os.path.join(RES, 'sdemo.stderr'), 'a').write(f'--- send {dest_addr} {x}\n{rc.stderr}')
    c2 = jload(CTX)
    receipts = sorted(f for f in os.listdir(e['ZK_BLIND_STATE_DIR']) if os.path.isdir(os.path.join(e['ZK_BLIND_STATE_DIR'], f)))
    if c2.get('window_new'):                         # S advanced at the co-signer: keep the opening, whatever happens next
        wn = c2['window_new']; r['window'] = {'melted': wn['melted'], 'wstart': wn['wstart'], 'saltS': wn['saltS']}
        jsave(RJ, r)
    if rc.returncode:
        why = (rc.stdout.strip().splitlines() or [''])[-1][-400:] + ' ' + rc.stderr.strip()[-400:]
        stage = 'no-proof' if 'no proof' in why else ('os-core' if 'os-core' in why else ('engine' if 'proof refused' in why else 'cosigner'))
        return out({'status': 'refused', 'stage': stage, 'reason': why.strip(), 'quote': a.quote, 'signed': c2.get('signed', [])}, 3)
    _, bal = sd(WALLET, 'balance')
    r['bal'] = bal['spendable_sat']; r['vtxo'] = (bal['vtxos'] or [{}])[0].get('id')
    r['history'].append({'kind': a.path, 'amount': x, 'quote': a.quote, 'dest': dest_addr})
    jsave(RJ, r)
    return out({'status': 'paid', 'quote': a.quote, 'amount_sat': x, 'reserve_after_sat': r['bal'], 'signed': c2.get('signed', []),
                'total_s': round(time.time() - t0, 1), 'vtxo_after': r['vtxo']})


def cmd_info(a):
    r = load()
    _, i = cosigner('/v1/reserve/info', {'key': r['joint_key']})
    _, b = sd(WALLET, 'balance', check=False)
    return out({'joint_key': r['joint_key'], 'balance_sat': r['bal'], 'wallet_spendable_sat': b.get('spendable_sat'), 'vtxo': r['vtxo'],
                'window': {'melted': r['window']['melted'], 'start': r['window']['wstart']}, 'C': r['Cpol'], 'cosigner': i})


def cmd_presign_recovery(a):
    load()
    _, j = sd(WALLET, 'recoverable', check=False)
    b = os.path.join(RES, 'recovery-bundle.json')
    sd(WALLET, 'bundle', b)
    return out({'status': 'presigned' if j.get('all_recoverable') else 'incomplete', 'bundle': b, 'recoverable': j})


def cmd_recover(a):
    """Shepherd's pre-signed recovery claim, with the co-signer and captaind stopped (the caller stops them)."""
    b = os.path.join(RES, 'recovery-bundle.json')
    for _ in range(60):
        code, j = sd(WALLET, 'recover-offline', b, check=False)
        if j.get('done'):
            return out({'status': 'recovered', 'progress': j['progress']})
        btc('generatetoaddress', 1, btc('getnewaddress'))
        time.sleep(1)
    return out({'status': 'error', 'reason': 'recovery did not complete', 'last': j}, 2)


def main(a):
    if a.cmd == 'pay': return cmd_pay(a)
    if a.cmd == 'attack-drain': return cmd_pay(a, attack='drain')
    if a.cmd == 'attack-tamper': return cmd_pay(a, attack='tamper')
    if a.cmd == 'mine': btc('generatetoaddress', a.n, btc('getnewaddress')); return out({'height': btc('getblockcount')})
    if a.cmd == 'liabilities': return out({'liab_sat': liabilities(a.liab_db)})
    return {'setup': cmd_setup, 'info': cmd_info, 'receive': cmd_receive, 'presign-recovery': cmd_presign_recovery,
            'recover': cmd_recover}.get(a.cmd, lambda _a: out({'status': 'error', 'reason': f'{a.cmd}: not in the ark backend'}, 2))(a)
