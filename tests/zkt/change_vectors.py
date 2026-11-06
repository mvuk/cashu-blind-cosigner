"""Witness vectors for the two change circuits (real payments: a payment output and a change output).

  change_policy  level1-universal/change/circuit/change_policy.circom   (level 1, outputs_hash over 2 outputs)
  nested_change  level2-blind/nested/change/circuit/nested_change.circom (level 2 nested, BIP341 sighash with
                 sha_outputs over 2 outputs, sha_amounts and sha_scriptpubkeys computed in the circuit)

Same format as vectors.py. Level-2 sessions are built with the level-2 code itself (nested/change/session.py,
protocol.py, captaind's stock MuSig2) from a seeded RNG, so they are reproducible.
"""
import functools, hashlib, importlib.util, os, sys
from .common import ROOT, DetRng, merkle_root, sha
from .vectors import v, NUM2BITS

L1C = os.path.join(ROOT, 'level1-universal', 'change')
L2NC = os.path.join(ROOT, 'level2-blind', 'nested', 'change')


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@functools.lru_cache(maxsize=None)
def l1c():
    sys.path.insert(0, os.path.join(ROOT, 'stage0-gate'))
    return _load('l1c_spends', os.path.join(L1C, 'spends.py'))


@functools.lru_cache(maxsize=None)
def l2nc():
    for p in (os.path.join(ROOT, 'level2-blind', 'nested'), os.path.join(ROOT, 'level2-blind')):
        if p not in sys.path:
            sys.path.insert(0, p)
    return _load('l2nc_session', os.path.join(L2NC, 'session.py'))


# ------------------------------------------------------------------------------------------- level 1, change
def level1_change():
    from gate_tx import outputs_hash
    S = l1c()

    def inst(spend, outs=None, **over):
        tx, inp, leaves, pj = S.spend(spend)
        if outs is not None:                                   # the transaction actually signed differs
            vh = outputs_hash(outs)
            vi = int.from_bytes(vh, 'big')
            inp = dict(inp, sighash=[str(vi >> 128), str(vi & (2**128 - 1))])
        else:
            vh = bytes.fromhex(tx['outputs_hash'])
        inp = dict(inp, **{k: str(x) for k, x in over.items()})
        return inp, merkle_root(vh, int(pj['commitment_C'], 16)), pj

    out = []
    for sp in ('cashu_melt_change', 'payroll_change'):
        inp, root, _ = inst(sp)
        out.append(v(f'l1c_ok_{sp}', 'statement', f'{sp}: pay to the allowed key, change back home', inp, ('ok',), root))
    inp, root, pj = inst('payroll_over_change')
    out.append(v('l1c_pay_over_cap', 'policy.cap', '60,000 > 50,000 cap (change 140,000 home)', inp,
                 ('assert', 'ChangePolicy', 'le.out === 1'), root))
    a = S.POLICIES['payroll']
    thief = S.p2tr('thief')
    # change to another script: the witness claims the home script, the tx sends the change elsewhere
    inp, root, _ = inst('payroll_change', outs=[(40_000, a['allow']), (160_000, thief)])
    out.append(v('l1c_change_to_wrong_script', 'change.script', 'tx sends the change to SHA256("thief"), not home: '
                 'outputs_hash differs', inp, ('assert', 'ChangePolicy', 'vhHi.out === sighash[0]'), root))
    # ... or the witness states the thief script as "home": then C is not the pinned one
    th = int.from_bytes(sha(thief), 'big')
    _, root_real, _ = inst('payroll_change')
    inp, _, _ = inst('payroll_change', outs=[(40_000, a['allow']), (160_000, thief)], homeHi=th >> 128, homeLo=th & (2**128 - 1))
    out.append(v('l1c_own_home_script', 'commitment', 'witness swaps in its own change script: proves, but C is not the pinned one',
                 inp, ('root_mismatch',), root_real))
    inp, root, _ = inst('payroll_change', outs=[(40_000, a['allow']), (150_000, a['home'])])
    out.append(v('l1c_amounts_not_as_claimed', 'outputs_hash', 'witness claims change 160,000, the tx pays 150,000 home',
                 inp, ('assert', 'ChangePolicy', 'vhHi.out === sighash[0]'), root))
    inp, root, _ = inst('payroll_change', outs=[(40_000, thief), (160_000, a['home'])])
    out.append(v('l1c_wrong_destination', 'policy.destination', 'tx pays output 0 to SHA256("thief")', inp,
                 ('assert', 'ChangePolicy', 'vhHi.out === sighash[0]'), root))
    inp, root, _ = inst('payroll_change', outs=[(40_000, a['allow'])])
    out.append(v('l1c_no_change_output', 'tx.shape', 'a 1-output tx (the rest as fee) is not a 2-output spend', inp,
                 ('assert', 'ChangePolicy', 'vhHi.out === sighash[0]'), root))
    inp, root, _ = inst('payroll_change', outs=[(160_000, a['home']), (40_000, a['allow'])])
    out.append(v('l1c_outputs_swapped', 'tx.shape', 'change first, payment second: the order is part of outputs_hash', inp,
                 ('assert', 'ChangePolicy', 'vhHi.out === sighash[0]'), root))
    inp, root, _ = inst('payroll_change', pay=2**64 + 40_000)
    out.append(v('l1c_pay_overflow', 'policy.cap', 'pay >= 2^64: range check', inp, NUM2BITS('b.in <== in'), root))
    inp, root, _ = inst('payroll_change', change=2**64 + 160_000)
    out.append(v('l1c_change_overflow', 'outputs_hash', 'change >= 2^64: range check', inp, NUM2BITS('b.in <== in'), root))
    inp, root, _ = inst('payroll_change', cap=2**64 + 50_000)
    out.append(v('l1c_cap_overflow', 'policy.cap', 'cap >= 2^64: range check', inp, NUM2BITS('cb.in <== cap'), root))
    inp, _, _ = inst('payroll_change', salt=S.POLICIES['payroll']['salt'] + 1)
    out.append(v('l1c_wrong_salt', 'commitment', 'right policy, wrong salt: C changes', inp, ('root_mismatch',), root_real))
    return out


# ------------------------------------------------------------------------------------------- level 2, nested, change
def _seeded(label):
    """Seed the nested protocol's randomness (co-signer nonces, user blinding, MuSig2 nonces) for one session."""
    import protocol, musig
    rng = DetRng(b'change-vectors/l2n/' + label)
    from blind import N
    f = lambda: rng.scalar(N)
    protocol.rnd = f
    musig.rnd = f


def _unseed():
    import protocol, musig, blind
    protocol.rnd = blind.rnd
    musig.rnd = blind.rnd


def bip341_sighash_multi(inputs, outputs, index=0, version=2, lock_time=0):
    """BIP341 key-path SIGHASH_DEFAULT for several inputs [(outpoint, value, spk, sequence)]."""
    from blind import tagged, u32le, u64le, ser_spk
    msg = (b'\x00\x00' + u32le(version) + u32le(lock_time) + sha(b''.join(i[0] for i in inputs))
           + sha(b''.join(u64le(i[1]) for i in inputs)) + sha(b''.join(ser_spk(i[2]) for i in inputs))
           + sha(b''.join(u32le(i[3]) for i in inputs)) + sha(b''.join(u64le(x) + ser_spk(s) for x, s in outputs))
           + b'\x00' + u32le(index))
    return tagged('TapSighash', msg)


def nested_instance(label, spend='payroll', outs=None, m=None, **over):
    """An honest nested-change session for `spend`, the user blinding the challenge for transaction `outs` (or the
    message `m`); circuit-input fields overridable. `root` is what the co-signer's program accepts: its own blind
    view of (c, R_S*, Com, coin) and the spend's real policy commitment C."""
    S = l2nc()
    from protocol import BlindCoSigner, blind_view_tx, poseidon, R_FIELD
    from gate_tx import outputs_hash
    _seeded(label.encode())
    try:
        a = S.SPENDS[spend]
        co = BlindCoSigner()
        from protocol import ArkServer, User
        srv, user = ArkServer(), User()
        coin = co.coin(user.U, srv.A)
        outs = outs(a, coin) if callable(outs) else (outs or S.outputs(a, coin))
        r = S.run_session('v', a, outs, co, srv, user, m=m(a, coin) if callable(m) else m)
    finally:
        _unseed()
    st, c = r['st'], r['c']
    salt = int.from_bytes(sha(a['salt']), 'big') % R_FIELD
    key = int.from_bytes(a['key'], 'big')
    C = poseidon([a['cap'], key >> 128, key & (2**128 - 1), salt])
    honest_outs = S.outputs(a, coin)
    inp = S.circuit_input(a, coin, st, c, outs if len(outs) == 2 else honest_outs)
    inp.update({k: (str(x) if not isinstance(x, list) else x) for k, x in over.items()})
    view = blind_view_tx(c, st['Rs'], st['com'], coin)
    return {'input': inp, 'root': merkle_root(bytes.fromhex(view['outputs_hash']), C), 'coin': coin, 'a': a, 'S': S,
            'outs': outs}


def nested_change():
    from blind import bip341_sighash
    out = []
    for sp in ('cashu_melt', 'payroll'):
        i = nested_instance(f'ok/{sp}', sp)
        out.append(v(f'l2c_ok_{sp}', 'statement', f'honest {sp} spend: pay to the allowed key, change back to P2TR(Q)',
                     i['input'], ('ok',), i['root']))
    i = nested_instance('over', 'payroll_over')
    out.append(v('l2c_pay_over_cap', 'policy.cap', '60,000 > 50,000 cap, honest c', i['input'],
                 ('assert', 'NestedChange', 'le.out === 1'), i['root']))
    THIEF = bytes.fromhex('5120') + sha(b'thief')
    i = nested_instance('wrong-change', outs=lambda a, coin: [(40_000, bytes.fromhex('5120') + a['key']), (160_000, THIEF)])
    out.append(v('l2c_change_to_wrong_script', 'change.script', 'honest c for a tx sending the change to SHA256("thief"): '
                 'the circuit hashes the change to P2TR(Qx), so m differs', i['input'],
                 ('assert', 'NestedChange', 'md.mod[i] === c[i]'), i['root']))
    i = nested_instance('fee', outs=lambda a, coin: [(40_000, bytes.fromhex('5120') + a['key']), (150_000, coin.spk)])
    out.append(v('l2c_amounts_dont_sum', 'change.sum', 'tx pays 40,000 + 150,000 from a 200,000 coin (10,000 to fees)',
                 i['input'], ('assert', 'NestedChange', 'pay + change === inValue'), i['root']))
    i2 = dict(i['input'], inValue='190000')
    out.append(v('l2c_coin_value_lie', 'change.sum', 'same tx, the witness claims a 190,000 coin so the sum holds: '
                 'sha_amounts (in m) differs from the real coin\'s', i2, ('assert', 'NestedChange', 'md.mod[i] === c[i]'), i['root']))
    other = l2nc()
    from protocol import NestedKey, User, ArkServer, BlindCoSigner
    from blind import mul, G

    def other_coin_m(a, coin):
        oq = NestedKey(mul(12345, G), coin.S, coin.A, coin.exit_delta)        # another coin of the same co-signer key
        return bip341_sighash(other.COIN_VALUE, oq.spk, [(40_000, bytes.fromhex('5120') + a['key']), (160_000, coin.spk)])
    i = nested_instance('other-coin', m=other_coin_m)
    out.append(v('l2c_other_coin', 'input_binding', 'honest c for a tx spending ANOTHER coin of the same co-signer key '
                 '(its script P2TR(Q\')): sha_scriptpubkeys comes from the view\'s Qx, so m differs (the fixed finding)',
                 i['input'], ('assert', 'NestedChange', 'md.mod[i] === c[i]'), i['root']))

    def two_inputs_m(a, coin):
        ins = [(bytes(32) + b'\xff\xff\xff\xff', 200_000, coin.spk, 0xffffffff),
               (sha(b'attacker coin') + bytes(4), 500_000, THIEF, 0xffffffff)]
        return bip341_sighash_multi(ins, [(40_000, bytes.fromhex('5120') + a['key']), (160_000, coin.spk)])
    i = nested_instance('two-inputs', m=two_inputs_m)
    out.append(v('l2c_two_inputs', 'input_binding', 'honest c for a 2-input tx (this coin + another): sha_amounts and '
                 'sha_scriptpubkeys are computed for exactly one input', i['input'],
                 ('assert', 'NestedChange', 'md.mod[i] === c[i]'), i['root']))
    i = nested_instance('thief-dest', outs=lambda a, coin: [(40_000, THIEF), (160_000, coin.spk)])
    out.append(v('l2c_wrong_destination', 'policy.destination', "honest c paying another key: C' = Poseidon(cap, key', salt) != pinned C",
                 i['input'], ('root_mismatch',), i['root']))
    i = nested_instance('ok/payroll', 'payroll')
    out.append(v('l2c_change_overflow', 'change.sum', 'change >= 2^64 (with pay + change = inValue in the field): range check',
                 dict(i['input'], change=str(2**64 + 160_000), inValue=str(2**64 + 200_000)), NUM2BITS('chb.in <== change'), i['root']))
    return out


ALL = {'change_policy': level1_change, 'nested_change': nested_change}
