"""Positive and negative witness vectors for every constraint group of the three circuits.

Each vector: {name, group, why, input, expect, expected_root}. `expect` is ('ok',), ('root_mismatch',) or
('assert', <template>, <source text of the failing line>), see witness.check. 'root_mismatch' is the failure
mode of the commitment and binding relations: the circuit happily computes a root, but it is not the root
the co-signer's program accepts (pinned C, or the co-signer's own (c, R) view).
"""
import json, os, sys
from .common import ROOT, L0, L1, DetRng, merkle_root, sha
from . import l2model as M

sys.path.insert(0, os.path.join(ROOT, 'level1-universal'))

C_LINE = 'md.mod[i] === c[i]'
def NUM2BITS(caller): return ('assert', 'Num2Bits', 'lc1 === in', caller)


def v(name, group, why, inp, expect, root):
    return {'name': name, 'group': group, 'why': why, 'input': inp, 'expect': expect, 'expected_root': root}


# ------------------------------------------------------------------------------------------- level 0
def level0():
    inp = json.load(open(f'{L0}/input.json'))
    leaves = json.load(open(f'{L0}/leaves.json'))
    root = merkle_root(bytes.fromhex(leaves['sighash']), int(leaves['values'][0]))
    bad_c = dict(inp, c=str(int(inp['c']) + 1))
    other = dict(inp, sighash=[inp['sighash'][0], str(int(inp['sighash'][1]) ^ 1)])
    return [
        v('l0_ok', 'statement', 'the dev proof input', inp, ('ok',), root),
        v('l0_wrong_product', 'statement', 'a*b != c', bad_c, ('assert', 'Multiplier', 'a * b === c'), root),
        v('l0_other_tx', 'binding', 'witness for another outputs_hash: computes, but not the root bound to pay.tx',
          other, ('root_mismatch',), root),
    ]


# ------------------------------------------------------------------------------------------- level 1
def level1():
    import apps
    from gate_tx import outputs_hash

    def inst(app, value=None, spk=None, cap=None, salt=None, allow_spk=None, sighash=None):
        a = apps.APPS[app]
        value = a['pay'] if value is None else value
        spk = a['allow'] if spk is None else spk
        allow = int.from_bytes(sha(a['allow'] if allow_spk is None else allow_spk), 'big')
        vh = outputs_hash([(value % 2**64, spk if max(spk) < 256 else bytes(len(spk)))])
        vi = int.from_bytes(vh, 'big')
        sh = sighash or [str(vi >> 128), str(vi & (2**128 - 1))]
        inp = {'value': str(value), 'spk': [str(x) for x in spk], 'cap': str(a['cap'] if cap is None else cap),
               'allowHi': str(allow >> 128), 'allowLo': str(allow & (2**128 - 1)),
               'salt': str(a['salt'] if salt is None else salt), 'sighash': sh}
        # the root the co-signer accepts: this tx's vh and the app's REAL commitment (from apps.py's policy)
        real_allow = int.from_bytes(sha(a['allow']), 'big')
        C = M.poseidon(a['cap'], real_allow >> 128, real_allow & (2**128 - 1), a['salt'])
        return inp, merkle_root(vh, C), vi

    out = []
    for app in ('cashu_melt', 'payroll'):
        inp, root, _ = inst(app)
        out.append(v(f'l1_ok_{app}', 'statement', f'{app} as apps.py builds it', inp, ('ok',), root))
    inp, root, vi = inst('payroll')
    inp['sighash'] = [inp['sighash'][0], str(int(inp['sighash'][1]) ^ 1)]
    out.append(v('l1_wrong_outputs_hash', 'outputs_hash', 'claimed vh is not outputs_hash(value, spk)', inp,
                 ('assert', 'UniversalPolicy', 'vhLo.out === sighash[1]'), root))
    inp, root, _ = inst('payroll_over')
    out.append(v('l1_value_over_cap', 'policy.cap', '60,000 > 50,000 cap', inp, ('assert', 'UniversalPolicy', 'le.out === 1'), root))
    inp, root, _ = inst('payroll', cap=2**64 + 50_000)
    out.append(v('l1_cap_overflow', 'policy.cap', 'cap >= 2^64 (would make LessEqThan(64) wrap): range check',
                 inp, NUM2BITS('cb.in <== cap'), root))
    inp, root, _ = inst('payroll', value=2**64 + 1_000)
    out.append(v('l1_value_overflow', 'policy.cap', 'value >= 2^64: range check', inp, NUM2BITS('b.in <== in'), root))
    thief = bytes.fromhex('5120') + sha(b'thief')
    inp, root, _ = inst('payroll', spk=thief)
    out.append(v('l1_wrong_destination', 'policy.destination', 'pays a spk whose SHA-256 is not the allowed one', inp,
                 ('assert', 'UniversalPolicy', 'aHi.out === allowHi'), root))
    inp, root, _ = inst('payroll', spk=thief, allow_spk=thief)
    out.append(v('l1_own_allow_list', 'commitment', "spender swaps in an allow-list of their own: C changes", inp,
                 ('root_mismatch',), root))
    inp, root, _ = inst('payroll', salt=apps.APPS['payroll']['salt'] + 1)
    out.append(v('l1_wrong_salt', 'commitment', 'right policy, wrong salt: C changes', inp, ('root_mismatch',), root))
    inp2, root2, _ = inst('payroll', cap=200_000)
    out.append(v('l1_wrong_C', 'commitment', 'payroll spend under a looser cap (200,000): proves, but C is not the pinned one',
                 inp2, ('root_mismatch',), root2))
    bad = list(apps.APPS['payroll']['allow']); bad[5] = 256
    inp = {**inst('payroll')[0], 'spk': [str(x) for x in bad]}
    out.append(v('l1_spk_byte_overflow', 'outputs_hash', 'an spk "byte" of 256: range check', inp, NUM2BITS('b.in <== in'), inst('payroll')[1]))
    return out


# ------------------------------------------------------------------------------------------- level 2
def level2():
    from blind import mul, add, G, N
    rng = DetRng(b'unit-vectors/l2')
    out = []
    pay = M.instance('payroll', rng)
    out.append(v('l2_ok_payroll', 'statement', 'honest payroll session', pay['input'], ('ok',), pay['root']))
    cm = M.instance('cashu_melt', rng)
    out.append(v('l2_ok_cashu_melt', 'statement', 'honest Cashu-melt session', cm['input'], ('ok',), cm['root']))

    # wrong beta (c unchanged): pick beta+k so R' stays even, so the failure is the c relation, not parity
    k = 1
    while not M.even(add(add(pay['R'], mul(pay['alpha'], G)), mul(pay['beta'] + k, M.X))):
        k += 1
    out.append(v('l2_wrong_beta', 'challenge', f'beta+{k} (R\' still even): c != e + beta',
                 dict(pay['input'], beta=M.S.limbs(pay['beta'] + k)), ('assert', 'BlindPolicy', C_LINE), pay['root']))
    # wrong R: another nonce, with R' even
    while True:
        R2 = mul(rng.scalar(N), G)
        if M.even(add(add(R2, mul(pay['alpha'], G)), mul(pay['beta'], M.X))):
            break
    out.append(v('l2_wrong_R', 'nonce', "another nonce R (R' even): R' and so e change",
                 dict(pay['input'], R=[M.S.limbs(R2[0]), M.S.limbs(R2[1])]), ('assert', 'BlindPolicy', C_LINE), pay['root']))
    odd = M.instance('payroll', rng, parity='odd')
    out.append(v('l2_odd_R', 'nonce', "honest c, but R' has odd y (BIP340 needs even)", odd['input'],
                 ('assert', 'BlindPolicy', 'ry.out[0] === 0'), odd['root']))
    out.append(v('l2_wrong_m_value', 'sighash', 'c is for 40,000 sat; the witness claims 39,000 (under cap)',
                 dict(pay['input'], value='39000'), ('assert', 'BlindPolicy', C_LINE), pay['root']))
    out.append(v('l2_wrong_m_locktime', 'sighash', 'locktime 1 instead of 0', dict(pay['input'], locktime='1'),
                 ('assert', 'BlindPolicy', C_LINE), pay['root']))
    out.append(v('l2_wrong_m_prevout', 'sighash', 'shaPrevouts of another coin', dict(pay['input'], shaPrevouts=M.S.hilo(sha(b'other coin'))),
                 ('assert', 'BlindPolicy', C_LINE), pay['root']))
    over = M.instance('payroll_over', rng)
    out.append(v('l2_value_over_cap', 'policy.cap', '60,000 > 50,000, honest c', over['input'],
                 ('assert', 'BlindPolicy', 'le.out === 1'), over['root']))
    out.append(v('l2_value_overflow', 'policy.cap', 'value >= 2^64: range check', dict(pay['input'], value=str(2**64 + 40_000)),
                 NUM2BITS('vb.in <== value'), pay['root']))
    out.append(v('l2_cap_overflow', 'policy.cap', 'cap >= 2^64: range check', dict(pay['input'], cap=str(2**64 + 50_000)),
                 NUM2BITS('cb.in <== cap'), pay['root']))
    thief = M.instance('payroll', rng, key=sha(b'thief'))
    out.append(v('l2_wrong_destination', 'policy.destination', "honest c paying another key: C' = Poseidon(cap, key', salt) != pinned C",
                 thief['input'], ('root_mismatch',), thief['root']))
    salty = M.instance('payroll', rng, salt=M.salt_of(b'payroll salt') + 1)
    out.append(v('l2_wrong_salt', 'commitment', 'right policy, wrong salt', salty['input'], ('root_mismatch',), salty['root']))
    loose = M.instance('payroll', rng, value=150_000, cap=200_000)
    out.append(v('l2_wrong_C', 'commitment', '150,000 under a self-chosen 200,000 cap: proves, but not under the pinned C',
                 loose['input'], ('root_mismatch',), loose['root']))
    # the co-signer builds the view from ITS (c, R); a witness for another c computes a root for that c
    from .common import merkle_root as mr
    other_view_root = mr(M.leaf0((pay['c'] + 1) % N, pay['R']), pay['C'])
    out.append(v('l2_c_not_in_view', 'binding', 'honest witness, but the co-signer was sent c+1: leaf0 differs',
                 pay['input'], ('root_mismatch',), other_view_root))
    # FINDING (documented, expected to pass): the input-side digests are free private inputs, so the hidden
    # transaction may spend ANY coin under the co-signer's key X, not the coin whose policy C was checked
    other = M.instance('payroll', rng, outpoint=sha(b'a different coin under the same key') + b'\x00\x00\x00\x00')
    out.append(v('l2_other_coin_same_key', 'finding.input_binding', 'FINDING: honest c for a tx spending ANOTHER outpoint: '
                 'witness exists and its root is the pinned one (nothing ties m to this coin)', other['input'], ('ok',), other['root']))
    # attacker-chosen c (e.g. a ROS linear combination): no alpha, beta, m explain it
    chosen = rng.scalar(N)
    out.append(v('l2_attacker_chosen_c', 'challenge', 'c chosen freely (not H(R\'..)+beta): no witness',
                 dict(pay['input'], c=M.S.limbs(chosen)), ('assert', 'BlindPolicy', C_LINE), mr(M.leaf0(chosen, pay['R']), pay['C'])))
    return out


ALL = {'multiplier': level0, 'universal_policy': level1, 'blind_policy': level2}
