"""The Cashu reserve on Ark (integration-mint/ark): witness vectors for the three circuits of a melt/sweep with
change, built from integration-mint/ark/model.py (bark's exact transactions, integration/l2's blind sessions, captaind
simulated with the DEV keys; every honest session's signature is checked with BIP340). Witness level only: no setup,
no proving. Dev wasm in integration-mint/ark/dev/ (./compile.sh <circuit> dev). Picked up by run.py (suite_*.py).

  ua_vtxo_reserve_vectors   stage 2 (VTXO -> checkpoint): every reserve rule, positive and negative (~1.1M constraints,
                            ~50 s per witness)
  ua_cp_reserve_vectors     stages 3a/3b (checkpoint -> arkoor): payment opens Ac, change to the reserve's own key
  ua_own_policy2_vectors    stage 1: the 2-output ownership attestation
"""
import functools, os, sys
from zkt.common import ROOT
from zkt import units, vectors, witness
from zkt.vectors import v

ARK = os.path.join(ROOT, 'integration-mint', 'ark')
for c in ('vtxo_reserve', 'cp_reserve', 'own_policy2'):
    witness.CIRCUITS[c] = os.path.join(ARK, 'dev')
    witness.OWN_SOURCES[c] = os.path.join(ARK, 'circuit')
    units.LEVEL[c] = 2


@functools.lru_cache(maxsize=None)
def M():
    if ARK not in sys.path:
        sys.path.insert(0, ARK)
    import model
    return model


def melt(label, **kw):
    return M().melt('suite/' + label, **kw)


C_LINE = ('assert', 'ArkSign', 'md.mod[i] === c[i]')     # the blinded challenge is for another m
RM = ('root_mismatch',)


def thief():
    from blind import mul, G
    return M().p2tr(M().vtxo_outkey(mul(424242, G), M().Reserve().A))


def _vec(name, group, why, pkg, stage, expect):
    return v(name, group, why, pkg[stage]['input'], expect, pkg[stage]['root'])


def vtxo_vectors():
    m, out = M(), []
    VR = lambda src: ('assert', 'VtxoReserve', src)
    p = melt('ok'); out.append(_vec('ar_vtxo_ok_melt', 'statement', 'melt 100k of 1M, liab 500k, fresh window', p, 'vtxo', ('ok',)))
    p = melt('sweep', path=1, x=250_000)
    out.append(_vec('ar_vtxo_ok_sweep', 'statement', 'sweep 250k (> meltCap) to the vault', p, 'vtxo', ('ok',)))
    p = melt('roll', melted=250_000, wstart=1_800_000_000 - 4000)
    out.append(_vec('ar_vtxo_ok_window_rolls', 'window', '250k melted in an expired window: it rolls, 100k fits', p, 'vtxo', ('ok',)))
    p = melt('cap', x=250_000)
    out.append(_vec('ar_vtxo_melt_over_cap', 'rule.cap', 'melt 250k > meltCap 200k', p, 'vtxo', VR('(1 - path) * (1 - capOk.out) === 0')))
    p = melt('vel', melted=250_000)
    out.append(_vec('ar_vtxo_window_exceeded', 'rule.window', '250k already melted this window + 100k > velCap 300k', p, 'vtxo', VR('velOk.out === 1')))
    p = melt('floor', liab=950_000)
    out.append(_vec('ar_vtxo_below_liabilities', 'rule.floor', 'bal - x = 900k < liab 950k', p, 'vtxo', VR('covered.out === 1')))
    p = melt('dust', x=999_900, liab=0, path=1)
    out.append(_vec('ar_vtxo_change_dust', 'rule.dust', 'change 100 sat < minOut 330', p, 'vtxo', VR('dustC.out === 1')))
    other = M().vtxo_outkey(M().mul(777, M().G), M().Reserve().A)
    p = melt('sweep-elsewhere', path=1, dest=other)
    out.append(_vec('ar_vtxo_sweep_not_vault', 'rule.vault', 'a sweep (path 1) to a key that is not the vault', p, 'vtxo', VR('path * (dest[0] - vault[0]) === 0')))
    p = melt('clock', wstart=1_800_000_000 + 100)
    out.append(_vec('ar_vtxo_clock_behind_window', 'rule.window', 'now < wstart', p, 'vtxo', VR('clockOk.out === 1')))
    p = melt('xbal', witness={'vtxo': {'x': 1_100_000}})
    out.append(_vec('ar_vtxo_x_over_balance', 'rule.sum', 'witness x 1.1M > bal 1M', p, 'vtxo', VR('xLeBal.out === 1')))
    q = melt('qauth', x=50_000)['_']['Ac']
    p = melt('qauth', x=100_000, view={'Ac': q})
    out.append(_vec('ar_vtxo_q_signed_other_amount', 'rule.Q', 'Q signed Ac for 50k; the wallet melts 100k (same dest, salt)', p, 'vtxo', RM))
    p = melt('qpath', path=1, x=100_000, view={'path': 0})
    out.append(_vec('ar_vtxo_path_not_signed', 'rule.Q', 'the wallet proves path 1 (sweep); the co-signer\'s record says Q signed (path 0)', p, 'vtxo', RM))
    lc = melt('lstale', bal=600_000, x=150_000, liab=500_000)['_']['Lc']
    p = melt('lstale', bal=600_000, x=150_000, liab=100_000, view={'Lc': lc})
    out.append(_vec('ar_vtxo_liab_lie', 'rule.L', 'L signed liab 500k (450k change fails it); the wallet opens 100k', p, 'vtxo', RM))
    s_old = melt('rewind', melted=250_000, wstart=1_800_000_000 - 4000)['_']['S_old']
    p = melt('rewind', melted=0, view={'S_old': s_old})
    out.append(_vec('ar_vtxo_window_rewound', 'rule.window', 'the co-signer holds S (250k melted); the wallet claims 0', p, 'vtxo', RM))
    p = melt('nowlie', witness={'vtxo': {'now': 1_800_000_000 + 4000}})
    out.append(_vec('ar_vtxo_clock_lie', 'rule.window', 'the wallet uses its own clock, not the co-signer\'s now', p, 'vtxo', RM))
    R = M().Reserve(); kreq = M().p2tr(R.Kreq); P2A = M().P2A
    p = melt('fee', outs2=[(100_000, kreq), (899_000, kreq), (0, P2A)])
    out.append(_vec('ar_vtxo_amounts_dont_sum', 'rule.sum', 'checkpoint tx pays 100k + 899k from 1M (1k to fees)', p, 'vtxo', C_LINE))
    p = melt('ballie', witness={'vtxo': {'bal': 990_000}}, outs2=[(100_000, kreq), (890_000, kreq), (0, P2A)])
    out.append(_vec('ar_vtxo_balance_lie', 'rule.sum', 'witness says bal 990k so 100k + 890k sums; sha_amounts (in m) is the real 1M', p, 'vtxo', C_LINE))
    p = melt('chg-thief', outs2=[(100_000, kreq), (900_000, thief()), (0, P2A)])
    out.append(_vec('ar_vtxo_change_wrong_key', 'rule.change', 'checkpoint output 1 pays a thief, not the checkpoint key', p, 'vtxo', C_LINE))
    p = melt('pay-direct', outs2=[(100_000, thief()), (900_000, kreq), (0, P2A)])
    out.append(_vec('ar_vtxo_pay_skips_checkpoint', 'rule.dest', 'checkpoint output 0 pays a key directly, not the checkpoint key', p, 'vtxo', C_LINE))
    p = melt('split', outs2=[(100_000, kreq), (450_000, kreq), (450_000, kreq), (0, P2A)])
    out.append(_vec('ar_vtxo_change_split', 'tx.shape', 'change split in 2 (bark\'s default split factor): not the proven shape', p, 'vtxo', C_LINE))
    p = melt('salt', witness={'vtxo': {'saltP': 1}})
    out.append(_vec('ar_vtxo_other_policy', 'commitment', 'another policy salt: Cpol is not the pinned one', p, 'vtxo', RM))
    return out


def cp_vectors():
    out = []
    CP = lambda src: ('assert', 'CpReserve', src)
    AC = CP('(1 - vout) * (AcP.out - Ac) === 0')
    R = M().Reserve(); P2A = M().P2A
    p = melt('ok')
    out.append(_vec('ar_cp_ok_payment', 'statement', '3a: checkpoint:0 pays x to the Q-authorised dest', p, 'cp_pay', ('ok',)))
    out.append(_vec('ar_cp_ok_change', 'statement', '3b: checkpoint:1 pays bal - x to the reserve\'s own VTXO key', p, 'cp_change', ('ok',)))
    p = melt('sweep', path=1, x=250_000)
    out.append(_vec('ar_cp_ok_sweep_payment', 'statement', '3a of a sweep: pays the vault', p, 'cp_pay', ('ok',)))
    p = melt('cp-thief', outs3a=[(100_000, thief()), (0, P2A)])
    out.append(_vec('ar_cp_pay_wrong_dest', 'rule.dest', 'the arkoor tx pays x to a key Q did not authorise', p, 'cp_pay', AC))
    p = melt('cp-fee', outs3a=[(99_000, M().p2tr(melt('cp-fee')['_']['dest'])), (0, P2A)])
    out.append(_vec('ar_cp_pay_wrong_amount', 'rule.amount', 'pays 99k of the 100k output (1k to fees): Ac opens only x', p, 'cp_pay', AC))
    q = melt('cp-replay', x=50_000)['_']['Ac']
    p = melt('cp-replay', view={'Ac': q})
    out.append(_vec('ar_cp_pay_other_ac', 'rule.Q', 'the co-signer\'s record holds a different Ac (another quote)', p, 'cp_pay', AC))
    p = melt('cp-path', view={'path': 1})
    out.append(_vec('ar_cp_pay_path_lie', 'rule.Q', 'Q signed a melt (path 0); the session is recorded as an Op sweep', p, 'cp_pay', AC))
    p = melt('cp-chg-thief', outs3b=[(900_000, thief()), (0, P2A)])
    out.append(_vec('ar_cp_change_wrong_key', 'rule.change', '3b pays the change to a thief, not Kres', p, 'cp_change',
                    CP('vout * (kb.out[i] - kres.out[i]) === 0')))
    p = melt('cp-chg-vout', vout3b=0, outs3b=[(100_000, M().p2tr(R.Kres)), (0, P2A)], witness={'cp_change': {'vout': 1}})
    out.append(_vec('ar_cp_change_session_spends_payment_output', 'rule.vout', 'a change (vout 1) session signs a tx spending '
                    'checkpoint:0 back to the reserve: sha_prevouts binds the vout', p, 'cp_change', C_LINE))
    p = melt('cp-pay-vout', vout3a=1, witness={'cp_pay': {'vout': 0}})
    out.append(_vec('ar_cp_pay_session_spends_change_output', 'rule.vout', 'a payment (vout 0) session signs x to dest from '
                    'checkpoint:1 (bal - x): the input amount and vout are in m', p, 'cp_pay', C_LINE))
    p = melt('cp-salt', witness={'cp_pay': {'saltP': 1}})
    out.append(_vec('ar_cp_other_policy', 'commitment', 'another policy salt: Cpol is not the pinned one', p, 'cp_pay', RM))
    return out


def own_vectors():
    out = []
    OP = lambda src: ('assert', 'OwnPolicy2', src)
    p = melt('ok')
    out.append(_vec('ar_own_ok', 'statement', 'the 2-output attestation, change policy = Pubkey(C)', p, 'own', ('ok',)))
    def setb(i, b):
        return lambda pre: pre[:i] + bytes([b]) + pre[i + 1:]
    p = melt('own-count', witness={'own_pre': setb(68, 3)})
    out.append(_vec('ar_own_count_3', 'shape', 'count = 3', p, 'own', OP('pre[68] === 2')))
    p = melt('own-prefix', witness={'own_pre': setb(0, ord('b'))})
    out.append(_vec('ar_own_not_attestation', 'domain', 'not the attestation prefix', p, 'own', OP('hM.in[i] === px[i]')))
    p = melt('own-chg', witness={'own_pre': lambda pre: pre[:124] + bytes(31) + b'\x01'})
    out.append(_vec('ar_own_change_other_key', 'rule.change', 'output 1\'s policy is another key', p, 'own',
                    OP('pb[124 + b].out[7 - j] === cxb.out[8 * b + j]')))
    p = melt('own-type', witness={'own_pre': setb(122, 1)})
    out.append(_vec('ar_own_change_not_pubkey_policy', 'rule.change', 'output 1\'s policy type is not Pubkey', p, 'own', OP('pre[122] === 0')))
    return out


vectors.ALL.update({'vtxo_reserve': vtxo_vectors, 'cp_reserve': cp_vectors, 'own_policy2': own_vectors})


def _run(circuit, name, jobs='3'):
    old = os.environ.get('ZKT_WITNESS_JOBS')
    os.environ.setdefault('ZKT_WITNESS_JOBS', jobs)          # ~1M-constraint witnesses: a few in parallel
    try:
        return units.run_circuit(circuit, name)
    finally:
        if old is None:
            os.environ.pop('ZKT_WITNESS_JOBS', None)


def ua_vtxo_reserve_vectors():
    return _run('vtxo_reserve', 'ua_vtxo_reserve_vectors')


def ua_cp_reserve_vectors():
    return _run('cp_reserve', 'ua_cp_reserve_vectors')


def ua_own_policy2_vectors():
    return _run('own_policy2', 'ua_own_policy2_vectors', '4')


TESTS = {f.__name__: f for f in (ua_vtxo_reserve_vectors, ua_cp_reserve_vectors, ua_own_policy2_vectors)}
