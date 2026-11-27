"""Replay and mix-and-match: a real proof (with its pruned verifier program and witness) presented somewhere it
was not made for. Every case runs in the SimplicityOS engine (gateexec: libsimplicity C, Bitcoin jets), with a
positive control first, so a refusal means the binding did its job and not that the setup is broken.

Binding, per level:
  L0/L1  the proof's public root contains outputs_hash of the spending tx (GROTH_BINDING_JET=outputs_hash)
  L2     the root contains outputs_hash of the co-signer's OWN blind view OP_RETURN <c><Rx><Ry>
  L1/L2  the root's other leaf, the policy commitment C, is a program constant (GROTH_PIN_SIBLINGS), so the
         program's CMR, which the coin commits to, fixes the policy
"""
import json, os, subprocess
from zkt.common import L0, L1, L2, PRUNE, WORK, gateexec, result, write_tx, write_view
from gate_tx import OUTPUTS

L0_CMR = '2a55c6df60d3ea84bf6e5e325e91132a6146c0a57717c51559e8174833948f47'


def run_cases(cases):
    rows = []
    for label, prefix, cmr, tx, want in cases:
        v = gateexec(prefix, cmr, tx)
        rows.append({'case': label, 'accepted': v['accepted'], 'expected': want, 'error': v['error'], 'ms': v['ms'],
                     'pass': v['accepted'] == want})
    return rows


def summarize(name, level, shows, rows, **extra):
    bad = [r['case'] for r in rows if not r['pass']]
    return result(name, level, 'security', shows, not bad, accepted=rows[0]['accepted'] if rows else None,
                  ms=sum(r['ms'] for r in rows), error=', '.join(bad) or f'{len(rows) - 1} refusals as expected',
                  cases=rows, **extra)


def l2(name):
    sess = json.load(open(f'{L2}/{name}.session.json'))
    res = json.load(open(f'{L2}/{name}.result.json'))
    return sess, res['program']['bitcoin_cmr'], (sess['c'], tuple(sess['R']))


def sec_replay_l2_session_mix():
    s1, cmr1, (c1, R1) = l2('s1')
    s2, cmr2, (c2, R2) = l2('s2')
    p1 = f'{L2}/s1'
    cases = [
        ('control: s1 proof, s1 view (c1, R1)', p1, cmr1, write_view('mix_c1_R1', c1, R1), True),
        ('s1 proof, s2 view (c2, R2): replay into another session', p1, cmr1, write_view('mix_c2_R2', c2, R2), False),
        ('s1 proof, (c1, R2): same c, another nonce', p1, cmr1, write_view('mix_c1_R2', c1, R2), False),
        ('s1 proof, (c2, R1): another challenge on s1\'s nonce', p1, cmr1, write_view('mix_c2_R1', c2, R1), False),
        ('s1 proof, (c1 + 1, R1): challenge tweaked after proving', p1, cmr1, write_view('mix_c1p_R1', (c1 + 1), R1), False),
    ]
    return summarize('sec_replay_l2_session_mix', 2, "a proof is bound to the co-signer's own (c, R): any other session, "
                     'nonce or challenge is refused by the engine', run_cases(cases))


def sec_replay_l2_policy_swap():
    s1, cmr1, (c1, R1) = l2('s1')       # cashu_melt policy (C1)
    s2, cmr2, (c2, R2) = l2('s2')       # payroll policy (C2)
    v1, v2 = write_view('swap_s1', c1, R1), write_view('swap_s2', c2, R2)
    cases = [
        ('control: s2 (payroll) proof on a payroll coin', f'{L2}/s2', cmr2, v2, True),
        ('s1 (Cashu, C1) program+proof on a coin committed to the payroll program (C2)', f'{L2}/s1', cmr2, v1, False),
        ('s2 (payroll, C2) program+proof on a coin committed to the Cashu program (C1)', f'{L2}/s2', cmr1, v2, False),
    ]
    return summarize('sec_replay_l2_policy_swap', 2, 'a proof under policy P1 cannot spend a coin whose program pins P2 '
                     '(the coin commits to the CMR, the CMR contains C)', run_cases(cases), apps=[s1['app'], s2['app']])


def sec_replay_l1_cross_app():
    pr = {a: json.load(open(f'{L1}/{a}.prune.json'))['bitcoin_cmr'] for a in ('cashu_melt', 'payroll')}
    cases = [
        ('control: Cashu proof, Cashu tx, Cashu coin', f'{L1}/cashu_melt', pr['cashu_melt'], f'{L1}/cashu_melt.tx.json', True),
        ("Cashu proof on payroll's transaction", f'{L1}/cashu_melt', pr['cashu_melt'], f'{L1}/payroll.tx.json', False),
        ('Cashu program+proof on a payroll coin', f'{L1}/cashu_melt', pr['payroll'], f'{L1}/cashu_melt.tx.json', False),
        ('payroll program+proof on a Cashu coin', f'{L1}/payroll', pr['cashu_melt'], f'{L1}/payroll.tx.json', False),
    ]
    return summarize('sec_replay_l1_cross_app', 1, "level 1: an app's proof works only for its own transaction and its own "
                     'coin', run_cases(cases))


def sec_replay_l0_other_tx():
    (v, spk), = OUTPUTS['pay']
    cases = [
        ('control: pay.tx', f'{L0}/gate_pay', L0_CMR, f'{L0}/pay.tx.json', True),
        ('same destination, 1 sat more', f'{L0}/gate_pay', L0_CMR, write_tx('l0_plus1', [(v + 1, spk)]), False),
        ('same destination, 1 sat less', f'{L0}/gate_pay', L0_CMR, write_tx('l0_minus1', [(v - 1, spk)]), False),
        ('pay output plus a second output', f'{L0}/gate_pay', L0_CMR,
         write_tx('l0_extra', [(v, spk), (546, bytes.fromhex('5120') + b'\xee' * 32)]), False),
        ('pay output split in two', f'{L0}/gate_pay', L0_CMR, write_tx('l0_split', [(v // 2, spk), (v - v // 2, spk)]), False),
    ]
    return summarize('sec_replay_l0_other_tx', 0, 'level 0: the proof is bound to outputs_hash, so any change to the outputs '
                     '(amount, extra output, split) is refused', run_cases(cases))


def prune(simpl, w0, tx, tag):
    os.makedirs(WORK, exist_ok=True)
    r = subprocess.run([PRUNE, simpl, w0, tx, os.path.join(WORK, tag)], capture_output=True, text=True)
    err = (r.stderr.strip().splitlines() or [''])
    return r.returncode == 0, (r.stdout.strip().splitlines() or [''])[-1], [l for l in err if 'finalize_pruned' in l or 'panicked' in l]


def sec_prune_l2_policy_swap_slow():
    """The same swap one step earlier: the payroll-pinned verifier (the full text program) run on the Cashu
    proof's witness fails inside the program, so not even a pruned program exists. ~3 min (text parse)."""
    s2_C = json.load(open(f'{L2}/s2.session.json'))['C']
    ok, out, err = prune(f'{L2}/prog_{s2_C[:16]}.simpl', f'{L2}/s1.w0.json', f'{L2}/s1.cosigner_view.json', 'swap_prune')
    return result('sec_prune_l2_policy_swap_slow', 2, 'slow', 'the payroll-pinned verifier fails on the Cashu proof '
                  '(pinned-sibling check), before any pruning', not ok, accepted=ok, error=' '.join(err)[:300])


def sec_prune_l0_wrong_tx_slow():
    """The Bitcoin pruner runs the program against the transaction: on the redirect tx the outputs_hash binding
    fails (Execution(JetFailed)), so no pruned program is produced. ~3 min."""
    ok, out, err = prune(f'{L0}/gate.simpl', f'{L0}/gate.w0.json', f'{L0}/redirect.tx.json', 'l0_redirect_prune')
    return result('sec_prune_l0_wrong_tx_slow', 0, 'slow', 'btcprune refuses to prune the level-0 gate against a '
                  'redirected transaction', not ok, accepted=ok, error=' '.join(err)[:300])


TESTS = {f.__name__: f for f in (sec_replay_l2_session_mix, sec_replay_l2_policy_swap, sec_replay_l1_cross_app,
                                 sec_replay_l0_other_tx, sec_prune_l2_policy_swap_slow, sec_prune_l0_wrong_tx_slow)}
