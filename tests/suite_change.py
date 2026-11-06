"""Real payments with a change output: the level-1 change circuit (level1-universal/change) and the nested level-2
change circuit (level2-blind/nested/change). Picked up by run.py (suite_*.py).

  u1c_change_policy_vectors   witness vectors, level 1 change (positive and negative per constraint group)
  u2n_nested_change_vectors   witness vectors, nested level 2 change (~1M constraints: ~1 min per witness)
  l1c_change_spend            the proven 2-output spends in the SimplicityOS engine: accepted on their own tx, refused
                              on the same tx with the change redirected, the amounts changed, the outputs swapped, or
                              no change output; the two policies' verifiers differ only in C; no policy secret in view
  l2n_change_sign             nested blind co-signing of a 2-output spend (pay + change back to P2TR(Q)), end to end:
                              engine accepts, the aggregate BIP340 signature verifies on the real sighash; replay and
                              over-cap refused. Needs build/nc{1,2}.result.json (proves otherwise, under the lock)
"""
import json, os, subprocess, sys
from zkt.common import ROOT, DetRng, gateexec, result, write_tx, bip340verify, sha
from zkt import units, vectors, change_vectors as CV

units.LEVEL.update({'change_policy': 1, 'nested_change': 2})
vectors.ALL.update(CV.ALL)
L1C = os.path.join(CV.L1C, 'build')
L2NC = os.path.join(CV.L2NC, 'build')
SPENDS = ('cashu_melt_change', 'payroll_change')


def u1c_change_policy_vectors():
    return units.run_circuit('change_policy', 'u1c_change_policy_vectors')


def u2n_nested_change_vectors():
    return units.run_circuit('nested_change', 'u2n_nested_change_vectors')


def _scan(view, secrets):
    import __main__
    scan = getattr(__main__, 'scan', None)
    if scan is None:
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        from run import scan
    return scan(view, secrets)


def l1c_change_spend():
    """Each spend: its own tx accepted; four altered txs refused (same proof, same program)."""
    from gate_tx import outputs_hash
    rows, secrets_hits, progs = [], [], {}
    for sp in SPENDS:
        pr = json.load(open(f'{L1C}/{sp}.prune.json'))
        tx = json.load(open(f'{L1C}/{sp}.tx.json'))
        pol = json.load(open(f'{L1C}/{sp}.policy.json'))
        outs = [(v, bytes.fromhex(s)) for v, s in tx['outputs']]
        thief = bytes.fromhex('5120') + sha(b'thief')
        cases = [('own 2-output tx', f'{L1C}/{sp}.tx.json', True),
                 ('change redirected', write_tx(f'l1c_{sp}_thief', [outs[0], (outs[1][0], thief)]), False),
                 ('change amount -1 sat (to fee)', write_tx(f'l1c_{sp}_fee', [outs[0], (outs[1][0] - 1, outs[1][1])]), False),
                 ('pay +1 sat, change -1 sat', write_tx(f'l1c_{sp}_shift', [(outs[0][0] + 1, outs[0][1]), (outs[1][0] - 1, outs[1][1])]), False),
                 ('outputs swapped', write_tx(f'l1c_{sp}_swap', outs[::-1]), False),
                 ('no change output', write_tx(f'l1c_{sp}_single', outs[:1]), False)]
        for label, path, want in cases:
            v = gateexec(f'{L1C}/{sp}', pr['bitcoin_cmr'], path)
            rows.append({'spend': sp, 'case': label, 'accepted': v['accepted'], 'expected': want, 'error': v['error'],
                         'ms': v['ms'], 'cost_mwu': pr['cost_mwu'], 'pass': v['accepted'] == want})
        view = {'program': open(f'{L1C}/{sp}.prog', 'rb').read(), 'witness': open(f'{L1C}/{sp}.wit', 'rb').read()}
        secrets = {'policy_salt': pol['salt'], 'policy_allow_hi': pol['allow_hi'], 'policy_allow_lo': pol['allow_lo'],
                   'policy_home_hi': pol['home_hi'], 'policy_home_lo': pol['home_lo']}
        secrets_hits += _scan(view, secrets)
        progs[sp] = (open(f'{L1C}/prog_{pol["commitment_C"][:16]}.simpl').read().splitlines(), pr)
    (a, pa), (b, pb) = progs[SPENDS[0]], progs[SPENDS[1]]
    differ = [(x, y) for x, y in zip(a, b) if x != y]
    alike = len(a) == len(b) and len(differ) == 1 and 'const 0x' in differ[0][0]
    bad = [f"{r['spend']}: {r['case']}" for r in rows if not r['pass']]
    t = result('l1c_change_spend', 1, 'level', 'level 1 with change: 2-output spends (pay <= cap to the allowed key, change '
               'back home) accepted by the SimplicityOS engine; redirected change, shifted amounts, swapped outputs and a '
               'missing change output refused; the two policies\' verifiers differ only in C', not bad and alike and not secrets_hits,
               accepted=rows[0]['accepted'], ms=sum(r['ms'] for r in rows), error=', '.join(bad) or f'{len(rows) - 2} refusals as expected',
               cases=rows, verifiers_differ_only_in_C=alike, program_lines=[len(a), len(b)],
               cost_mwu=[pa['cost_mwu'], pb['cost_mwu']], cmr=[pa['bitcoin_cmr'], pb['bitcoin_cmr']])
    t['blindness'] = {'hits': secrets_hits, 'blind': not secrets_hits}
    return t


def _l2nc_session(name):
    if not os.path.exists(f'{L2NC}/{name}.result.json'):
        CV._load('l2nc_cosign', os.path.join(CV.L2NC, 'cosign.py')).main(name)
    return json.load(open(f'{L2NC}/{name}.result.json')), json.load(open(f'{L2NC}/{name}.session.json'))


def l2n_change_sign():
    from blind import bip341_sighash
    rows, hits, out = [], [], {}
    for name in ('nc1', 'nc2'):
        res, sess = _l2nc_session(name)
        outs = [(v, bytes.fromhex(s)) for v, s in sess['outputs']]
        coin_spk = bytes.fromhex('5120' + sess['Qx'])
        m_real = bip341_sighash(sess['coin_value'], coin_spk, outs)        # the real 2-output tx spending the coin
        saw = res['cosigner_saw']
        view = {'program': open(f'{L2NC}/{name}.prog', 'rb').read(), 'witness': open(f'{L2NC}/{name}.wit', 'rb').read(),
                'blind_view_tx': bytes.fromhex(json.load(open(f'{L2NC}/{name}.cosigner_view.json'))['tx']),
                **{k: bytes.fromhex(saw[k]) for k in ('R_S1', 'R_S2', 'c', 'Com', 's')}}
        sig = bytes.fromhex(res['signature'])
        secrets = {'message_m': m_real, "final_R'x": sig[:32], "final_s'": sig[32:], 'payment_key': outs[0][1][2:],
                   'alpha_star': sess['alpha_star'], 'beta': sess['beta'], 'rho': sess['rho'],
                   'captaind_partial_sA': sess['sA'].to_bytes(32, 'big')}
        h = _scan(view, secrets)
        hits += h
        row = {'session': name, 'spend': sess['app'], 'outputs': sess['outputs'], 'engine': res['engine'],
               'cost_mwu': res['program']['cost_mwu'], 'cmr': res['program']['bitcoin_cmr'],
               'two_outputs_change_to_coin': len(outs) == 2 and outs[1][1] == coin_spk and outs[0][0] + outs[1][0] == sess['coin_value'],
               'm_is_bip341_of_the_2_output_tx': m_real.hex() == sess['m'], 'signed': res['signed'],
               'libsecp256k1_verifies': bip340verify(sess['Qx'], m_real.hex(), res['signature']),
               'timing_s': {'witness': res.get('witness_s'), 'prove': res.get('prove_s')}, 'blind': not h}
        row['pass'] = (res['engine']['accepted'] and row['two_outputs_change_to_coin'] and row['m_is_bip341_of_the_2_output_tx']
                       and row['signed'] and row['libsecp256k1_verifies'] and not h)
        rows.append(row)
        out[name] = res
    v = gateexec(f'{L2NC}/nc1', out['nc1']['program']['bitcoin_cmr'], f'{L2NC}/nc2.cosigner_view.json')
    replay_refused = not v['accepted']
    r = subprocess.run(['node', 'build/nested_change_js/generate_witness.js', 'build/nested_change_js/nested_change.wasm',
                        'build/nc3.input.json', 'build/nc3.wtns'], capture_output=True, text=True, cwd=CV.L2NC)
    over_cap_no_witness = r.returncode != 0 and 'Assert Failed' in (r.stdout + r.stderr)
    ok = all(x['pass'] for x in rows) and replay_refused and over_cap_no_witness
    t = result('l2n_change_sign', 2, 'nested', 'nested blind co-signing of a real payment with change (pay <= cap to the '
               'allowed key, change back to the coin\'s own P2TR(Q), pay + change = the coin\'s value): the engine accepts, the '
               'aggregate BIP340 signature verifies on the 2-output tx (libsecp256k1); nc1\'s proof on nc2\'s view and an '
               'over-cap spend are refused', ok, accepted=rows[0]['engine']['accepted'], ms=sum(x['engine']['ms'] for x in rows),
               error='' if ok else 'see sessions', sessions=rows, replay_nc1_on_nc2={'accepted': v['accepted'], 'error': v['error']},
               over_cap_no_witness=over_cap_no_witness)
    t['blindness'] = {'hits': hits, 'blind': not hits}
    return t


TESTS = {f.__name__: f for f in (u1c_change_policy_vectors, u2n_nested_change_vectors, l1c_change_spend, l2n_change_sign)}
