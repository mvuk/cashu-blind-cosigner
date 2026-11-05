"""Convert the RISC Zero and SP1 Groth16 verifying keys (from their Solidity verifiers) to snarkjs
verification_key.json, in full and with the inputs that are constants per zkVM version folded into IC0.

    python3 zkvm/convert.py            (run from projects/14-universal-verifier, with sg16/ beside it)

Writes zkvm/{risc0,sp1}/vk_full.json and vk_folded.json.
"""

import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'sg16'))
from groth.core import bn254 as B  # noqa: E402

P = B.P


def consts(path):
    out = {}
    for name, val in re.findall(r'uint256 constant (\w+) = (0x[0-9a-fA-F]+|\d+);', open(path).read()):
        out[name] = int(val, 0)
    return out


def g1(x, y):
    return [str(x), str(y), '1']


def g2(x0, x1, y0, y1):  # snarkjs: [[x.c0, x.c1], [y.c0, y.c1], [1, 0]]
    return [[str(x0), str(x1)], [str(y0), str(y1)], ['1', '0']]


def vk_json(alpha, beta, gamma, delta, ic):
    return {
        'protocol': 'groth16',
        'curve': 'bn128',
        'nPublic': len(ic) - 1,
        'vk_alpha_1': alpha,
        'vk_beta_2': beta,
        'vk_gamma_2': gamma,
        'vk_delta_2': delta,
        'IC': ic,
    }


def to_pt(j):
    return (int(j[0]), int(j[1]))


def fold(ic, fixed):
    """IC0' = IC0 + sum x_i IC_i over the inputs fixed[i] = x_i; the other IC_i stay, in order."""
    acc = to_pt(ic[0])
    for i, x in fixed.items():
        acc = B.g1_add(acc, B.g1_mul(to_pt(ic[i + 1]), x))
    rest = [ic[i + 1] for i in range(len(ic) - 1) if i not in fixed]
    return [g1(*acc)] + rest


def write(d, name, vk):
    with open(os.path.join(HERE, d, name), 'w') as f:
        json.dump(vk, f, indent=1)


def risc0():
    c = consts(os.path.join(HERE, 'risc0', 'RiscZeroGroth16Verifier.sol'))
    # snarkjs's Solidity template writes x1 = x.c1, x2 = x.c0
    alpha = g1(c['alphax'], c['alphay'])
    beta = g2(c['betax2'], c['betax1'], c['betay2'], c['betay1'])
    gamma = g2(c['gammax2'], c['gammax1'], c['gammay2'], c['gammay1'])
    delta = g2(c['deltax2'], c['deltax1'], c['deltay2'], c['deltay1'])
    ic = [g1(c[f'IC{i}x'], c[f'IC{i}y']) for i in range(6)]
    write('risc0', 'vk_full.json', vk_json(alpha, beta, gamma, delta, ic))
    cid = open(os.path.join(HERE, 'risc0', 'ControlID.sol')).read()
    root = bytes.fromhex(re.search(r'CONTROL_ROOT = hex"(\w+)"', cid).group(1))
    bn_id = int(re.search(r'BN254_CONTROL_ID = hex"(\w+)"', cid).group(1), 16)
    rev = int.from_bytes(root[::-1], 'big')  # reverseByteOrderUint256
    a0, a1 = rev & (2**128 - 1), rev >> 128  # splitDigest: (low 128 bits, high 128 bits)
    # inputs: a0, a1 (control root), c0, c1 (claim digest), bn254 control id; fold 0, 1, 4
    write('risc0', 'vk_folded.json', vk_json(alpha, beta, gamma, delta, fold(ic, {0: a0, 1: a1, 4: bn_id})))
    return gamma


def sp1():
    c = consts(os.path.join(HERE, 'sp1', 'Groth16Verifier.sol'))
    alpha = g1(c['ALPHA_X'], c['ALPHA_Y'])
    neg = lambda pre: g2(c[pre + '_X_0'], c[pre + '_X_1'], (-c[pre + '_Y_0']) % P, (-c[pre + '_Y_1']) % P)
    # gnark stores -beta, -gamma, -delta; X_0 is c0 (checked below against gamma = the G2 generator)
    beta, gamma, delta = neg('BETA_NEG'), neg('GAMMA_NEG'), neg('DELTA_NEG')
    ic = [g1(c['CONSTANT_X'], c['CONSTANT_Y'])] + [g1(c[f'PUB_{i}_X'], c[f'PUB_{i}_Y']) for i in range(5)]
    write('sp1', 'vk_full.json', vk_json(alpha, beta, gamma, delta, ic))
    # inputs: programVKey, publicValuesDigest, exitCode (0), vkRoot (fixed), nonce
    sol = open(os.path.join(HERE, 'sp1', 'SP1VerifierGroth16.sol')).read()
    m = re.search(r'function VK_ROOT\(\)[^{]*\{\s*return\s+(?:bytes32\()?(0x[0-9a-fA-F]+)', sol)
    if m is None:
        print('sp1: VK_ROOT not found; folding exitCode only')
        fixed = {2: 0}
    else:
        fixed = {2: 0, 3: int(m.group(1), 16)}
        print('sp1 vkRoot', m.group(1))
    write('sp1', 'vk_folded.json', vk_json(alpha, beta, gamma, delta, fold(ic, fixed)))
    return gamma


if __name__ == '__main__':
    g_r0, g_sp1 = risc0(), sp1()
    gen = B.G2_GEN
    print('risc0 gamma', g_r0[0])
    print('sp1   gamma', g_sp1[0])
    if gen is not None:
        print('G2 generator', gen[0])
