"""Verify SP1's v6.0.0 Groth16 test proof (sp1-contracts test/SP1VerifierGroth16V6.sol) with the key
converted from v6.0.0/Groth16Verifier.sol the way convert.py converts v6.1.0's, full and folded."""
import hashlib, os, re, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import convert as K
from groth.core import bn254 as B, snarkjs
c = K.consts(os.path.join(HERE, 'sp1', 'v6.0.0', 'Groth16Verifier.sol'))
P = B.P
neg = lambda pre: K.g2(c[pre + '_X_0'], c[pre + '_X_1'], (-c[pre + '_Y_0']) % P, (-c[pre + '_Y_1']) % P)
ic = [K.g1(c['CONSTANT_X'], c['CONSTANT_Y'])] + [K.g1(c[f'PUB_{i}_X'], c[f'PUB_{i}_Y']) for i in range(5)]
full = K.vk_json(K.g1(c['ALPHA_X'], c['ALPHA_Y']), neg('BETA_NEG'), neg('GAMMA_NEG'), neg('DELTA_NEG'), ic)
t = open(os.path.join(HERE, 'sp1', 'SP1VerifierGroth16V6.t.sol')).read()
vkey = int(re.search(r'PROGRAM_VKEY =\s*bytes32\((0x\w+)\)', t).group(1), 16)
hexes = re.findall(r'hex"(\w+)"', t)
pv, pb = bytes.fromhex(hexes[0]), bytes.fromhex(hexes[1])
digest = int.from_bytes(hashlib.sha256(pv).digest(), 'big') & ((1 << 253) - 1)
words = [int.from_bytes(pb[4 + 32 * i: 36 + 32 * i], 'big') for i in range((len(pb) - 4) // 32)]
exit_code, vk_root, nonce, pr = words[0], words[1], words[2], words[3:11]
A = (pr[0], pr[1]); Bq = (B.Fp2(pr[3], pr[2]), B.Fp2(pr[5], pr[4])); C = (pr[6], pr[7])
print('selector', pb[:4].hex(), 'exit', exit_code, 'vkRoot', hex(vk_root), 'nonce', hex(nonce))
vk = snarkjs.groth16_key(full)
print('full key, 5 inputs: verifies =', B.groth16_verify(vk, (A, Bq, C), [vkey, digest, exit_code, vk_root, nonce]))
folded = dict(full, IC=K.fold(ic, {2: 0, 3: vk_root}), nPublic=3)
vkf = snarkjs.groth16_key(folded)
print('folded key, 3 inputs (vkey, digest, nonce): verifies =', B.groth16_verify(vkf, (A, Bq, C), [vkey, digest, nonce]))
print('  other program vkey: verifies =', B.groth16_verify(vkf, (A, Bq, C), [vkey ^ 1, digest, nonce]))
