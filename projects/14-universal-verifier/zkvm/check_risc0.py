"""Verify RISC Zero's test receipt (TestReceiptV5_0.sol) with the converted keys (full and folded),
using simple-groth16's reference verifier (groth/core/bn254.groth16_verify)."""
import hashlib, json, os, re, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'sg16'))
from groth.core import bn254 as B, snarkjs
sha = lambda b: hashlib.sha256(b).digest()
src = open(os.path.join(HERE, 'risc0', 'TestReceiptV5_0.sol')).read()
seal = bytes.fromhex(re.search(r'SEAL =\s*hex"(\w+)"', src).group(1))
journal = bytes.fromhex(re.search(r'JOURNAL = hex"(\w+)"', src).group(1))
image = bytes.fromhex(re.search(r'IMAGE_ID = hex"(\w+)"', src).group(1))
zero_state = bytes.fromhex('a3acc27117418996340b84e5a90f3ef4c49d22c79e44aad822ec9c313e1eb8e2')
out = sha(sha(b'risc0.Output') + sha(journal) + bytes(32) + (2 << 8).to_bytes(2, 'big'))
claim = sha(sha(b'risc0.ReceiptClaim') + bytes(32) + image + zero_state + out + bytes(4) + bytes(4) + (4 << 8).to_bytes(2, 'big'))
rev = int.from_bytes(claim[::-1], 'big')
c0, c1 = rev & (2**128 - 1), rev >> 128
w = [int.from_bytes(seal[4 + 32 * i: 36 + 32 * i], 'big') for i in range(8)]
A = (w[0], w[1]); Bp = (B.Fp2(w[3], w[2]), B.Fp2(w[5], w[4])); C = (w[6], w[7])
cid = open(os.path.join(HERE, 'risc0', 'ControlID.sol')).read()
root = bytes.fromhex(re.search(r'CONTROL_ROOT = hex"(\w+)"', cid).group(1))
bn_id = int(re.search(r'BN254_CONTROL_ID = hex"(\w+)"', cid).group(1), 16)
r = int.from_bytes(root[::-1], 'big'); a0, a1 = r & (2**128 - 1), r >> 128
print('selector', seal[:4].hex(), 'claim', claim.hex())
for name, inputs in (('vk_full', [a0, a1, c0, c1, bn_id]), ('vk_folded', [c0, c1])):
    vk = snarkjs.groth16_key(snarkjs.load(os.path.join(HERE, 'risc0', name + '.json')))
    print(name, len(inputs), 'inputs: verifies =', B.groth16_verify(vk, (A, Bp, C), inputs))
    if name == 'vk_folded':
        print(' tampered journal claim: verifies =', B.groth16_verify(vk, (A, Bp, C), [c0 ^ 1, c1]))

# snarkjs files of the receipt, for groth16_snarkjs.py (folded key: inputs c0, c1)
P = lambda x: str(x)
proof = {'pi_a': [P(A[0]), P(A[1]), '1'],
         'pi_b': [[P(Bp[0].c0), P(Bp[0].c1)], [P(Bp[1].c0), P(Bp[1].c1)], ['1', '0']],
         'pi_c': [P(C[0]), P(C[1]), '1'], 'protocol': 'groth16', 'curve': 'bn128'}
json.dump(proof, open(os.path.join(HERE, 'risc0', 'proof.json'), 'w'), indent=1)
json.dump([P(c0), P(c1)], open(os.path.join(HERE, 'risc0', 'public_folded.json'), 'w'))
print('wrote risc0/proof.json, risc0/public_folded.json')
