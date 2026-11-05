"""Static cost bound of the Groth16 verifier the generator emits for a snarkjs key.
    python3 tools/cost.py vk.json [--depth D] [--unbound]   (prints cost and parts as JSON)"""
import json, sys, time, os
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'sg16'))
from groth.core import snarkjs
from groth.groth16 import Groth16
path = sys.argv[1]
depth = int(sys.argv[sys.argv.index('--depth') + 1]) if '--depth' in sys.argv else 0
vk = snarkjs.groth16_key(snarkjs.load(path))
t = time.time()
text, g, cost = Groth16.compile(vk, depth)
print(json.dumps({'vk': path, 'n': len(vk['ic']) - 1, 'depth': depth, 'cost_mwu': cost,
                  'text_bytes': len(text), 'secs': round(time.time() - t), 'parts': g.parts}, indent=1))
