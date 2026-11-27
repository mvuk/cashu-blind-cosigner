// Shared helpers for 04/07/13 sample vectors (circomlibjs 0.1.7). Read by gen_inputs.js in each project.
const path = require("path");
const crypto = require("crypto");
const clj = require(path.join(__dirname, "node_modules", "circomlibjs"));

async function init() {
  const poseidon = await clj.buildPoseidon();
  const eddsa = await clj.buildEddsa();
  const F = poseidon.F;
  const H = (xs) => F.toObject(poseidon(xs.map(BigInt)));
  return { poseidon, eddsa, F, H };
}

// vh as two 128-bit limbs from a label (stand-in for the RECUR logical-payment hash)
function vhLimbs(label) {
  const h = crypto.createHash("sha256").update(label).digest("hex");
  return { vh_hi: BigInt("0x" + h.slice(0, 32)), vh_lo: BigInt("0x" + h.slice(32)), hex: h };
}

// full binary Poseidon(2) tree of 2^D leaves (missing leaves = 0)
function buildTree(H, leaves, D) {
  const n = 1 << D;
  let level = Array.from({ length: n }, (_, i) => (i < leaves.length ? BigInt(leaves[i]) : 0n));
  const levels = [level];
  for (let d = 0; d < D; d++) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) next.push(H([level[i], level[i + 1]]));
    levels.push(next);
    level = next;
  }
  return {
    root: level[0],
    path(idx) {
      const el = [], ix = [];
      for (let d = 0; d < D; d++) {
        const sib = idx ^ 1;
        el.push(levels[d][sib]);
        ix.push(idx & 1);
        idx >>= 1;
      }
      return { pathElements: el, pathIndices: ix };
    },
  };
}

function privKey(tag) {
  return crypto.createHash("sha256").update("demo-key/" + tag).digest();
}

const str = (o) => JSON.stringify(o, (k, v) => (typeof v === "bigint" ? v.toString() : v), 1);

module.exports = { init, vhLimbs, buildTree, privKey, str };
