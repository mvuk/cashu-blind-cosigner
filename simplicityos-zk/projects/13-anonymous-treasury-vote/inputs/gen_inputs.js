// 13 sample vectors: weighted_vote (K=8 slots, D=10). Uses the shared helpers in 04/tools.
const fs = require("fs");
const path = require("path");
const { init, vhLimbs, buildTree, privKey, str } = require("../../04-anonymous-guardians/tools/zkutil.js");
const out = (n, o) => fs.writeFileSync(path.join(__dirname, n + ".json"), str(o));
const K = 8, D = 10, N = 12;

(async () => {
  const { eddsa, F, H } = await init();
  const keys = [...Array(N)].map((_, i) => privKey("member" + i));
  const weights = [5n, 40n, 10n, 25n, 7n, 3n, 60n, 15n, 2n, 30n, 8n, 1n]; // total 206
  const pubs = keys.map((k) => eddsa.prv2pub(k).map((x) => F.toObject(x)));
  const tree = buildTree(H, pubs.map((p, i) => H([...p, weights[i]])), D);
  const proposal = 7n, threshold = 104n, salt = 98765n;  // > 50% of 206
  const vh = vhLimbs("treasury spend 2,000,000 sat -> grants multisig, proposal 7");
  const vhOther = vhLimbs("treasury spend 2,000,000 sat -> ATTACKER, proposal 7");
  const scope = (v) => H([v.vh_hi, v.vh_lo, proposal]);

  function inp(voters, { claimW = null, signVh = vh } = {}) {
    const msg = F.e(H([scope(signVh), tree.root]));
    const o = { vh_hi: vh.vh_hi, vh_lo: vh.vh_lo, root: tree.root, proposal, thresholdCommit: H([threshold, salt]),
      threshold, thresholdSalt: salt, en: [], w: [], Ax: [], Ay: [], R8x: [], R8y: [], S: [], pathElements: [], pathIndices: [] };
    for (let s = 0; s < K; s++) {
      const on = s < voters.length;
      const i = on ? voters[s] : 0;
      const sig = eddsa.signPoseidon(keys[i], msg);
      o.en.push(on ? 1 : 0);
      o.w.push(on ? (claimW && claimW[s] !== undefined ? claimW[s] : weights[i]) : 0n);
      o.Ax.push(pubs[i][0]); o.Ay.push(pubs[i][1]);
      o.R8x.push(F.toObject(sig.R8[0])); o.R8y.push(F.toObject(sig.R8[1])); o.S.push(sig.S);
      const p = tree.path(i); o.pathElements.push(p.pathElements); o.pathIndices.push(p.pathIndices);
    }
    return o;
  }
  out("V_accept_4_voters_133_of_206", inp([1, 3, 6, 10].sort((a, b) => a - b)));   // 40+25+60+... = 40+25+60+8 = 133
  out("V_reject_below_threshold", inp([0, 2, 3, 6].slice(0, 3)));                  // 5+10+25 = 40
  out("V_reject_inflated_weight", inp([0, 2, 3], { claimW: [5n, 10n, 99n] }));        // leaf mismatch
  out("V_reject_duplicate_voter", inp([6, 6]));                                       // 120 but same voter
  out("V_reject_signed_other_view", inp([1, 3, 6, 10], { signVh: vhOther }));
  console.log("13 vectors written; total weight", weights.reduce((a, b) => a + b));
})();
