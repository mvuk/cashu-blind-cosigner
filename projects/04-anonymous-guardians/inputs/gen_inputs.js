// 04 sample vectors: anon_guardians (variant A, K=3, D=10) and guardian_single (variant B).
const fs = require("fs");
const path = require("path");
const { init, vhLimbs, buildTree, privKey, str } = require("../tools/zkutil.js");
const K = 3, D = 10, N = 20; // 20 guardians enrolled in a depth-10 tree
const out = (n, o) => fs.writeFileSync(path.join(__dirname, n + ".json"), str(o));

(async () => {
  const { eddsa, F, H } = await init();
  const keys = [...Array(N)].map((_, i) => privKey("guardian" + i));
  const pubs = keys.map((k) => eddsa.prv2pub(k).map((x) => F.toObject(x)));
  const tree = buildTree(H, pubs.map((p) => H(p)), D);
  const epoch = 42n;
  const vh = vhLimbs("cashu-reserve sweep: 500000 sat -> cold vault, epoch 42");
  const vhOther = vhLimbs("cashu-reserve sweep: 500000 sat -> ATTACKER, epoch 42");
  const scopeOf = (v) => H([v.vh_hi, v.vh_lo, epoch]);

  function proofInput(signers, signVh = vh, claimVh = vh, extraKey = null) {
    const msg = F.e(H([scopeOf(signVh), tree.root]));
    const inp = { vh_hi: claimVh.vh_hi, vh_lo: claimVh.vh_lo, root: tree.root, epoch,
      Ax: [], Ay: [], R8x: [], R8y: [], S: [], pathElements: [], pathIndices: [] };
    for (const i of signers) {
      const k = i === "outsider" ? extraKey : keys[i];
      const pub = eddsa.prv2pub(k).map((x) => F.toObject(x));
      const sig = eddsa.signPoseidon(k, msg);
      inp.Ax.push(pub[0]); inp.Ay.push(pub[1]);
      inp.R8x.push(F.toObject(sig.R8[0])); inp.R8y.push(F.toObject(sig.R8[1])); inp.S.push(sig.S);
      const p = tree.path(i === "outsider" ? 0 : i);
      inp.pathElements.push(p.pathElements); inp.pathIndices.push(p.pathIndices);
    }
    return inp;
  }
  // variant A
  out("A_accept_3_of_20", proofInput([2, 7, 15]));
  out("A_reject_duplicate_signer", proofInput([7, 7, 15]));
  out("A_reject_signed_other_view", proofInput([2, 7, 15], vhOther, vh));
  out("A_reject_outsider_key", proofInput([2, "outsider", 15].map((x, j) => x), vh, vh, privKey("outsider")));
  // the expected public nullifiers of the accept vector (for the co-signer store)
  const nfs = [2, 7, 15].map((i) => H([...pubs[i], scopeOf(vh)]));
  fs.writeFileSync(path.join(__dirname, "A_accept_3_of_20.expected.json"), str({ vh: vh.hex, root: tree.root, nf: nfs }));

  // variant B (Semaphore identity per guardian)
  const secrets = [...Array(N)].map((_, i) => BigInt("0x" + privKey("sem" + i).toString("hex")) % (1n << 250n));
  const t2 = buildTree(H, secrets.map((s) => H([s])), D);
  const single = (i, secret, claimRoot = t2.root) => ({ vh_hi: vh.vh_hi, vh_lo: vh.vh_lo, root: claimRoot, epoch,
    secret, ...t2.path(i) });
  out("B_accept_guardian7", single(7, secrets[7]));
  out("B_reject_wrong_secret", single(7, secrets[7] + 1n));
  out("B_reject_other_root", single(7, secrets[7], tree.root));
  console.log("04 vectors written; root A", tree.root.toString().slice(0, 12), "root B", t2.root.toString().slice(0, 12));
})();
