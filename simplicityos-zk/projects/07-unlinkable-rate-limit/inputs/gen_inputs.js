// 07 sample vectors: rl_slots (S_*) and rl_chain (C_*). Uses the shared helpers in 04/tools.
const fs = require("fs");
const path = require("path");
const { init, vhLimbs, buildTree, privKey, str } = require("../../04-anonymous-guardians/tools/zkutil.js");
const out = (n, o) => fs.writeFileSync(path.join(__dirname, n + ".json"), str(o));

(async () => {
  const { H } = await init();
  const DU = 10, DN = 16, users = 50;
  const secrets = [...Array(users)].map((_, i) => BigInt("0x" + privKey("user" + i).toString("hex")) % (1n << 250n));
  const ut = buildTree(H, secrets.map((s) => H([s])), DU);
  const epoch = 20261105n, cap = 1_000_000n, N = 16n, capPerSlot = cap / N; // 62,500 sat per slot
  const vh = vhLimbs("pay merchant 50000 sat, epoch 20261105");
  const u = 13, s = secrets[u];

  // design S
  const S = (amount, slot, secret = s, idx = u) => ({ vh_hi: vh.vh_hi, vh_lo: vh.vh_lo, userRoot: ut.root, epoch,
    amount, capPerSlot, secret, slot, ...ut.path(idx) });
  out("S_accept_slot3_50k", S(50_000n, 3n));
  out("S_reject_over_slot_cap", S(70_000n, 3n));
  out("S_reject_slot_out_of_range", S(50_000n, 16n));
  out("S_reject_unregistered", S(50_000n, 3n, s + 7n));
  fs.writeFileSync(path.join(__dirname, "S_accept_slot3_50k.expected.json"),
    str({ nf: H([s, H([epoch, 3n])]), note: "a second proof with slot 3 in this epoch yields the same nf: co-signer refuses (store-level reject)" }));

  // design C: first spend 600k, then 300k (total 900k <= 1M), then 200k would exceed
  const salt1 = 111n, salt2 = 222n;
  const note1 = H([s, epoch, 600_000n, salt1]);
  const decoys = [...Array(30)].map((_, i) => H([BigInt(i) + 9000n]));
  const nt = buildTree(H, [...decoys.slice(0, 17), note1, ...decoys.slice(17)], DN); // note1 at index 17
  const zeroPath = { notePath: Array(DN).fill(0n), noteIdx: Array(DN).fill(0) };
  const up = ut.path(u);
  const C = (o) => ({ vh_hi: vh.vh_hi, vh_lo: vh.vh_lo, userRoot: ut.root, noteRoot: nt.root, epoch, cap,
    secret: s, userPath: up.pathElements, userIdx: up.pathIndices, newSalt: 333n, ...o });
  const p17 = nt.path(17);
  const later = { notePath: p17.pathElements, noteIdx: p17.pathIndices };
  out("C_accept_first_spend_600k", C({ amount: 600_000n, isFirst: 1, oldTotal: 0n, oldSalt: 0n, ...zeroPath }));
  out("C_accept_second_spend_300k", C({ amount: 300_000n, isFirst: 0, oldTotal: 600_000n, oldSalt: salt1, ...later }));
  out("C_reject_over_cap_500k", C({ amount: 500_000n, isFirst: 0, oldTotal: 600_000n, oldSalt: salt1, ...later }));
  out("C_reject_understated_total", C({ amount: 500_000n, isFirst: 0, oldTotal: 400_000n, oldSalt: salt1, ...later }));
  out("C_reject_reset_as_first", C({ amount: 500_000n, isFirst: 1, oldTotal: 600_000n, oldSalt: salt1, ...later }));
  console.log("07 vectors written");
})();
