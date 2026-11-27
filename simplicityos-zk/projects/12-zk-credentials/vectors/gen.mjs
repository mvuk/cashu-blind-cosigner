// Demo vectors for 12 (circomlibjs 0.1.7 in third_party/).  node vectors/gen.mjs <outdir>
// Issuer key from a fixed seed; 3 revoked ids in a depth-20 SMT; holder: age 30, juris 7 (allowed), accredited.
import { buildEddsa, buildPoseidon, newMemEmptyTrie } from '../third_party/node_modules/circomlibjs/main.js';
import fs from 'fs';
const out = process.argv[2];
const eddsa = await buildEddsa(); const poseidon = await buildPoseidon(); const F = poseidon.F;
const P = (xs) => F.toObject(poseidon(xs)); const s = (x) => x.toString();
const prv = Buffer.from('12'.repeat(32), 'hex'); const A = eddsa.prv2pub(prv);
const Ax = F.toObject(A[0]), Ay = F.toObject(A[1]);
const LV = 20, today = 20397n, epoch = 2913n, scope = epoch;
const tree = await newMemEmptyTrie();
for (const id of [11n, 222n, 3333n]) await tree.insert(id, 1n);
const revRoot = F.toObject(tree.root);
function cred(credId, secret, birthDay, juris, acc, expiry) {
  const M = poseidon([credId, P([secret]), birthDay, juris, acc, expiry]);
  const sig = eddsa.signPoseidon(prv, M);
  return { credId, secret, birthDay, juris, acc, expiry, S: sig.S, R8x: F.toObject(sig.R8[0]), R8y: F.toObject(sig.R8[1]) };
}
async function input(c, over = {}) {
  const f = await tree.find(c.credId);
  const sib = f.siblings.map(x => F.toObject(x)); while (sib.length < LV) sib.push(0n);
  const tagE = P([Ax, Ay, revRoot, epoch]);
  const base = {
    vh: ['123456789', '987654321'], tagE, nullifier: P([c.secret, scope]), today, epoch, minAgeDays: 6575n,
    needAcc: 1n, allowMask: (1n << 7n) | (1n << 2n), scope,
    Ax, Ay, S: c.S, R8x: c.R8x, R8y: c.R8y, credId: c.credId, holderSecret: c.secret, birthDay: c.birthDay,
    juris: c.juris, accredited: c.acc, expiryDay: c.expiry, revRoot, siblings: sib,
    oldKey: f.isOld0 ? 0n : F.toObject(f.notFoundKey), oldValue: f.isOld0 ? 0n : F.toObject(f.notFoundValue),
    isOld0: f.isOld0 ? 1n : 0n };
  const o = { ...base, ...over };
  return JSON.parse(JSON.stringify(o, (k, v) => typeof v === 'bigint' ? s(v) : Array.isArray(v) ? v.map(x => typeof x === 'bigint' ? s(x) : x) : v));
}
const good = cred(4242n, 777n, today - 30n * 365n, 7n, 1n, today + 365n);
const vecs = {
  accept: await input(good),
  reject_minor: await input(cred(4243n, 778n, today - 16n * 365n, 7n, 1n, today + 365n)),      // age 16
  reject_jurisdiction: await input(cred(4244n, 779n, today - 30n * 365n, 5n, 1n, today + 365n)), // juris 5 not allowed
  reject_reused_nullifier_swap: await input(good, { nullifier: 1n }),                         // try a fresh nullifier
};
// revoked: a credential whose id IS in the tree (non-membership proof cannot be built)
const rv = cred(222n, 780n, today - 30n * 365n, 7n, 1n, today + 365n);
vecs.reject_revoked = await input(rv);
for (const [k, v] of Object.entries(vecs)) fs.writeFileSync(`${out}/${k}.json`, JSON.stringify(v, null, 1));
console.log('issuer Ax', s(Ax).slice(0, 12), '... revRoot', s(revRoot).slice(0, 12), '...');
