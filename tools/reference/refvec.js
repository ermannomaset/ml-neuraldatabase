// Independent model of the ML Database specification, FORMAT v2 (sections 1-8, 10), written from the text only.
// Usage: node refvec.js     checks the primitives of section 10, then prints one line per state of sequences A, B and C.
// As a module it exports its functions (used by write_refs.js); requiring it prints and runs nothing.
'use strict';
const crypto = require('crypto');

const OUT = 32, k = 32, BAND = 128, RHO_MAX = 15, MAX_EPOCHS = 500, W_MAX = 32767;
const H = (key, ...parts) => { const h = crypto.createHmac('sha256', key); for (const p of parts) h.update(p); return h.digest(); };
const u16 = v => { const b = Buffer.alloc(2); b.writeUInt16LE(v); return b; };
const u32 = v => { const b = Buffer.alloc(4); b.writeUInt32LE(v); return b; };
const u64 = v => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(v)); return b; };
const i64 = v => { const b = Buffer.alloc(8); b.writeBigInt64LE(BigInt(v)); return b; };
const ascii = s => Buffer.from(s, 'ascii');
const pad24 = b => { if (b.length > 24) throw new Error('payload too long'); const p = Buffer.alloc(24); b.copy(p); return p; };
const hex = b => Buffer.from(b).toString('hex');
const asc = (x, y) => Buffer.compare(x, y);

// ---- section 1: keys ----
const deriveMaster = (pass, salt, logN) => crypto.scryptSync(pass, salt, 32, { N: 2 ** logN, r: 8, p: 1, maxmem: 2 ** 30 });
function fileKeys(master) {
  const Kfile = H(master, ascii('neuraldb-v1:file'));
  return { Kfile, kcv: H(Kfile, ascii('neuraldb-v1:kcv')).subarray(0, 8), id: H(Kfile, ascii('neuraldb-v1:id')).subarray(0, 4) };
}
function cellKeys(master, epoch) {
  const K = {};
  for (const l of ['addr', 'feat', 'tag', 'pad', 'scrub', 'fill']) K[l] = H(master, ascii('neuraldb-v1:' + l + ':'), u64(epoch));
  return K;
}

// ---- section 2.1: input encoding ----
function rowsOf(K, d, rho) {
  const R = 2 ** rho, E = Buffer.concat([H(K.feat, d, Buffer.from([0])), H(K.feat, d, Buffer.from([1]))]);
  const row = [], neg = [];
  for (let j = 0; j < k; j++) { const w = E.readUInt16LE(2 * j); row.push(j * R + (w & (R - 1))); neg.push(w >> 15); }
  return { row, neg };
}
// ---- section 2.2: forward pass ----
function sums(W, c, s) {
  for (let i = 0; i < OUT; i++) s[i] = 0;
  for (let j = 0; j < k; j++) for (let i = 0; i < OUT; i++) { const w = W[c.row[j] * OUT + i]; s[i] += c.neg[j] ? -w : w; }
  return s;
}
function rawOf(s) {
  const raw = Buffer.alloc(OUT);
  for (let i = 0; i < OUT; i++) raw[i] = Math.min(255, Math.max(0, Math.floor((s[i] + 16384) / 128)));
  return raw;
}
const readRaw = (W, K, d, rho) => rawOf(sums(W, rowsOf(K, d, rho), new Int32Array(OUT)));
// ---- section 2.3: cell codec ----
const xor24 = (a, b) => { const o = Buffer.alloc(24); for (let i = 0; i < 24; i++) o[i] = a[i] ^ b[i]; return o; };
function seal(K, d, P) { const T = H(K.tag, d, P).subarray(0, 8); return Buffer.concat([xor24(P, H(K.pad, d, T)), T]); }
function open(K, d, raw) {              // the payload, or null when not valid
  const T = raw.subarray(24, 32), P = xor24(raw, H(K.pad, d, T));
  return H(K.tag, d, P).subarray(0, 8).equals(T) ? P : null;
}
// ---- section 2.4: training rule, the plain loop ----
const bandLo = t => BAND * t - 16384;
function delta(target, s) {
  const lo = bandLo(target);
  if (lo <= s && s <= lo + 127) return 0;
  const e = lo + 64 - s;
  if (Math.abs(e) > 80) return Math.floor((3 * e + k) / (2 * k));             // far step
  return Math.ceil((lo + (128 - k) / 2 - s) / k);                            // near step
}
function train(W, cons) {               // cons sorted by digest, with rows; returns the pass with 0 updates, or 0 = FAIL
  const s = new Int32Array(OUT), d = new Int32Array(OUT);
  for (let epoch = 1; epoch <= MAX_EPOCHS; epoch++) {
    let updates = 0;
    for (const c of cons) {
      sums(W, c, s);
      let any = false;
      for (let i = 0; i < OUT; i++) { d[i] = delta(c.target[i], s[i]); if (d[i] !== 0) any = true; }
      if (any) {
        updates += 1;
        for (let j = 0; j < k; j++) for (let i = 0; i < OUT; i++) {
          if (d[i] === 0) continue;
          const at = c.row[j] * OUT + i, x = W[at] + (c.neg[j] ? -d[i] : d[i]);
          if (x < -W_MAX || x > W_MAX) return 0;                              // FAIL(saturated)
          W[at] = x;
        }
      }
    }
    if (updates === 0) return epoch;
  }
  return 0;                                                                  // FAIL(no convergence)
}

// ---- section 4: addresses, scrub targets, fillers ----
const A = {
  root: () => Buffer.from([0x52]),
  entSlot: (i, c) => Buffer.concat([Buffer.from([0x45]), u32(i), u16(c)]),
  entHeader: id => Buffer.concat([Buffer.from([0x48]), id]),
  attrSlot: (id, j, c) => Buffer.concat([Buffer.from([0x41]), u16(id.length), id, u32(j), u16(c)]),
  fact: (id, attr) => Buffer.concat([Buffer.from([0x46]), u16(id.length), id, attr]),
  value: (id, attr, c) => Buffer.concat([Buffer.from([0x56]), u16(id.length), id, u16(attr.length), attr, u16(c)]),
};
function mustNotOpen(K, d, t) { t = Buffer.from(t); if (open(K, d, t)) t[31] ^= 1; return t; }
const filler = (K, i) => { const digest = H(K.fill, Buffer.from([0]), u32(i)); return { digest, target: mustNotOpen(K, digest, H(K.fill, Buffer.from([1]), u32(i))) }; };
const scrubCell = (K, digest) => ({ digest, target: mustNotOpen(K, digest, H(K.scrub, digest)) });

// ---- section 3: payloads ----
const recChunks = L => 1 + Math.ceil(Math.max(0, L - 22) / 24);
const valChunks = L => Math.ceil(Math.max(0, L - 16) / 24);
function recordCells(addrOf, s) {
  const out = [[addrOf(0), pad24(Buffer.concat([u16(s.length), s.subarray(0, 22)]))]];
  for (let c = 1; c < recChunks(s.length); c++) out.push([addrOf(c), pad24(s.subarray(22 + 24 * (c - 1), 22 + 24 * c))]);
  return out;
}
function factCells(id, attr, slot, v) {
  const head = (L, inline) => [A.fact(id, attr), pad24(Buffer.concat([u32(slot), Buffer.from([v.type, 0]), u16(L), inline]))];
  if (v.type === 1) return [head(8, i64(v.i))];
  if (v.type === 3) return [head(0, Buffer.alloc(0))];
  const out = [head(v.s.length, v.s.subarray(0, 16))];
  for (let c = 0; c < valChunks(v.s.length); c++) out.push([A.value(id, attr, c), pad24(v.s.subarray(16 + 24 * c, 40 + 24 * c))]);
  return out;
}
// ---- section 5: all cells [address, payload] of a directory given in slot order ----
function structureCells(dir, nScrubbed) {
  const cells = [];
  dir.forEach((e, i) => {
    cells.push(...recordCells(c => A.entSlot(i, c), e.id));
    cells.push([A.entHeader(e.id), pad24(Buffer.concat([u32(i), u32(e.attrs.length)]))]);
    e.attrs.forEach((a, j) => { cells.push(...recordCells(c => A.attrSlot(e.id, j, c), a.name)); cells.push(...factCells(e.id, a.name, j, a.value)); });
  });
  cells.push([A.root(), pad24(Buffer.concat([ascii('NDB1'), u32(dir.length), u64(cells.length + 1), u32(nScrubbed), u32(0)]))]);
  return cells;
}
const sealAll = (K, cells) => cells.map(([addr, payload]) => { const digest = H(K.addr, addr); return { digest, payload, target: seal(K, digest, payload) }; });
// Traversal of section 5 through the weights; returns the visited digests (hex -> raw) or throws.
function traverse(W, K, rho) {
  const seen = new Map();
  const get = addr => {
    const d = H(K.addr, addr), raw = readRaw(W, K, d, rho), P = open(K, d, raw);
    if (!P) throw new Error('traversal: a cell does not open: ' + hex(addr));
    if (seen.has(hex(d))) throw new Error('traversal: digest visited twice');
    seen.set(hex(d), hex(raw)); return P;
  };
  const zero = (b, what) => { if (b.some(x => x !== 0)) throw new Error('traversal: non-zero padding in ' + what); };
  const record = addrOf => {
    const p0 = get(addrOf(0)), L = p0.readUInt16LE(0), parts = [p0.subarray(2)];
    if (L < 1 || L > 255) throw new Error('traversal: name length');
    for (let c = 1; c < recChunks(L); c++) parts.push(get(addrOf(c)));
    const all = Buffer.concat(parts); zero(all.subarray(L), 'string record'); return Buffer.from(all.subarray(0, L));
  };
  const distinct = names => { if (new Set(names.map(hex)).size !== names.length) throw new Error('traversal: names not distinct'); };
  const root = get(A.root());
  if (root.toString('latin1', 0, 4) !== 'NDB1') throw new Error('traversal: ROOT magic');
  zero(root.subarray(20), 'ROOT');
  const n = root.readUInt32LE(4), ids = [];
  for (let i = 0; i < n; i++) {
    const id = record(c => A.entSlot(i, c)), h = get(A.entHeader(id)), names = []; ids.push(id);
    if (h.readUInt32LE(0) !== i) throw new Error('traversal: entity back-pointer');
    zero(h.subarray(8), 'ENTITY HEADER');
    for (let j = 0; j < h.readUInt32LE(4); j++) {
      const attr = record(c => A.attrSlot(id, j, c)), f = get(A.fact(id, attr)), type = f[4], L = f.readUInt16LE(6); names.push(attr);
      if (f.readUInt32LE(0) !== j) throw new Error('traversal: fact back-pointer');
      if (type < 1 || type > 3 || f[5] !== 0 || (type === 1 && L !== 8) || (type === 3 && L !== 0)) throw new Error('traversal: FACT HEADER');
      zero(f.subarray(8 + Math.min(L, 16)), 'inline value');
      if (type === 2) for (let c = 0; c < valChunks(L); c++) { const P = get(A.value(id, attr, c)); zero(P.subarray(Math.min(24, L - 16 - 24 * c)), 'VALUE chunk'); }
    }
    distinct(names);
  }
  distinct(ids);
  if (root.readBigUInt64LE(8) !== BigInt(seen.size)) throw new Error('traversal: n_cells');
  return seen;
}

// ---- section 8: file ----
function image(S) {
  const h = Buffer.alloc(128); h.write('NDBWGT02', 0, 'ascii');
  [128, k, S.rho, OUT, 16, BAND, S.logN, 8, 1, 0].forEach((v, i) => h.writeUInt32LE(v, 8 + 4 * i));     // offsets 8 .. 44
  h.writeBigUInt64LE(BigInt(S.generation), 48); S.salt.copy(h, 56); S.fk.kcv.copy(h, 88); h.writeBigUInt64LE(BigInt(S.epoch), 96);
  const D = k * 2 ** S.rho, wb = Buffer.alloc(D * 64);
  for (let i = 0; i < S.W.length; i++) wb.writeInt16LE(S.W[i], 2 * i);
  const mac = H(S.fk.Kfile, h, wb);
  return { file: Buffer.concat([h, wb, mac]), state: hex(mac.subarray(0, 8)) };
}

// ---- section 7: commit ----
class Reject extends Error {}
function prepare(K, rho, cons) {        // sorted ascending by digest, pairwise distinct, with rows
  const list = cons.map(c => ({ digest: c.digest, target: c.target, ...rowsOf(K, c.digest, rho) })).sort((x, y) => asc(x.digest, y.digest));
  for (let i = 1; i < list.length; i++) if (list[i].digest.equals(list[i - 1].digest)) throw new Reject('two constraints have the same digest');
  return list;
}
function verify(W, K, rho, live, scrub, fillers) {      // step 5, plus the band invariant of 2.4 and the payload of every live cell
  const s = new Int32Array(OUT);
  for (const c of [...live, ...scrub, ...fillers]) {
    sums(W, rowsOf(K, c.digest, rho), s);
    for (let i = 0; i < OUT; i++) if (s[i] < bandLo(c.target[i]) || s[i] > bandLo(c.target[i]) + 127) throw new Reject('a sum is outside its band');
    if (!rawOf(s).equals(c.target)) throw new Reject('a constraint does not read back');
  }
  for (const c of live) { const P = open(K, c.digest, readRaw(W, K, c.digest, rho)); if (!P || !P.equals(c.payload)) throw new Reject('a live cell does not open to its payload'); }
  for (const c of [...scrub, ...fillers]) if (open(K, c.digest, readRaw(W, K, c.digest, rho))) throw new Reject('a scrubbed cell or a filler opens');
  const seen = traverse(W, K, rho);
  if (seen.size !== live.length || live.some(c => seen.get(hex(c.digest)) !== hex(c.target))) throw new Reject('the traversal differs from the live set');
}
const makeFillers = (K, D, nLive) => Array.from({ length: Math.max(0, D / 4 - nLive) }, (_, i) => filler(K, i));
function rebuild(S, dir, rhoMin) {
  const epoch = S.generation + 1, K = cellKeys(S.master, epoch), dig = addr => H(K.addr, addr);
  const canon = dir.map(e => ({ id: e.id, attrs: e.attrs.slice().sort((x, y) => asc(dig(A.fact(e.id, x.name)), dig(A.fact(e.id, y.name)))) }))
                   .sort((x, y) => asc(dig(A.entHeader(x.id)), dig(A.entHeader(y.id))));                  // 6.1
  const live = sealAll(K, structureCells(canon, 0));
  if (live.length > Math.floor(k * 2 ** RHO_MAX / 2)) throw new Reject('capacity exhausted');
  let rho = 1; while (live.length > Math.floor(k * 2 ** rho / 2)) rho++;
  for (rho = Math.max(rho, rhoMin); ; rho++) {
    const D = k * 2 ** rho, fillers = makeFillers(K, D, live.length), W = new Int16Array(D * OUT);
    const passes = train(W, prepare(K, rho, [...live, ...fillers]));
    if (passes) { verify(W, K, rho, live, [], fillers); return { W, rho, epoch, K, dir: canon, live, nScrubbed: 0, info: { mode: 'from zero', scrubbed: 0, fillers: fillers.length, passes } }; }
    if (rho >= RHO_MAX) throw new Reject('training failed');
  }
}
// Steps 1-5 and 9. `dir` is the committed directory with the staged mutations applied. Returns the new session, or null = UNCHANGED.
function commit(S, dir, vacuum) {
  const done = r => ({ ...S, ...r, generation: S.generation + 1 });
  const K = S.K, D = k * 2 ** S.rho, unchanged = sealAll(K, structureCells(dir, S.nScrubbed));             // step 1
  const isNew = new Set(unchanged.map(c => hex(c.digest))), scrubD = S.live.filter(c => !isNew.has(hex(c.digest))).map(c => c.digest);
  const nLive = unchanged.length, s = S.nScrubbed + scrubD.length;
  if (!vacuum && scrubD.length === 0) {                                                                    // step 2
    const old = new Map(S.live.map(c => [hex(c.digest), hex(c.target)]));
    if (old.size === nLive && unchanged.every(c => old.get(hex(c.digest)) === hex(c.target))) return null;
  }
  const why = [];                                                                                          // step 3
  if (vacuum) why.push('requested');
  if (nLive > Math.floor(D / 2)) why.push('live > D/2');
  if (s > Math.floor(nLive / 2) + 64) why.push('s > live/2 + 64');
  if (nLive + scrubD.length + Math.max(0, D / 4 - nLive) > Math.floor(5 * D / 8)) why.push('constraints > 5D/8');
  if (s >= 2 ** 32) why.push('s >= 2^32');
  const res = r => { r.info.why = why.join(', '); return done(r); };
  if (why.length) return res(rebuild(S, dir, 1));
  const live = sealAll(K, structureCells(dir, s)), scrub = scrubD.map(d => scrubCell(K, d)), fillers = makeFillers(K, D, live.length);   // step 4
  const W = Int16Array.from(S.W), passes = train(W, prepare(K, S.rho, [...live, ...scrub, ...fillers]));
  if (!passes) { why.push('incremental training failed'); return res(rebuild(S, dir, S.rho)); }
  verify(W, K, S.rho, live, scrub, fillers);
  return res({ W, rho: S.rho, epoch: S.epoch, K, dir, live, nScrubbed: s, info: { mode: 'incremental', scrubbed: scrub.length, fillers: fillers.length, passes } });
}
function createArchive(pass, salt, logN) {
  const master = deriveMaster(pass, salt, logN), S = { master, fk: fileKeys(master), salt, logN, generation: 0 };
  return { ...S, ...rebuild(S, [], 1), generation: 1 };                       // generation 1, epoch 1, rho 1: ROOT + 15 fillers
}

// ---- section 6: mutations on the directory (arrays in slot order) ----
const B = s => Buffer.from(s, 'utf8');
const INT = i => ({ type: 1, i }), STR = s => ({ type: 2, s: B(s) }), NULL = { type: 3 };
const clone = dir => dir.map(e => ({ id: e.id, attrs: e.attrs.map(a => ({ name: a.name, value: a.value })) }));
const entIndex = (dir, id) => dir.findIndex(e => e.id.equals(B(id)));
const moveLast = (list, i) => { const last = list.pop(); if (i !== list.length) list[i] = last; };       // erase slot i; the last slot moves into it
const need = i => { if (i < 0) throw new Error('NOT_FOUND'); return i; };
function create(dir, id) { if (entIndex(dir, id) >= 0) throw new Error('EXISTS'); dir.push({ id: B(id), attrs: [] }); }
function set(dir, id, attr, v) {
  if (entIndex(dir, id) < 0) create(dir, id);
  const e = dir[entIndex(dir, id)], a = e.attrs.find(x => x.name.equals(B(attr)));
  if (a) a.value = v; else e.attrs.push({ name: B(attr), value: v });
}
function del(dir, id, attr) { const e = dir[need(entIndex(dir, id))]; moveLast(e.attrs, need(e.attrs.findIndex(x => x.name.equals(B(attr))))); }
function drop(dir, id) { moveLast(dir, need(entIndex(dir, id))); }

// ---- the three sequences ----
const PASS = B('correct horse battery staple'), SALT = Buffer.from(Array.from({ length: 32 }, (_, i) => i)), LOGN = 10;
const ETA = 'Et\u00e0', CITTA = 'Citt\u00e0';
const upTo = (n, f) => { for (let i = 1; i <= n; i++) f(i); };
const SEQ_A = [
  ['1', d => { set(d, 'Marco', ETA, INT(25)); set(d, 'Marco', CITTA, STR('Trieste')); set(d, 'Anna', ETA, INT(35)); set(d, 'Anna', 'note', STR('0123456789012345678901234567890123456789')); create(d, 'Vuoto'); }],
  ['2', d => del(d, 'Marco', ETA)],
  ['3', d => drop(d, 'Anna')],
  ['4', 'VACUUM'],
  ['5', d => upTo(20, i => set(d, 'e' + i, 'v', INT(i)))],
  ['6', d => { upTo(18, i => drop(d, 'e' + i)); upTo(23, i => set(d, 'f' + i, 'v', INT(i))); }],
  ['7', d => upTo(10, i => drop(d, 'f' + i))],
];
const LONG_ID = 'a name of more than twenty-two bytes', SIXTY = '0123456789'.repeat(6);
const SEQ_C = [
  ['C1', d => upTo(7, i => set(d, 'g' + i, 'v', INT(i)))],
  ['C2', d => upTo(7, i => drop(d, 'g' + i))],
  ['C3', d => { set(d, LONG_ID, 'long', STR(SIXTY)); set(d, LONG_ID, 'empty', STR('')); set(d, LONG_ID, 'none', NULL); set(d, LONG_ID, 'minus', INT(-1)); }],
  ['C4', d => { set(d, LONG_ID, 'long', STR('short')); set(d, LONG_ID, 'minus', INT(7)); }],
  ['C5', d => upTo(400, i => set(d, 'h' + i, 'v', INT(i)))],
  ['C6', d => set(d, 'h200', 'v', INT(-200))],
];
const SEQ_B = [['B1', d => set(d, 'Marco', ETA, INT(25))], ['B2', 'VACUUM']];
function* run(S, steps) {
  for (const [step, what] of steps) {
    const d = clone(S.dir); if (what !== 'VACUUM') what(d);
    const next = commit(S, d, what === 'VACUUM');
    if (!next) throw new Error('UNCHANGED');
    S = next; yield [step, S];
  }
}
function describe(step, S) {
  const im = image(S);
  return { step, generation: S.generation, epoch: S.epoch, rho: S.rho, cells: S.live.length, mode: S.info.mode, passes: S.info.passes, scrubbed: S.info.scrubbed,
           state_id: im.state, bytes: im.file.length, sha256: crypto.createHash('sha256').update(im.file).digest('hex'), fillers: S.info.fillers, n_scrubbed: S.nScrubbed, why: S.info.why || '' };
}

// ---- section 10: primitives ----
function primitives() {
  const master = Buffer.from(Array.from({ length: 32 }, (_, i) => 200 - i)), fk = fileKeys(master), K = cellKeys(master, 1);
  const d = H(K.addr, Buffer.from([0x78, 0x01])), P = Buffer.from(Array.from({ length: 24 }, (_, i) => i)), t = seal(K, d, P), c = rowsOf(K, d, 5);
  const vk = fileKeys(deriveMaster(PASS, SALT, LOGN)), back = open(K, d, t);
  return [
    ['kcv (passphrase)', hex(vk.kcv), '0427e711eb162ef0'],
    ['archive_id (passphrase)', hex(vk.id), '0c297aaa'],
    ['kcv', hex(fk.kcv), '78c44f00cc655b3b'],
    ['archive_id', hex(fk.id), '6507cd03'],
    ['digest', hex(d), '2bf271b82184932a12671cc5c54502e9a7ff48d856c55324e456f9b6b0e43ed6'],
    ['seal', hex(t), '3a647118e5c5cd3223bbf026aa4e1579deed4a1c104db88e46c4397b5ac6ae95'],
    ['open(seal)', back ? hex(back) : 'invalid', hex(P)],
    ['rows', c.row.join(', '), '7, 36, 69, 124, 156, 187, 212, 251, 285, 293, 320, 375, 385, 432, 471, 494, 529, 567, 584, 635, 645, 694, 727, 745, 772, 827, 845, 886, 927, 945, 982, 1006'],
    ['signs', c.neg.join(''), '01011000100011110011100100010010'],
    ['scrub', hex(H(K.scrub, d)), 'eeb074d2f298466d1806e2388c81a0cb42a4f804bb0f59c28f2613b685d9bc82'],
  ];
}

module.exports = { PASS, SALT, LOGN, SEQ_A, SEQ_B, SEQ_C, createArchive, run, image, describe, primitives, delta, train, commit, clone, set, del, drop, create, INT, STR, NULL };

if (require.main === module) {
  for (const [name, got, want] of primitives()) { const ok = got === want; console.log(`primitive ${name}: ${ok ? 'agrees' : 'DIFFERS, got ' + got + ', expected ' + want}`); if (!ok) process.exitCode = 1; }
  const show = (step, S) => { const r = describe(step, S); console.log(`${r.step}: generation ${r.generation}, epoch ${r.epoch}, rho ${r.rho}, ${r.cells} cells, ${r.mode}${r.why ? ' (' + r.why + ')' : ''}, ${r.passes} passes, ${r.scrubbed} scrubbed (ROOT.n_scrubbed ${r.n_scrubbed}), ${r.fillers} fillers, state ${r.state_id}, ${r.bytes} bytes, sha256 ${r.sha256}`); };
  const created = createArchive(PASS, SALT, LOGN);
  show('0', created);
  for (const [step, S] of run(created, SEQ_A)) show(step, S);
  for (const [step, S] of run(created, SEQ_B)) show(step, S);
  for (const [step, S] of run(created, SEQ_C)) show(step, S);
}
