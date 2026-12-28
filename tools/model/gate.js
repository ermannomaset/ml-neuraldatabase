// A JavaScript model of the network (docs/BYTE-NEURONS.md, "Gate A"): the training rule of
// FORMAT.md 2.4 with the REAL keyed codes of FORMAT.md 1, 2.1, 2.3 and 4 (HMAC-SHA-256 keys,
// digests, rows, signs, sealed targets, fillers, scrub targets) at sizes up to the largest.
// Written before the C++ and independently of bands.js. Thresholds are given on the
// command line; the format uses 80.
//
//   node gate.js big    <rho> <seed> <far>        from zero at load 1/2; one cell; six cells; the largest incremental commit
//   node gate.js churn  <rho> <seed> <far>        8 rounds of overwriting every cell; then 32 commits at the cap
//   node gate.js small  <far>                     rho 1..4, 40 keys each: growth with fillers, load 1/2, the cap
//   node gate.js far    <rho> <seeds>             far thresholds 80, 96, 112, 128 at load 1/2 and at the cap
//   node gate.js limit  <rho> <seed> <far> <load> from zero at a load above the limit
'use strict';
const crypto = require('crypto');
const k = 32, OUT = 32;
const H = (key, ...p) => { const h = crypto.createHmac('sha256', key); for (const x of p) h.update(x); return h.digest(); };
const u32 = v => { const b = Buffer.alloc(4); b.writeUInt32LE(v >>> 0); return b; };
const u64 = v => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(v)); return b; };
const ascii = s => Buffer.from(s, 'ascii');
function cellKeys(master, e) { const K = {}; for (const l of ['addr', 'feat', 'tag', 'pad', 'scrub', 'fill']) K[l] = H(master, ascii('neuraldb-v1:' + l + ':'), u64(e)); return K; }
const B0 = Buffer.from([0]), B1 = Buffer.from([1]);

function seal(K, d, P) { const T = H(K.tag, d, P).subarray(0, 8), pad = H(K.pad, d, T), t = Buffer.alloc(32); for (let i = 0; i < 24; i++) t[i] = P[i] ^ pad[i]; T.copy(t, 24); return t; }
function opens(K, d, raw) { const T = raw.subarray(24, 32), pad = H(K.pad, d, T), P = Buffer.alloc(24); for (let i = 0; i < 24; i++) P[i] = raw[i] ^ pad[i]; return H(K.tag, d, P).subarray(0, 8).equals(T); }

// A pool of cells: digest, target, rows (bit 31 = negative input). Index = identity of the cell.
class Cells {
  constructor(K, rho, room) { this.K = K; this.rho = rho; this.n = 0; this.digest = Buffer.alloc(32 * room); this.target = Buffer.alloc(32 * room); this.fr = new Uint32Array(k * room); this.key = new Float64Array(room); }
  put(i, d, t) {
    d.copy(this.digest, 32 * i); t.copy(this.target, 32 * i);
    this.key[i] = d.readUIntBE(0, 6);
    const R = 1 << this.rho, E0 = H(this.K.feat, d, B0), E1 = H(this.K.feat, d, B1);
    for (let j = 0; j < k; j++) { const w = j < 16 ? E0.readUInt16LE(2 * j) : E1.readUInt16LE(2 * j - 32); this.fr[i * k + j] = ((j * R + (w & (R - 1))) | ((w >> 15) << 31)) >>> 0; }
    if (i >= this.n) this.n = i + 1;
  }
  live(i, serial, version) { const d = H(this.K.addr, B0, u32(serial)), P = H(this.K.addr, B1, u32(serial), u32(version)).subarray(0, 24); this.put(i, d, seal(this.K, d, P)); }
  filler(i, f) { const d = H(this.K.fill, B0, u32(f)), t = Buffer.from(H(this.K.fill, B1, u32(f))); if (opens(this.K, d, t)) t[31] ^= 1; this.put(i, d, t); }
  scrub(i) { const d = Buffer.from(this.digest.subarray(32 * i, 32 * i + 32)), t = Buffer.from(H(this.K.scrub, d)); if (opens(this.K, d, t)) t[31] ^= 1; t.copy(this.target, 32 * i); }
  order(list) { // ascending digest
    const a = Int32Array.from(list), key = this.key; a.sort((x, y) => key[x] - key[y] || Buffer.compare(this.digest.subarray(32 * x, 32 * x + 32), this.digest.subarray(32 * y, 32 * y + 32)));
    return a;
  }
}

// FORMAT.md 2.4. order: cell indices in digest order; fresh[c] = 0: already inside its bands.
function train(W, cells, order, fresh, far, maxExam) {
  const D = k << cells.rho, N = order.length, fr = cells.fr, target = cells.target;
  const rowStamp = new Uint32Array(D), cellStamp = new Uint32Array(N);
  for (let i = 0; i < N; i++) cellStamp[i] = fresh && !fresh[order[i]] ? 1 : 0;
  const s = new Int32Array(OUT), d = new Int32Array(OUT), off = new Int32Array(k), neg = new Uint8Array(k);
  let now = 1, exam = 0, updates = 0, top = 0;
  const t0 = Date.now();
  for (let epoch = 1; epoch <= 500; epoch++) {
    const before = updates;
    for (let i = 0; i < N; i++) {
      const c = order[i], f = c * k, tg = c * 32; now++;
      if (cellStamp[i]) { let newest = 0; for (let j = 0; j < k; j++) { const x = rowStamp[fr[f + j] & 0x7fffffff]; if (x > newest) newest = x; } if (newest <= cellStamp[i]) continue; }
      exam++;
      s.fill(0);
      for (let j = 0; j < k; j++) {
        const w = fr[f + j], o = (w & 0x7fffffff) * OUT; off[j] = o; neg[j] = w >>> 31;
        if (w >>> 31) for (let b = 0; b < OUT; b++) s[b] -= W[o + b]; else for (let b = 0; b < OUT; b++) s[b] += W[o + b];
      }
      let any = false, settled = true;
      for (let b = 0; b < OUT; b++) {
        const lo = 128 * target[tg + b] - 16384, S = s[b];
        if (S >= lo && S <= lo + 127) { d[b] = 0; continue; }
        const e = lo + 64 - S;
        const m = (e > far || e < -far) ? (3 * e + 32) >> 6 : (lo + 79 - S) >> 5;
        d[b] = m; any = true;
        const S2 = S + 32 * m; if (S2 < lo || S2 > lo + 127) settled = false;
      }
      if (any) {
        updates++;
        for (let j = 0; j < k; j++) {
          const o = off[j], g = neg[j] ? -1 : 1;
          for (let b = 0; b < OUT; b++) { const x = W[o + b] + g * d[b]; if (x > top) top = x; else if (-x > top) top = -x; W[o + b] = x; }
          rowStamp[(o / OUT) | 0] = now;
        }
        if (top > 32767) return { ok: false, why: 'saturated', epochs: epoch, exam: exam / N, top };
      }
      cellStamp[i] = settled ? now : 0;
    }
    if (updates === before) return { ok: true, epochs: epoch, exam: exam / N, updates, top, ms: Date.now() - t0 };
    if (maxExam && exam / N > maxExam) return { ok: false, why: 'stopped', epochs: epoch, exam: exam / N, top };
  }
  return { ok: false, why: 'no convergence', epochs: 500, exam: exam / N, top };
}
// FORMAT.md 2.2, separately written: every listed cell must return its target.
function wrong(W, cells, order) {
  let bad = 0;
  for (const c of order) for (let b = 0; b < OUT; b++) {
    let S = 0; for (let j = 0; j < k; j++) { const w = cells.fr[c * k + j], x = W[(w & 0x7fffffff) * OUT + b]; S += (w >>> 31) ? -x : x; }
    const v = Math.min(255, Math.max(0, Math.floor((S + 16384) / 128)));
    if (v !== cells.target[32 * c + b]) { bad++; break; }
  }
  return bad;
}
const pct = x => (100 * x / 32767).toFixed(1) + '%';
const say = (what, r, bad) => console.log(`${what}: ${r.ok ? 'stored' : 'FAIL ' + r.why}, ${r.epochs} passes, ${r.exam.toFixed(2)} examinations per cell, largest weight at any moment ${pct(r.top)}${bad === undefined ? '' : ', cells wrong on a separate read: ' + bad}${r.ms ? ', ' + (r.ms / 1000).toFixed(1) + ' s' : ''}`);
const master = seed => H(ascii('gate A'), u32(seed));
const range = (a, b) => { const r = new Int32Array(b - a); for (let i = a; i < b; i++) r[i - a] = i; return r; };
const mode = process.argv[2], arg = i => Number(process.argv[2 + i]);

if (mode === 'big') {
  const rho = arg(1), seed = arg(2), far = arg(3), D = k << rho, N = D / 2, G = D / 8, K = cellKeys(master(seed), 1);
  console.log(`rho ${rho} (${D} rows), seed ${seed}, far threshold ${far}`);
  const cells = new Cells(K, rho, N + G); for (let i = 0; i < N + G; i++) cells.live(i, i, 0);
  const W = new Int16Array(D * OUT), all = cells.order(range(0, N));
  const z = train(W, cells, all, null, far); say(`from zero, ${N} cells (load 0.5)`, z, z.ok ? wrong(W, cells, all) : undefined);
  if (!z.ok) process.exit(1);
  // the archive is full, so one or six cells are overwritten rather than added
  for (const m of [1, 6]) {
    const V = Int16Array.from(W), keep = Buffer.from(cells.target.subarray(0, 32 * m)), fresh = new Uint8Array(N + G);
    for (let i = 0; i < m; i++) { cells.live(i, i, 1); fresh[i] = 1; }
    say(`${m} cell${m > 1 ? 's' : ''} overwritten`, train(V, cells, all, fresh, far)); keep.copy(cells.target, 0);
  }
  const fresh = new Uint8Array(N + G); for (let i = 0; i < G; i++) { cells.scrub(i); fresh[i] = 1; fresh[N + i] = 1; }
  const cap = cells.order(range(0, N + G)), r = train(W, cells, cap, fresh, far);
  say(`incremental commit at the cap: ${G} cells removed, ${G} added, ${N + G} constraints (0.625 D)`, r, r.ok ? wrong(W, cells, cap) : undefined);
} else if (mode === 'churn') {
  const rho = arg(1), seed = arg(2), far = arg(3), D = k << rho, N = D / 2, K = cellKeys(master(seed), 1), step = N / 16;
  const cells = new Cells(K, rho, N + D / 8); for (let i = 0; i < N; i++) cells.live(i, i, 0);
  const W = new Int16Array(D * OUT), all = cells.order(range(0, N));
  say(`rho ${rho}, seed ${seed}, far ${far}: from zero`, train(W, cells, all, null, far));
  let worst = 0, topW = 0, exams = 0;
  for (let round = 1; round <= 8; round++) {
    let t = 0;
    for (let q = 0; q < 16; q++) { const fresh = new Uint8Array(N + D / 8); for (let i = q * step; i < (q + 1) * step; i++) { cells.live(i, i, round); fresh[i] = 1; } const r = train(W, cells, all, fresh, far); if (!r.ok) { say('overwriting', r); process.exit(1); } worst = Math.max(worst, r.epochs); topW = Math.max(topW, r.top); exams += r.exam; }
    let m = 0; for (let i = 0; i < W.length; i++) m = Math.max(m, Math.abs(W[i]));
    console.log(`  after ${round} overwrites per cell: largest weight ${pct(m)}`);
  }
  console.log(`  128 commits of 1/16 of the cells: at most ${worst} passes, ${(exams / 128).toFixed(1)} examinations per cell on average, largest weight at any moment ${pct(topW)}, cells wrong: ${wrong(W, cells, all)}`);
  // at the cap: D/8 cells leave and D/8 new ones arrive in every commit
  const room = new Cells(K, rho, N + D / 8); let serial = N, live = range(0, N); room.digest = cells.digest; room.target = cells.target; room.fr = cells.fr; room.key = cells.key;
  let free = range(N, N + D / 8); worst = 0; topW = 0; exams = 0;
  for (let c = 0; c < 32; c++) {
    const fresh = new Uint8Array(N + D / 8), out = live.slice((c * D / 8) % N, (c * D / 8) % N + D / 8);
    for (const i of out) { room.scrub(i); fresh[i] = 1; } for (const i of free) { room.live(i, serial++, 0); fresh[i] = 1; }
    const order = room.order(range(0, N + D / 8)), r = train(W, room, order, fresh, far); if (!r.ok) { say('at the cap', r); process.exit(1); }
    worst = Math.max(worst, r.epochs); topW = Math.max(topW, r.top); exams = Math.max(exams, r.exam);
    live.set(free, (c * D / 8) % N); free = out;
    if ([0, 1, 3, 7, 15].includes(c)) console.log(`  after ${c + 1} commits at the cap in a row (the archive rebuilds after 2): largest weight at any moment ${pct(topW)}, at most ${worst} passes`);
    if (c === 31) console.log(`  32 commits at the cap: at most ${worst} passes and ${exams.toFixed(1)} examinations per cell, largest weight at any moment ${pct(topW)}, cells wrong: ${wrong(W, room, order)}`);
  }
} else if (mode === 'small') {
  const far = arg(1);
  for (let rho = 1; rho <= 4; rho++) {
    const D = k << rho, N = D / 2, G = D / 8, F = D / 4; let fail = 0, p0 = 0, pg = 0, pc = 0, top = 0, bad = 0, grown = 0;
    for (let seed = 1; seed <= 40; seed++) {
      const K = cellKeys(master(1000 + seed), 1), cells = new Cells(K, rho, N + G + F); for (let i = 0; i < N + G; i++) cells.live(i, i, 0); for (let i = 0; i < F; i++) cells.filler(N + G + i, i);
      // growth from one cell, one more per commit, with the fillers of FORMAT.md 4
      let W = new Int16Array(D * OUT), known = new Uint8Array(N + G + F);
      for (let n = 1; n <= N; n++) {
        const list = [...range(0, n), ...range(N + G, N + G + Math.max(0, F - n))], order = cells.order(list), fresh = new Uint8Array(N + G + F); for (const c of list) fresh[c] = known[c] ? 0 : 1;
        const r = train(W, cells, order, fresh, far); grown++; if (!r.ok) { fail++; break; }
        known.fill(0); for (const c of list) known[c] = 1; pg = Math.max(pg, r.epochs); top = Math.max(top, r.top); if (n === N) bad += wrong(W, cells, order);
      }
      const all = cells.order(range(0, N)); W = new Int16Array(D * OUT); const z = train(W, cells, all, null, far); if (!z.ok) { fail++; continue; } p0 = Math.max(p0, z.epochs); top = Math.max(top, z.top); bad += wrong(W, cells, all);
      const fresh = new Uint8Array(N + G + F); for (let i = 0; i < G; i++) { cells.scrub(i); fresh[i] = 1; fresh[N + i] = 1; }
      const cap = cells.order(range(0, N + G)), r = train(W, cells, cap, fresh, far); if (!r.ok) { fail++; continue; } pc = Math.max(pc, r.epochs); top = Math.max(top, r.top); bad += wrong(W, cells, cap);
    }
    console.log(`${D} rows, 40 keys: ${grown} growth commits (at most ${pg} passes), load 0.5 from zero (${p0}), cap (${pc}); failures ${fail}, cells wrong ${bad}, largest weight at any moment ${pct(top)}`);
  }
} else if (mode === 'far') {
  const rho = arg(1), seeds = arg(2), D = k << rho, N = D / 2, G = D / 8;
  console.log(`rho ${rho} (${D} rows), mean of ${seeds} seeds: far | from zero, load 0.5: passes (max), examinations | at the cap, incremental: passes (max), examinations | one cell overwritten: examinations`);
  const sum = new Map((process.argv[5] || '80,96,112,128').split(',').map(Number).map(f => [f, { p: 0, pm: 0, e: 0, q: 0, qm: 0, c: 0, o: 0 }]));
  for (let seed = 1; seed <= seeds; seed++) for (const [far, a] of sum) {
    const K = cellKeys(master(seed), 1), cells = new Cells(K, rho, N + G); for (let i = 0; i < N + G; i++) cells.live(i, i, 0);
    const W = new Int16Array(D * OUT), all = cells.order(range(0, N)), z = train(W, cells, all, null, far); a.p += z.epochs; a.pm = Math.max(a.pm, z.epochs); a.e += z.exam;
    const V = Int16Array.from(W), keep = Buffer.from(cells.target.subarray(0, 32)), one = new Uint8Array(N + G); cells.live(0, 0, 1); one[0] = 1; a.o += train(V, cells, all, one, far).exam; keep.copy(cells.target, 0);
    const fresh = new Uint8Array(N + G); for (let i = 0; i < G; i++) { cells.scrub(i); fresh[i] = 1; fresh[N + i] = 1; }
    const r = train(W, cells, cells.order(range(0, N + G)), fresh, far); a.q += r.epochs; a.qm = Math.max(a.qm, r.epochs); a.c += r.exam;
  }
  for (const [far, a] of sum) console.log(`  ${String(far).padStart(3)} | ${(a.p / seeds).toFixed(1)} (${a.pm}), ${(a.e / seeds).toFixed(2)} | ${(a.q / seeds).toFixed(1)} (${a.qm}), ${(a.c / seeds).toFixed(2)} | ${(a.o / seeds).toFixed(2)}`);
} else if (mode === 'limit') {
  const rho = arg(1), seed = arg(2), far = arg(3), load = arg(4), D = k << rho, N = Math.round(load * D), K = cellKeys(master(seed), 1), cells = new Cells(K, rho, N);
  for (let i = 0; i < N; i++) cells.live(i, i, 0);
  const W = new Int16Array(D * OUT); say(`${D} rows, load ${load} (${N} cells) from zero`, train(W, cells, cells.order(range(0, N)), null, far));
}
