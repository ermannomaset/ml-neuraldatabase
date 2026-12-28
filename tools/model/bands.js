// The first model of the idea "byte neurons" (docs/BYTE-NEURONS.md): NOT the C++ program and not its format:
// random input codes (one row per block, random sign) and random targets stand in for the
// keyed ones. It answers one question: what does the training rule do if a neuron stores a
// number (the band its sum lies in) instead of one bit?
//
//   node bands.js grid   [variants] [loads] [rows]   training from zero
//   node bands.js size   [variants]                  passes against size, load 0.5
//   node bands.js update [variants] [times] [rows]   one more cell after training
//   node bands.js churn  [variants]                  repeated overwriting (8 neurons simulated)
//   node bands.js character [variants]               the storage character of RESULTS.md 2.3
//
// A variant is  weight bits / bits per neuron / band width [/ over-relaxation [/ far threshold]]
// (far threshold: default one band width).
//   8/1/0        the rule of format v1 (not in this repository): 256 one-bit neurons, int8 weights,
//                margins 8 and 32
//   16/8/128/1.5/96 what became the present rule, FORMAT.md 2.4: 32 neurons of 8 bits, int16 weights, bands of 128, range 32768,
//                over-relaxation 3/2 when the sum is more than 96 from the centre of its band
// Everything is deterministic (fixed seeds). Unless noted, every neuron of a cell is simulated,
// and after each successful training every cell is read back and must be exact.
'use strict';
const K = 32;
function rng(seed) { let x = (seed >>> 0) || 1; return () => { x ^= x << 13; x >>>= 0; x ^= x >>> 17; x ^= x << 5; x >>>= 0; return x; }; }
const seq = n => { const a = new Int32Array(n); for (let i = 0; i < n; i++) a[i] = i; return a; };
const pad = (x, n) => String(x).padStart(n), fx = (x, d) => Number(x).toFixed(d);

function makeCells(N, D, C, L, seed) {
  const r = rng(seed), R = D / K, row = new Int32Array(N * K), sgn = new Int8Array(N * K), sym = new Float64Array(N * C);
  for (let i = 0; i < N * K; i++) { row[i] = (i % K) * R + (r() % R); sgn[i] = (r() & 1) ? 1 : -1; }
  for (let i = 0; i < N * C; i++) sym[i] = L <= 4294967296 ? (r() % L) : Math.floor(r() / 4294967296 * L);
  return { N, D, C, L, row, sgn, sym };
}

// The band rule. For a cell and a neuron with sum S and target level t:
//   lo = t*q - range/2;  the band is lo .. lo+q-1;  centre = lo + q/2;  e = centre - S
//   S inside the band        -> nothing
//   |e| >  far               -> m = round(omega * e / K)          (may overshoot: over-relaxation)
//   |e| <= far ("near")      -> m = the one integer that puts S + K*m into the central K values
//   then W[row_j] += sign_j * m for all K rows of the cell; a weight beyond the limit fails.
// Cells are visited in a fixed order; a pass without any correction ends the training.
// A cell is skipped when none of its rows changed since it was last found (or put) inside all
// its bands, which gives the same result as visiting it.
function train(W, cs, v, o) {
  const { C, row, sgn, sym } = cs, order = o.order, n = order.length, q = v.q, half = v.range / 2, limit = v.limit;
  const s = new Float64Array(C), d = new Float64Array(C);
  const rowStamp = o.rowStamp || new Float64Array(cs.D), cellStamp = o.cellStamp || new Float64Array(cs.N).fill(-1);
  let clock = o.clock || 1, epochs = 0, cellUpd = 0, colUpd = 0, exam = 0;
  for (let epoch = 1; epoch <= (o.maxEpochs || 500); epoch++) {
    let upd = 0;
    for (let at = 0; at < n; at++) {
      const c = order[at], f = c * K, cst = cellStamp[c];
      let due = cst < 0;
      if (!due) for (let j = 0; j < K; j++) if (rowStamp[row[f + j]] > cst) { due = true; break; }
      if (!due) continue;
      clock++; exam++;
      s.fill(0);
      for (let j = 0; j < K; j++) { const off = row[f + j] * C, g = sgn[f + j]; for (let b = 0; b < C; b++) s[b] += g * W[off + b]; }
      let any = false, outside = false;
      if (v.binary) {
        for (let b = 0; b < C; b++) { const t = sym[c * C + b] ? 1 : -1, x = t * s[b]; if (x < v.mLow) { d[b] = t * Math.floor((v.mHigh - x + K - 1) / K); any = true; colUpd++; } else d[b] = 0; }
      } else {
        for (let b = 0; b < C; b++) {
          const lo = sym[c * C + b] * q - half, S = s[b];
          if (S < lo || S > lo + q - 1) {
            const e = lo + q / 2 - S; let m;
            if (v.omega > 1 && Math.abs(e) > v.far) {
              m = v.omega === 1.5 ? Math.floor((3 * e + K) / (2 * K)) : Math.round(v.omega * e / K);
              const S2 = S + K * m; if (S2 < lo || S2 > lo + q - 1) outside = true;
            } else m = Math.ceil((lo + (q - K) / 2 - S) / K);
            d[b] = m; any = true; colUpd++;
          } else d[b] = 0;
        }
      }
      if (any) {
        upd++;
        if (o.touched) o.touched[c] = 1;
        for (let j = 0; j < K; j++) {
          const r0 = row[f + j], off = r0 * C, g = sgn[f + j];
          for (let b = 0; b < C; b++) if (d[b] !== 0) { const x = W[off + b] + g * d[b]; if (x > limit || x < -limit) return { ok: false, why: 'saturated', epochs: epoch, clock }; W[off + b] = x; }
          rowStamp[r0] = clock;
        }
      }
      cellStamp[c] = outside ? -1 : clock;
    }
    cellUpd += upd; epochs = epoch;
    if (!upd) return { ok: true, epochs, cellUpd, colUpd, exam, clock, rowStamp, cellStamp };
  }
  return { ok: false, why: 'no convergence', epochs, clock };
}
function readSym(S, v) { if (v.binary) return S > 0 ? 1 : 0; const t = Math.floor((S + v.range / 2) / v.q); return t < 0 ? 0 : t >= v.L ? v.L - 1 : t; }
// share of cells that read exactly, and of single symbols; drop = leave out the first row
function readAll(W, cs, v, N, drop) {
  let okc = 0, oks = 0;
  for (let c = 0; c < N; c++) {
    let all = true;
    for (let b = 0; b < v.C; b++) { let S = 0; for (let j = drop ? 1 : 0; j < K; j++) S += cs.sgn[c * K + j] * W[cs.row[c * K + j] * v.C + b]; if (readSym(S, v) === cs.sym[c * v.C + b]) oks++; else all = false; }
    if (all) okc++;
  }
  return [100 * okc / N, 100 * oks / N / v.C];
}
function stats(W) { let max = 0, sq = 0; for (let i = 0; i < W.length; i++) { const a = Math.abs(W[i]); if (a > max) max = a; sq += W[i] * W[i]; } return { max, std: Math.sqrt(sq / W.length) }; }

function variant(name, neurons) {
  const [wb, b, q, omega, far] = name.split('/').map(Number);
  if (b === 1) return { name, wb, b, C: neurons || 256, L: 2, binary: true, mLow: 8, mHigh: 32, limit: 127, bytes: 256 };
  const L = Math.pow(2, b), full = Math.ceil(256 / b);
  return { name, wb, b, q, L, range: L * q, C: neurons || full, limit: Math.pow(2, wb - 1) - 1, omega: omega || 1, far: far || q, bytes: full * wb / 8 };
}
function one(v, D, load, seed, extra) {
  const N = Math.round(load * D), cs = makeCells(N + 8, D, v.C, v.L, seed), W = new Float64Array(D * v.C);
  const t0 = Date.now(), r = train(W, cs, v, Object.assign({ order: seq(N) }, extra || {}));
  if (r.ok && !(extra && extra.maxEpochs) && readAll(W, cs, v, N, false)[0] !== 100) throw new Error('a trained cell does not read back: ' + v.name);
  return { N, cs, W, r, ms: Date.now() - t0 };
}
const mode = process.argv[2], names = (process.argv[3] || '8/1/0,16/8/128/1.5/96').split(',');
if (mode === 'grid') {
  const D = Number(process.argv[5] || 8192), loads = (process.argv[4] || '0.25,0.375,0.5,0.625,0.75').split(',').map(Number);
  console.log(`Training from zero, ${D} rows. "visits" = how often a cell had to be examined; "row bytes" = visits x the bytes of one weight row, the memory read per input of a cell.`);
  console.log('variant       neurons   load  cells | result          passes  visits/cell  corrections/cell/neuron  largest |w|  % of limit | row bytes  weight bytes/cell');
  for (const name of names) for (const load of loads) {
    const v = variant(name), { N, W, r } = one(v, D, load, 777), st = stats(W);
    console.log(`${name.padEnd(13)} ${pad(v.C, 7)}  ${fx(load, 3)} ${pad(N, 6)} | ${(r.ok ? 'stored, exact' : 'FAIL ' + r.why).padEnd(15)} ${pad(r.epochs, 6)} ${pad(r.ok ? fx(r.exam / N, 1) : '-', 12)} ${pad(r.ok ? fx(r.colUpd / N / v.C, 2) : '-', 24)} ${pad(st.max, 12)} ${pad(fx(100 * st.max / v.limit, 0) + '%', 11)} | ${pad(r.ok ? fx(r.exam / N * v.bytes, 0) : '-', 9)} ${pad(fx(v.bytes / load, 0), 18)}`);
  }
} else if (mode === 'size') {
  console.log('Training from zero at load 0.5, against size. Seconds are this single-threaded script, for the ratio between variants only.');
  console.log('variant          rows   cells | passes  visits/cell  largest |w| % of limit  seconds');
  for (const name of names) for (const D of [2048, 8192, 32768, 131072]) {
    const v = variant(name), { N, W, r, ms } = one(v, D, 0.5, 4242), st = stats(W);
    console.log(`${name.padEnd(13)} ${pad(D, 7)} ${pad(N, 7)} | ${pad(r.ok ? r.epochs : 'FAIL', 6)} ${pad(r.ok ? fx(r.exam / N, 1) : '-', 12)} ${pad(fx(100 * st.max / v.limit, 0) + '%', 22)} ${pad(fx(ms / 1000, 1), 8)}`);
  }
} else if (mode === 'update') {
  const T = Number(process.argv[4] || 4), D = Number(process.argv[5] || 8192);
  console.log(`One more cell after training (${D} rows), mean of ${T} insertions: what a single change costs.`);
  console.log('variant        load | other cells corrected  passes  visits/cell (from zero)  row bytes (from zero) | rows changed');
  for (const name of names) for (const load of [0.25, 0.5]) {
    const v = variant(name), { N, cs, W, r } = one(v, D, load, 777);
    if (!r.ok) { console.log(`${name.padEnd(13)} ${fx(load, 2)} | FAIL`); continue; }
    let others = 0, eps = 0, rows = 0, ex = 0;
    for (let t = 0; t < T; t++) {
      const W2 = Float64Array.from(W), touched = new Uint8Array(cs.N), order = new Int32Array(N + 1);
      for (let i = 0; i < N; i++) order[i] = i; order[N] = N + t;
      const cellStamp = new Float64Array(cs.N).fill(1); cellStamp[N + t] = -1;        // the old cells are inside their bands
      const rr = train(W2, cs, v, { order, touched, cellStamp, rowStamp: new Float64Array(D), clock: 2 });
      if (!rr.ok) throw new Error('update failed');
      let cnt = 0; for (let i = 0; i < N; i++) cnt += touched[i];
      let ch = 0; for (let i = 0; i < D; i++) { for (let b = 0; b < v.C; b++) if (W2[i * v.C + b] !== W[i * v.C + b]) { ch++; break; } }
      others += cnt; eps += rr.epochs; rows += ch; ex += rr.exam;
    }
    console.log(`${name.padEnd(13)} ${fx(load, 2)} | ${pad(fx(others / T, 0) + ' = ' + fx(100 * others / T / N, 0) + '%', 21)} ${pad(fx(eps / T, 1), 7)} ${pad(fx(ex / T / N, 1) + ' (' + fx(r.exam / N, 1) + ')', 24)} ${pad(fx(ex / T / N * v.bytes, 0) + ' (' + fx(r.exam / N * v.bytes, 0) + ')', 22)} | ${fx(100 * rows / T / D, 0)}%`);
  }
} else if (mode === 'churn') {
  const D = 1024;
  console.log(`Overwriting (${D} rows, 8 neurons simulated): every update gives one random cell a new random value and retrains from the current weights.`);
  console.log('variant        load | largest |weight| as % of the limit after 0, 1, 2, 4, 8 overwrites per cell');
  for (const name of names) for (const load of [0.25, 0.5]) {
    const v = variant(name, 8), { N, cs, W, r } = one(v, D, load, 99);
    const g = rng(5), order = seq(N), marks = [0, 1, 2, 4, 8]; let line = `${name.padEnd(13)} ${fx(load, 2)} | ${pad(fx(100 * stats(W).max / v.limit, 0), 4)}`, dead = '';
    let rowStamp = r.rowStamp, cellStamp = r.cellStamp, clock = r.clock;
    for (let mi = 1; mi < marks.length && !dead; mi++) {
      for (let u = marks[mi - 1] * N; u < marks[mi] * N; u++) {
        const c = g() % N; for (let b = 0; b < cs.C; b++) cs.sym[c * cs.C + b] = g() % cs.L; cellStamp[c] = -1;
        const rr = train(W, cs, v, { order, rowStamp, cellStamp, clock });
        if (!rr.ok) { dead = ` FAIL (${rr.why}) after ${fx(u / N, 2)} overwrites per cell`; break; }
        clock = rr.clock;
      }
      if (!dead) line += ' ' + pad(fx(100 * stats(W).max / v.limit, 0), 4);
    }
    console.log(line + dead);
  }
} else if (mode === 'character') {
  const D = 8192;
  console.log(`Storage character (${D} rows). A cell is exact when every one of its neurons reads right.`);
  console.log('variant        load | T1 one pass only: cells exact  symbols right | T4 read from 31 of 32 rows: cells exact  symbols right | 1% of single weights set to zero: cells exact | T2 rows used by exactly one cell');
  for (const name of names) for (const load of [0.25, 0.5]) {
    const v = variant(name), N = Math.round(load * D);
    const a = one(v, D, load, 777, { maxEpochs: 1 }), t1 = readAll(a.W, a.cs, v, N, false);
    const f = one(v, D, load, 777), t4 = readAll(f.W, f.cs, v, N, true);
    const g = rng(31), W3 = Float64Array.from(f.W), kill = Math.round(0.01 * W3.length); for (let i = 0; i < kill; i++) W3[g() % W3.length] = 0;
    const les = readAll(W3, f.cs, v, N, false);
    const use = new Int32Array(D); for (let i = 0; i < N * K; i++) use[f.cs.row[i]]++; let single = 0; for (let i = 0; i < D; i++) if (use[i] === 1) single++;
    console.log(`${name.padEnd(13)} ${fx(load, 2)} | ${pad(fx(t1[0], 2) + '%', 29)} ${pad(fx(t1[1], 1) + '%', 14)} | ${pad(fx(t4[0], 1) + '%', 39)} ${pad(fx(t4[1], 1) + '%', 14)} | ${pad(fx(les[0], 1) + '%', 44)} | ${fx(100 * single / D, 2)}%`);
  }
}
