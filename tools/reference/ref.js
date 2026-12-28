'use strict';
// Literal implementation of "ML Database - normative specification (format v2)" (docs/FORMAT.md),
// written from the text alone. Section numbers in the comments refer to that text.
// Node.js, built-in modules only.
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

function assert(cond, msg) { if (!cond) throw new Error('ASSERT: ' + msg); }
class Corrupt extends Error {}
class Reject extends Error {}

// ---------------------------------------------------------------- Notation
function u8(x) { return Buffer.from([x]); }
function u16(x) { const b = Buffer.alloc(2); b.writeUInt16LE(x); return b; }
function u32(x) { const b = Buffer.alloc(4); b.writeUInt32LE(x); return b; }
function u64(x) { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(x)); return b; }
function i64(x) { const b = Buffer.alloc(8); b.writeBigInt64LE(BigInt(x)); return b; }
const cat = (...parts) => Buffer.concat(parts);
const ascii = (s) => Buffer.from(s, 'latin1');
const HMAC = (key, m) => crypto.createHmac('sha256', key).update(m).digest();
const ascending = (a, b) => Buffer.compare(a, b);            // memcmp, shorter prefix first
const floor = Math.floor, ceil = Math.ceil;                  // mathematical, also for negatives

// ---------------------------------------------------------------- 1. Keys
function deriveMaster(passphrase, salt, kdfLogN) {
  return crypto.scryptSync(passphrase, salt, 32,
    { N: 2 ** kdfLogN, r: 8, p: 1, maxmem: 512 * 1024 * 1024 });
}
function fileKeys(master) {
  const K_file = HMAC(master, ascii('neuraldb-v1:file'));
  return {
    K_file,
    kcv: HMAC(K_file, ascii('neuraldb-v1:kcv')).subarray(0, 8),
    archive_id: HMAC(K_file, ascii('neuraldb-v1:id')).subarray(0, 4),
  };
}
function cellKeys(master, epoch) {
  const keys = {};
  for (const label of ['addr', 'feat', 'tag', 'pad', 'scrub', 'fill']) {
    keys[label] = HMAC(master, cat(ascii('neuraldb-v1:' + label + ':'), u64(epoch)));
  }
  return keys;
}

// ---------------------------------------------------------------- 2. Network
const k = 32, OUT = 32, band = 128, W_MAX = 32767;
const rowsPerBlock = (rho) => 2 ** rho;                      // R
const inputUnits = (rho) => k * rowsPerBlock(rho);           // D
const zeroWeights = (rho) => new Int32Array(inputUnits(rho) * OUT);   // W[row][i] = W[row*OUT+i]

// 2.1 Input encoding
function encode(keys, d, rho) {
  const R = rowsPerBlock(rho);
  const E = cat(HMAC(keys.feat, cat(d, u8(0x00))), HMAC(keys.feat, cat(d, u8(0x01))));
  const row = [], neg = [];
  for (let j = 0; j < k; j++) {
    const w = E.readUInt16LE(2 * j);
    row.push(j * R + (w & (R - 1)));
    neg.push(w >> 15);
  }
  return { row, neg };
}

// 2.2 Forward pass
function sums(W, x) {
  const s = new Array(OUT).fill(0);
  for (let i = 0; i < OUT; i++) {
    for (let j = 0; j < k; j++) {
      const w = W[x.row[j] * OUT + i];
      s[i] += x.neg[j] ? -w : +w;
    }
  }
  return s;
}
function forward(W, x) {
  const s = sums(W, x);
  const raw = Buffer.alloc(OUT);
  for (let i = 0; i < OUT; i++) raw[i] = Math.min(255, Math.max(0, floor((s[i] + 16384) / 128)));
  return raw;
}

// 2.3 Cell codec
function xor(a, b) { const r = Buffer.alloc(a.length); for (let i = 0; i < a.length; i++) r[i] = a[i] ^ b[i]; return r; }
function seal(keys, d, P) {
  assert(P.length === 24, 'payload length');
  const T = HMAC(keys.tag, cat(d, P)).subarray(0, 8);
  const C = xor(P, HMAC(keys.pad, cat(d, T)).subarray(0, 24));
  return cat(C, T);
}
function open(keys, d, raw) {                                // payload, or null when invalid
  const C = raw.subarray(0, 24), T = raw.subarray(24, 32);
  const P = xor(C, HMAC(keys.pad, cat(d, T)).subarray(0, 24));
  return HMAC(keys.tag, cat(d, P)).subarray(0, 8).equals(T) ? P : null;
}

// 2.4 Training rule: the plain loop, every constraint examined in every epoch
function train(keys, rho, W, constraints) {                  // modifies W
  const xs = constraints.map((c) => encode(keys, c.digest, rho));
  for (let epoch = 1; epoch <= 500; epoch++) {
    let updates = 0;
    for (let n = 0; n < constraints.length; n++) {
      const target = constraints[n].target, x = xs[n];
      const s = sums(W, x);
      const d = new Array(OUT);
      let any = false;
      for (let i = 0; i < OUT; i++) {
        const lo = 128 * target[i] - 16384;
        if (lo <= s[i] && s[i] <= lo + 127) {
          d[i] = 0;
        } else {
          const e = lo + 64 - s[i];
          if (Math.abs(e) > 80) d[i] = floor((3 * e + k) / (2 * k));
          else d[i] = ceil((lo + (128 - k) / 2 - s[i]) / k);
        }
        if (d[i] !== 0) any = true;
      }
      if (any) {
        updates += 1;
        for (let j = 0; j < k; j++) {
          for (let i = 0; i < OUT; i++) {
            if (d[i] === 0) continue;
            const v = W[x.row[j] * OUT + i] + (x.neg[j] ? -d[i] : +d[i]);
            if (v < -W_MAX || v > W_MAX) return { ok: false, why: 'saturated', epoch };
            W[x.row[j] * OUT + i] = v;
          }
        }
      }
    }
    if (updates === 0) return { ok: true, passes: epoch };
  }
  return { ok: false, why: 'no convergence', epoch: 500 };
}

// ---------------------------------------------------------------- 3. Cells: payload layouts
const T_INT = 1, T_STR = 2, T_NULL = 3;
const INT = (n) => ({ type: T_INT, n: BigInt(n) });
const STR = (s) => ({ type: T_STR, s: Buffer.isBuffer(s) ? s : Buffer.from(s, 'utf8') });
const rc = (name) => 1 + ceil(Math.max(0, name.length - 22) / 24);           // string record chunks
const vcOfLen = (L) => ceil(Math.max(0, L - 16) / 24);
const vc = (v) => (v.type === T_STR ? vcOfLen(v.s.length) : 0);              // VALUE chunks
function sameValue(a, b) {
  if (a.type !== b.type) return false;
  if (a.type === T_INT) return a.n === b.n;
  if (a.type === T_STR) return a.s.equals(b.s);
  return true;
}
function padTo(buf, len) { assert(buf.length <= len, 'pad'); return cat(buf, Buffer.alloc(len - buf.length)); }
const isZero = (buf) => buf.every((b) => b === 0);

const rootPayload = (n, nCells, nScrubbed) => cat(ascii('NDB1'), u32(n), u64(nCells), u32(nScrubbed), u32(0));
function parseRoot(P) {
  if (!P.subarray(0, 4).equals(ascii('NDB1')) || !isZero(P.subarray(20, 24))) throw new Corrupt('ROOT malformed');
  return { n: P.readUInt32LE(4), nCells: Number(P.readBigUInt64LE(8)), nScrubbed: P.readUInt32LE(16) };
}
const headerPayload = (slot, m) => cat(u32(slot), u32(m), Buffer.alloc(16));
function parseHeader(P) {
  if (!isZero(P.subarray(8))) throw new Corrupt('ENTITY HEADER malformed');
  return { slot: P.readUInt32LE(0), m: P.readUInt32LE(4) };
}
function factPayload(slot, v) {
  let L, inline;
  if (v.type === T_INT) { L = 8; inline = padTo(i64(v.n), 16); }
  else if (v.type === T_STR) { L = v.s.length; inline = padTo(v.s.subarray(0, Math.min(L, 16)), 16); }
  else { L = 0; inline = Buffer.alloc(16); }
  return cat(u32(slot), u8(v.type), u8(0), u16(L), inline);
}
function parseFact(P) {
  const f = { slot: P.readUInt32LE(0), type: P[4], L: P.readUInt16LE(6), inline: Buffer.from(P.subarray(8, 24)) };
  let good = P[5] === 0;
  if (f.type === T_INT) good = good && f.L === 8 && isZero(f.inline.subarray(8));
  else if (f.type === T_STR) good = good && isZero(f.inline.subarray(Math.min(f.L, 16)));
  else if (f.type === T_NULL) good = good && f.L === 0 && isZero(f.inline);
  else good = false;
  if (!good) throw new Corrupt('FACT HEADER malformed');
  return f;
}
function stringChunk(name, c) {
  if (c === 0) return cat(u16(name.length), padTo(name.subarray(0, Math.min(name.length, 22)), 22));
  const a = 22 + 24 * (c - 1);
  return padTo(name.subarray(a, a + 24), 24);
}
const valueChunk = (s, c) => padTo(s.subarray(16 + 24 * c, 16 + 24 * c + 24), 24);

// ---------------------------------------------------------------- 4. Addresses and digests
const A_ROOT = u8(0x52);
const A_entitySlot = (i, c) => cat(u8(0x45), u32(i), u16(c));
const A_entityHeader = (id) => cat(u8(0x48), id);
const A_attrSlot = (id, j, c) => cat(u8(0x41), u16(id.length), id, u32(j), u16(c));
const A_fact = (id, attr) => cat(u8(0x46), u16(id.length), id, attr);
const A_value = (id, attr, c) => cat(u8(0x56), u16(id.length), id, u16(attr.length), attr, u16(c));
const digestOf = (keys, address) => HMAC(keys.addr, address);

function isUtf8(buf) { try { new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(buf); return true; } catch { return false; } }
function nameOk(buf) {                                       // domain limits of id and attr
  if (buf.length < 1 || buf.length > 255 || !isUtf8(buf)) return false;
  for (const ch of buf.toString('utf8')) {
    const cp = ch.codePointAt(0);
    if (cp < 0x20 || (cp >= 0x7f && cp <= 0x9f)) return false;
  }
  return true;
}
function flipIfValid(keys, d, target) {
  const t = Buffer.from(target);
  if (open(keys, d, t) !== null) t[31] ^= 1;                 // bit 0 = least significant bit
  return t;
}
function filler(keys, i) {
  const digest = HMAC(keys.fill, cat(u8(0x00), u32(i)));
  return { digest, target: flipIfValid(keys, digest, HMAC(keys.fill, cat(u8(0x01), u32(i)))) };
}
function fillers(keys, rho, nCells) {
  const F = inputUnits(rho) / 4;
  const list = [];
  for (let i = 0; i < Math.max(0, F - nCells); i++) list.push(filler(keys, i));
  return list;
}
const scrubTarget = (keys, d) => flipIfValid(keys, d, HMAC(keys.scrub, d));   // 7 step 4

// ---------------------------------------------------------------- 5. Structure
// A "reader" maps an address to a payload, or to null when the cell does not open.
const weightReader = (model) => (address) => {
  const d = digestOf(model.keys, address);
  return open(model.keys, d, forward(model.W, encode(model.keys, d, model.rho)));
};
function readStringRecord(read, addrOfChunk, visit) {        // MUST be valid and well formed
  const get = (c) => {
    const P = read(addrOfChunk(c));
    if (P === null) throw new Corrupt('string record chunk does not open');
    if (visit) visit(addrOfChunk(c), P);
    return P;
  };
  const P0 = get(0), L = P0.readUInt16LE(0);
  if (L < 1 || L > 255) throw new Corrupt('string record length');
  const parts = [P0.subarray(2)];
  const count = 1 + ceil(Math.max(0, L - 22) / 24);
  for (let c = 1; c < count; c++) parts.push(get(c));
  const all = cat(...parts);
  if (!isZero(all.subarray(L))) throw new Corrupt('string record padding');
  const name = Buffer.from(all.subarray(0, L));
  if (!nameOk(name)) throw new Corrupt('name outside its domain');
  return name;
}
function readValue(read, id, attr, f, visit) {               // VALUE chunks MUST be valid
  if (f.type === T_INT) return { type: T_INT, n: f.inline.readBigInt64LE(0) };
  if (f.type === T_NULL) return { type: T_NULL };
  const parts = [f.inline];
  for (let c = 0; c < vcOfLen(f.L); c++) {
    const P = read(A_value(id, attr, c));
    if (P === null) throw new Corrupt('VALUE chunk does not open');
    if (visit) visit(A_value(id, attr, c), P);
    parts.push(P);
  }
  const all = cat(...parts);
  if (!isZero(all.subarray(f.L))) throw new Corrupt('VALUE padding');
  const s = Buffer.from(all.subarray(0, f.L));
  if (!isUtf8(s)) throw new Corrupt('string value is not UTF-8');
  return { type: T_STR, s };
}
// Full traversal. checkCount is false only for "committed state plus staged mutations", whose
// ROOT is recomputed later (7 steps 1 and 4).
function traverse(read, keys, checkCount) {
  const cells = [], seen = new Set();
  const visit = (address, payload) => {
    const digest = digestOf(keys, address), h = digest.toString('hex');
    if (seen.has(h)) throw new Corrupt('two live cells with the same digest');
    seen.add(h);
    cells.push({ address, payload: Buffer.from(payload), digest });
  };
  const must = (address, what) => {
    const P = read(address);
    if (P === null) throw new Corrupt(what + ' does not open');
    visit(address, P);
    return P;
  };
  const root = parseRoot(must(A_ROOT, 'ROOT'));
  const entities = [], ids = new Set();
  for (let i = 0; i < root.n; i++) {
    const id = readStringRecord(read, (c) => A_entitySlot(i, c), visit);
    if (ids.has(id.toString('hex'))) throw new Corrupt('repeated id');
    ids.add(id.toString('hex'));
    const h = parseHeader(must(A_entityHeader(id), 'ENTITY HEADER'));
    if (h.slot !== i) throw new Corrupt('entity back-pointer');
    const facts = [], names = new Set();
    for (let j = 0; j < h.m; j++) {
      const attr = readStringRecord(read, (c) => A_attrSlot(id, j, c), visit);
      if (names.has(attr.toString('hex'))) throw new Corrupt('repeated attribute');
      names.add(attr.toString('hex'));
      const f = parseFact(must(A_fact(id, attr), 'FACT HEADER'));
      if (f.slot !== j) throw new Corrupt('fact back-pointer');
      facts.push({ attr, value: readValue(read, id, attr, f, visit) });
    }
    entities.push({ id, facts });
  }
  if (checkCount && root.nCells !== cells.length) throw new Corrupt('ROOT.n_cells');
  return { root, entities, cells };
}
// 5.1 Existence tests
function entityExists(read, id) {
  const P = read(A_entityHeader(id));
  if (P === null) return null;
  const h = parseHeader(P);
  const root = parseRoot(read(A_ROOT));
  if (h.slot >= root.n) return null;
  if (!readStringRecord(read, (c) => A_entitySlot(h.slot, c)).equals(id)) return null;
  return h;                                                  // { slot, m }
}
function factLookup(read, id, attr) {
  const ent = entityExists(read, id);
  assert(ent, 'fact_lookup requires entity_exists');
  const absent = () => {                                     // section 9: read the directory first
    for (let j = 0; j < ent.m; j++) {
      if (readStringRecord(read, (c) => A_attrSlot(id, j, c)).equals(attr)) throw new Corrupt('listed attribute does not open');
    }
    return null;
  };
  const P = read(A_fact(id, attr));
  if (P === null) return absent();
  const f = parseFact(P);
  if (f.slot >= ent.m) return absent();
  if (!readStringRecord(read, (c) => A_attrSlot(id, f.slot, c)).equals(attr)) return absent();
  return { slot: f.slot, value: readValue(read, id, attr, f) };
}

// ---------------------------------------------------------------- 6. Mutations
const STAGING_LIMIT = 2097152;
class Transaction {
  constructor(model) {
    this.model = model;
    this.staged = new Map();                                 // hex address -> { address, payload | null }
    const base = weightReader(model);
    this.read = (address) => {
      const s = this.staged.get(address.toString('hex'));
      return s ? s.payload : base(address);
    };
  }
  root() { return parseRoot(this.read(A_ROOT)); }
  apply(ops, w) {                                            // staging limit, then stage
    assert(ops.length === w, 'w of the table (' + w + ') = writes and erasures listed (' + ops.length + ')');
    if (this.staged.size + w > STAGING_LIMIT) throw new Reject('staging limit');
    for (const [address, payload] of ops) this.staged.set(address.toString('hex'), { address, payload });
  }
  writeName(ops, addrOfChunk, name) { for (let c = 0; c < rc(name); c++) ops.push([addrOfChunk(c), stringChunk(name, c)]); }
  eraseName(ops, addrOfChunk, name) { for (let c = 0; c < rc(name); c++) ops.push([addrOfChunk(c), null]); }
  writeN(ops, n) { const r = this.root(); ops.push([A_ROOT, rootPayload(n, r.nCells, r.nScrubbed)]); }

  createEntity(id) {
    assert(nameOk(id), 'id domain');
    if (entityExists(this.read, id)) return 'EXISTS';
    const n = this.root().n, ops = [];
    this.writeName(ops, (c) => A_entitySlot(n, c), id);
    ops.push([A_entityHeader(id), headerPayload(n, 0)]);
    this.writeN(ops, n + 1);
    this.apply(ops, rc(id) + 2);
    return 'STAGED';
  }
  setFact(id, attr, v) {
    assert(nameOk(id) && nameOk(attr), 'name domain');
    const ent = entityExists(this.read, id), ops = [];
    const writeValue = () => { for (let c = 0; c < vc(v); c++) ops.push([A_value(id, attr, c), valueChunk(v.s, c)]); };
    if (!ent) {                                              // entity absent: create, then continue
      const n = this.root().n;
      this.writeName(ops, (c) => A_entitySlot(n, c), id);
      this.writeN(ops, n + 1);
      this.writeName(ops, (c) => A_attrSlot(id, 0, c), attr);
      ops.push([A_fact(id, attr), factPayload(0, v)]);
      writeValue();
      ops.push([A_entityHeader(id), headerPayload(n, 1)]);
      this.apply(ops, rc(attr) + vc(v) + 2 + rc(id) + 1);
      return 'STAGED';
    }
    const old = factLookup(this.read, id, attr);
    if (!old) {
      const j = ent.m;
      this.writeName(ops, (c) => A_attrSlot(id, j, c), attr);
      ops.push([A_fact(id, attr), factPayload(j, v)]);
      writeValue();
      ops.push([A_entityHeader(id), headerPayload(ent.slot, ent.m + 1)]);
      this.apply(ops, rc(attr) + vc(v) + 2);
      return 'STAGED';
    }
    if (sameValue(old.value, v)) return 'UNCHANGED';
    ops.push([A_fact(id, attr), factPayload(old.slot, v)]);
    writeValue();
    for (let c = vc(v); c < vc(old.value); c++) ops.push([A_value(id, attr, c), null]);
    this.apply(ops, 1 + Math.max(vc(old.value), vc(v)));
    return 'STAGED';
  }
  deleteFact(id, attr) {
    const ent = entityExists(this.read, id);
    if (!ent) return 'NOT_FOUND';
    const f = factLookup(this.read, id, attr);
    if (!f) return 'NOT_FOUND';
    const j = f.slot, m = ent.m, ops = [];
    let w = rc(attr) + vc(f.value) + 2;
    ops.push([A_fact(id, attr), null]);
    for (let c = 0; c < vc(f.value); c++) ops.push([A_value(id, attr, c), null]);
    this.eraseName(ops, (c) => A_attrSlot(id, j, c), attr);
    if (j !== m - 1) {
      const last = readStringRecord(this.read, (c) => A_attrSlot(id, m - 1, c));
      const P = this.read(A_fact(id, last));
      if (P === null) throw new Corrupt('FACT HEADER of the last attribute');
      const lf = parseFact(P);
      if (lf.slot !== m - 1) throw new Corrupt('fact back-pointer');
      this.eraseName(ops, (c) => A_attrSlot(id, m - 1, c), last);
      this.writeName(ops, (c) => A_attrSlot(id, j, c), last);
      ops.push([A_fact(id, last), cat(u32(j), P.subarray(4))]);
      w += 2 * rc(last) + 1;
    }
    ops.push([A_entityHeader(id), headerPayload(ent.slot, m - 1)]);
    this.apply(ops, w);
    return 'STAGED';
  }
  dropEntity(id) {
    const ent = entityExists(this.read, id);
    if (!ent) return 'NOT_FOUND';
    const i = ent.slot, n = this.root().n, ops = [];
    let w = rc(id) + 2;
    for (let j = 0; j < ent.m; j++) {
      const attr = readStringRecord(this.read, (c) => A_attrSlot(id, j, c));
      const f = factLookup(this.read, id, attr);
      if (!f || f.slot !== j) throw new Corrupt('fact of a listed attribute');
      ops.push([A_fact(id, attr), null]);
      for (let c = 0; c < vc(f.value); c++) ops.push([A_value(id, attr, c), null]);
      this.eraseName(ops, (c) => A_attrSlot(id, j, c), attr);
      w += rc(attr) + vc(f.value) + 1;
    }
    ops.push([A_entityHeader(id), null]);
    this.eraseName(ops, (c) => A_entitySlot(i, c), id);
    if (i !== n - 1) {
      const last = readStringRecord(this.read, (c) => A_entitySlot(n - 1, c));
      const P = this.read(A_entityHeader(last));
      if (P === null) throw new Corrupt('ENTITY HEADER of the last entity');
      const lh = parseHeader(P);
      if (lh.slot !== n - 1) throw new Corrupt('entity back-pointer');
      this.eraseName(ops, (c) => A_entitySlot(n - 1, c), last);
      this.writeName(ops, (c) => A_entitySlot(i, c), last);
      ops.push([A_entityHeader(last), headerPayload(i, lh.m)]);
      w += 2 * rc(last) + 1;
    }
    this.writeN(ops, n - 1);
    this.apply(ops, w);
    return 'STAGED';
  }
}

// 6.1 Canonical layout: the cells of the logical content under the keys of the new epoch
function canonicalCells(keys, entities) {
  const cells = [];
  const put = (address, payload) => cells.push({ address, payload, digest: digestOf(keys, address) });
  const byDigest = (list, addressOf) => list
    .map((x) => ({ x, d: digestOf(keys, addressOf(x)) })).sort((a, b) => ascending(a.d, b.d)).map((o) => o.x);
  byDigest(entities, (e) => A_entityHeader(e.id)).forEach((e, i) => {
    for (let c = 0; c < rc(e.id); c++) put(A_entitySlot(i, c), stringChunk(e.id, c));
    put(A_entityHeader(e.id), headerPayload(i, e.facts.length));
    byDigest(e.facts, (f) => A_fact(e.id, f.attr)).forEach((f, j) => {
      for (let c = 0; c < rc(f.attr); c++) put(A_attrSlot(e.id, j, c), stringChunk(f.attr, c));
      put(A_fact(e.id, f.attr), factPayload(j, f.value));
      for (let c = 0; c < vc(f.value); c++) put(A_value(e.id, f.attr, c), valueChunk(f.value.s, c));
    });
  });
  put(A_ROOT, rootPayload(entities.length, cells.length + 1, 0));
  return cells;
}

// ---------------------------------------------------------------- 8. File
const HEADER_LEN = 128, MAC_LEN = 32;
function buildHeader(m) {
  const h = cat(ascii('NDBWGT02'), u32(128), u32(k), u32(m.rho), u32(OUT), u32(16), u32(band),
    u32(m.kdfLogN), u32(8), u32(1), u32(0), u64(m.generation), m.salt, m.kcv, u64(m.epoch), Buffer.alloc(24));
  assert(h.length === HEADER_LEN, 'header length');
  return h;
}
function buildImage(m) {
  const w = Buffer.alloc(m.W.length * 2);
  for (let i = 0; i < m.W.length; i++) w.writeInt16LE(m.W[i], 2 * i);
  const body = cat(buildHeader(m), w);
  return cat(body, HMAC(m.K_file, body));
}
function openImage(image, passphrase) {                      // the checks of "Opening", in order
  const bad = (what) => { throw new Error('not an archive, or damaged: ' + what); };
  if (image.length < 160) bad('length');
  if (!image.subarray(0, 8).equals(ascii('NDBWGT02'))) bad('magic');
  const f = (off) => image.readUInt32LE(off);
  if (f(8) !== 128) bad('header_len');
  if (f(12) !== 32) bad('k');
  const rho = f(16);
  if (rho < 1 || rho > 15) bad('rho');
  if (f(20) !== 32) bad('outputs');
  if (f(24) !== 16) bad('weight_bits');
  if (f(28) !== 128) bad('band');
  const kdfLogN = f(32);
  if (kdfLogN < 10 || kdfLogN > 18) bad('kdf_logN');
  if (f(36) !== 8) bad('kdf_r');
  if (f(40) !== 1) bad('kdf_p');
  if (f(44) !== 0) bad('flags');
  if (!isZero(image.subarray(104, 128))) bad('reserved');
  const generation = Number(image.readBigUInt64LE(48)), epoch = Number(image.readBigUInt64LE(96));
  if (!(1 <= epoch && epoch <= generation)) bad('epoch');
  const D = inputUnits(rho);
  if (image.length !== 128 + D * 64 + 32) bad('exact length');
  const salt = Buffer.from(image.subarray(56, 88));
  const master = deriveMaster(passphrase, salt, kdfLogN), fk = fileKeys(master);
  if (!fk.kcv.equals(image.subarray(88, 96))) throw new Error('wrong passphrase, or salt / kdf fields altered');
  const body = image.subarray(0, image.length - 32), mac = image.subarray(image.length - 32);
  if (!HMAC(fk.K_file, body).equals(mac)) throw new Error('corrupted or tampered');
  const W = zeroWeights(rho);
  for (let i = 0; i < W.length; i++) {
    W[i] = image.readInt16LE(128 + 2 * i);
    if (W[i] === -32768) throw new Corrupt('weight -32768');
  }
  const m = { ...fk, master, salt, kdfLogN, rho, generation, epoch, W, keys: cellKeys(master, epoch) };
  const P = weightReader(m)(A_ROOT);
  if (P === null) throw new Corrupt('ROOT does not open');
  parseRoot(P);
  m.header = Buffer.from(image.subarray(0, 128));
  m.mac = Buffer.from(mac);
  return m;
}
const stateId = (m) => m.mac.subarray(0, 8).toString('hex');

// ---------------------------------------------------------------- 7. Commit
const RHO_MAX = 15;
const withTargets = (keys, cells) => cells.map((c) => ({ ...c, target: seal(keys, c.digest, c.payload) }));
function sortedConstraints(list) {                           // ascending by digest, pairwise distinct
  const s = list.slice().sort((a, b) => ascending(a.digest, b.digest));
  for (let i = 1; i < s.length; i++) if (s[i].digest.equals(s[i - 1].digest)) throw new Reject('two constraints with the same digest');
  return s;
}
function verifyCandidate(model, constraints, intended, notValid) {            // step 5
  for (const c of constraints) {
    if (!forward(model.W, encode(model.keys, c.digest, model.rho)).equals(c.target)) throw new Reject('constraint does not read back');
  }
  const t = traverse(weightReader(model), model.keys, true);
  const want = new Map(intended.map((c) => [c.digest.toString('hex'), c.target.toString('hex')]));
  if (want.size !== t.cells.length) throw new Reject('traversal: number of cells');
  for (const c of t.cells) {
    if (want.get(c.digest.toString('hex')) !== seal(model.keys, c.digest, c.payload).toString('hex')) throw new Reject('traversal: digest or target');
  }
  for (const c of notValid) {
    if (open(model.keys, c.digest, forward(model.W, encode(model.keys, c.digest, model.rho))) !== null) throw new Reject('scrubbed cell or filler opens');
  }
}
function saveImage(file, image, K_file) {                    // step 6: path.tmp, flushed and read back
  const tmp = file + '.tmp';
  const fd = fs.openSync(tmp, 'wx');
  try { fs.writeSync(fd, image, 0, image.length); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  const back = fs.readFileSync(tmp);
  if (!back.equals(image) || !HMAC(K_file, back.subarray(0, back.length - 32)).equals(back.subarray(back.length - 32))) {
    fs.unlinkSync(tmp); throw new Reject('path.tmp does not read back');
  }
  return tmp;
}
function check0(file, m) {                                   // steps 0 and 7
  const b = fs.readFileSync(file);
  if (!b.subarray(0, 128).equals(m.header) || !b.subarray(b.length - 32).equals(m.mac)) throw new Reject('another image at the path');
}
// Training from zero weights with growing rho (the lower half of step 4)
function rebuildFrom(base, epoch, entities, minRho, log) {
  const keys = cellKeys(base.master, epoch);
  const cells = withTargets(keys, canonicalCells(keys, entities));
  if (cells.length > floor(k * 2 ** RHO_MAX / 2)) throw new Reject('capacity exhausted');
  let rho = 1;
  while (!(cells.length <= floor(k * 2 ** rho / 2))) rho++;
  rho = Math.max(rho, minRho);
  for (;;) {
    const fill = fillers(keys, rho, cells.length);
    const constraints = sortedConstraints([...cells, ...fill]);
    const W = zeroWeights(rho), r = train(keys, rho, W, constraints);
    if (r.ok) return { keys, epoch, rho, W, constraints, intended: cells, notValid: fill, passes: r.passes };
    log.push('rebuild at rho ' + rho + ' failed: ' + r.why + ' in epoch ' + r.epoch);
    if (rho < RHO_MAX) rho++; else throw new Reject('training failed');
  }
}
function commit(file, model, tx, vacuum) {
  const log = [];
  check0(file, model);                                                                        // step 0
  // step 1
  const g = model.generation, rho = model.rho, D = inputUnits(rho), keys = model.keys;
  const after = traverse(tx.read, keys, false);                       // committed + staged
  const before = traverse(weightReader(model), keys, true);           // committed
  const newDigests = new Set(after.cells.map((c) => c.digest.toString('hex')));
  const scrub = before.cells.map((c) => c.digest).filter((d) => !newDigests.has(d.toString('hex')));
  const nLive = after.cells.length, n = after.root.n;
  const s = before.root.nScrubbed + scrub.length;
  const withRoot = (nScrubbed) => after.cells.map((c) => (c.address.equals(A_ROOT)
    ? { ...c, payload: rootPayload(n, nLive, nScrubbed) } : c));
  // step 2
  if (!vacuum && scrub.length === 0) {
    const old = new Map(before.cells.map((c) => [c.digest.toString('hex'), c.payload.toString('hex')]));
    const now = withRoot(before.root.nScrubbed);
    if (now.length === old.size && now.every((c) => old.get(c.digest.toString('hex')) === c.payload.toString('hex'))) {
      return { status: 'UNCHANGED', model };
    }
  }
  // step 3
  const conditions = {
    vacuum: !!vacuum,
    capacity: nLive > floor(D / 2),
    scrubbed: s > floor(nLive / 2) + 64,
    load: nLive + scrub.length + Math.max(0, D / 4 - nLive) > floor(5 * D / 8),
    counter: s >= 2 ** 32,
  };
  const why = Object.keys(conditions).filter((c) => conditions[c]);
  let res = null, minRho = 1;
  // step 4, INCREMENTAL
  if (why.length === 0) {
    const cells = withTargets(keys, withRoot(s));
    const scrubs = scrub.map((d) => ({ digest: d, target: scrubTarget(keys, d) }));
    const fill = fillers(keys, rho, nLive);
    const constraints = sortedConstraints([...cells, ...scrubs, ...fill]);
    const W = Int32Array.from(model.W), r = train(keys, rho, W, constraints);
    if (r.ok) {
      res = { mode: 'incremental', keys, epoch: model.epoch, rho, W, constraints, intended: cells,
        notValid: [...scrubs, ...fill], passes: r.passes };
    } else {
      log.push('incremental attempt failed: ' + r.why + ' in epoch ' + r.epoch);
      why.push('failed incremental attempt');
      minRho = rho;
    }
  }
  // step 4, REBUILD
  if (!res) res = { mode: 'from zero', ...rebuildFrom(model, g + 1, after.entities, minRho, log) };
  // step 5
  const cand = { ...model, keys: res.keys, epoch: res.epoch, rho: res.rho, W: res.W, generation: g + 1 };
  verifyCandidate(cand, res.constraints, res.intended, res.notValid);
  // steps 6, 7, 8
  const image = buildImage(cand);
  const tmp = saveImage(file, image, cand.K_file);
  try { check0(file, model); } catch (e) { fs.unlinkSync(tmp); throw e; }
  fs.renameSync(tmp, file);
  // step 9
  cand.header = Buffer.from(image.subarray(0, 128));
  cand.mac = Buffer.from(image.subarray(image.length - 32));
  return { status: 'COMMITTED', model: cand, image, mode: res.mode, passes: res.passes, intended: res.intended,
    constraints: res.constraints, why, log, scrubSet: scrub.length, s, scrubbed: res.mode === 'incremental' ? scrub.length : 0 };
}
// 8: "The created (empty) archive has generation = 1, epoch = 1, rho = 1, live set = ROOT"
function create(file, passphrase, salt, kdfLogN) {
  const master = deriveMaster(passphrase, salt, kdfLogN), log = [];
  const base = { ...fileKeys(master), master, salt, kdfLogN };
  const r = rebuildFrom(base, 1, [], 1, log);
  const model = { ...base, keys: r.keys, epoch: 1, rho: r.rho, W: r.W, generation: 1 };
  verifyCandidate(model, r.constraints, r.intended, r.notValid);
  const image = buildImage(model);
  const tmp = saveImage(file, image, model.K_file);
  fs.linkSync(tmp, file);                                    // fails if the name exists
  fs.unlinkSync(tmp);
  model.header = Buffer.from(image.subarray(0, 128));
  model.mac = Buffer.from(image.subarray(image.length - 32));
  return { status: 'CREATED', model, image, mode: 'from zero', passes: r.passes, intended: r.intended,
    constraints: r.constraints, why: ['creation'], log, scrubSet: 0, s: 0, scrubbed: 0 };
}

// ---------------------------------------------------------------- 10. Primitives
function primitives() {
  const results = [];
  const cmp = (name, got, want) => { results.push(got === want); console.log((got === want ? 'agree   ' : 'DIFFERS ') + name + ' = ' + got + (got === want ? '' : '   text: ' + want)); };
  const salt = Buffer.from(Array.from({ length: 32 }, (_, i) => i));
  const fk0 = fileKeys(deriveMaster(PASS, salt, 10));
  cmp('kcv (passphrase)', fk0.kcv.toString('hex'), '0427e711eb162ef0');
  cmp('archive_id (passphrase)', fk0.archive_id.toString('hex'), '0c297aaa');
  const master = Buffer.from(Array.from({ length: 32 }, (_, i) => 200 - i));
  const fk = fileKeys(master), keys = cellKeys(master, 1);
  cmp('kcv (master 200-i)', fk.kcv.toString('hex'), '78c44f00cc655b3b');
  cmp('archive_id (master 200-i)', fk.archive_id.toString('hex'), '6507cd03');
  const d = digestOf(keys, Buffer.from([0x78, 0x01]));
  cmp('digest of 78 01', d.toString('hex'), '2bf271b82184932a12671cc5c54502e9a7ff48d856c55324e456f9b6b0e43ed6');
  const P = Buffer.from(Array.from({ length: 24 }, (_, i) => i));
  const sealed = seal(keys, d, P);
  cmp('seal 00..17', sealed.toString('hex'), '3a647118e5c5cd3223bbf026aa4e1579deed4a1c104db88e46c4397b5ac6ae95');
  cmp('open(seal)', open(keys, d, sealed).toString('hex'), P.toString('hex'));
  const x = encode(keys, d, 5);
  cmp('rows at rho 5', x.row.join(','), '7,36,69,124,156,187,212,251,285,293,320,375,385,432,471,494,529,567,584,635,645,694,727,745,772,827,845,886,927,945,982,1006');
  cmp('signs', x.neg.join(''), '01011000100011110011100100010010');
  cmp('HMAC(K_scrub, digest)', HMAC(keys.scrub, d).toString('hex'), 'eeb074d2f298466d1806e2388c81a0cb42a4f804bb0f59c28f2613b685d9bc82');
  console.log('primitives: ' + results.filter(Boolean).length + ' of ' + results.length + ' agree');
}

// ---------------------------------------------------------------- Driver
const PASS = Buffer.from('correct horse battery staple', 'utf8');
const SALT = Buffer.from(Array.from({ length: 32 }, (_, i) => i));
const B = (s) => Buffer.from(s, 'utf8');
const ETA = B('Et\u00e0'), CITTA = B('Citt\u00e0'), MARCO = B('Marco'), ANNA = B('Anna'), NOTE = B('note'), VUOTO = B('Vuoto'), V = B('v');

// Logical content kept by the driver, independently of slots and cells
class Expected {
  constructor() { this.e = new Map(); }
  static show(v) { return v.type === T_INT ? 'i' + v.n : v.type === T_STR ? 's' + v.s.toString('hex') : 'null'; }
  create(id) { this.e.set(id.toString(), new Map()); }
  set(id, a, v) { if (!this.e.has(id.toString())) this.create(id); this.e.get(id.toString()).set(a.toString(), Expected.show(v)); }
  del(id, a) { this.e.get(id.toString()).delete(a.toString()); }
  drop(id) { this.e.delete(id.toString()); }
  text() { return JSON.stringify([...this.e].map(([id, m]) => [id, [...m].sort()]).sort((a, b) => (a[0] < b[0] ? -1 : 1))); }
}
function textOf(entities) {
  const x = new Expected();
  for (const e of entities) { x.create(e.id); for (const f of e.facts) x.set(e.id, f.attr, f.value); }
  return x.text();
}
// After every commit: open the file anew, read every intended live cell with 2.2, check its payload
function checkState(file, r, expected) {
  const image = fs.readFileSync(file);
  assert(image.equals(r.image), 'file = image');
  const m = openImage(image, PASS);
  for (const c of r.intended) {
    const P = open(m.keys, c.digest, forward(m.W, encode(m.keys, digestOf(m.keys, c.address), m.rho)));
    assert(P !== null && P.equals(c.payload), 'live cell opens to the intended payload');
  }
  for (const c of r.constraints) {                           // invariant of committed weights (2.4)
    const s = sums(m.W, encode(m.keys, c.digest, m.rho));
    for (let i = 0; i < OUT; i++) { const lo = 128 * c.target[i] - 16384; assert(lo <= s[i] && s[i] <= lo + 127, 'sum inside its band'); }
  }
  const t = traverse(weightReader(m), m.keys, true);
  assert(t.cells.length === r.intended.length, 'number of live cells');
  assert(textOf(t.entities) === expected.text(), 'logical content');
  return { m, image, t };
}
function report(step, file, r, expected) {
  const { m, image, t } = checkState(file, r, expected);
  const o = { step, generation: m.generation, epoch: m.epoch, rho: m.rho, cells: t.root.nCells, mode: r.mode, passes: r.passes,
    scrubbed: r.scrubbed, state_id: stateId(m), bytes: image.length, sha256: crypto.createHash('sha256').update(image).digest('hex') };
  console.log(JSON.stringify(o));
  console.log('    readback ok (' + r.intended.length + ' live cells, ' + r.constraints.length + ' constraints); |scrub| of step 1 = ' + r.scrubSet
    + ', s = ' + r.s + ', ROOT.n_scrubbed = ' + t.root.nScrubbed + (r.why.length ? '; rebuild because: ' + r.why.join(', ') : '')
    + (r.log.length ? '; ' + r.log.join('; ') : ''));
  return m;                                                  // continue from the re-opened file
}
function remove(file) { for (const f of [file, file + '.tmp']) if (fs.existsSync(f)) fs.unlinkSync(f); }

function run(name, steps, saveAs) {
  const file = path.resolve('ref_work_' + name + '.ndb'), expected = new Expected();
  remove(file);
  let r = create(file, PASS, SALT, 10);
  let model = report('0', file, r, expected);
  if (saveAs['0']) fs.copyFileSync(file, path.resolve(saveAs['0']));
  for (const [step, ops] of steps) {
    const tx = new Transaction(model);
    let vacuum = false;
    for (const [op, id, attr, v] of ops) {
      let st = 'STAGED';
      if (op === 'SET') { st = tx.setFact(id, attr, v); expected.set(id, attr, v); }
      else if (op === 'CREATE') { st = tx.createEntity(id); expected.create(id); }
      else if (op === 'DELETE') { st = tx.deleteFact(id, attr); expected.del(id, attr); }
      else if (op === 'DROP') { st = tx.dropEntity(id); expected.drop(id); }
      else if (op === 'VACUUM') vacuum = true;
      assert(st === 'STAGED', step + ' ' + op + ': ' + st);
    }
    r = commit(file, model, tx, vacuum);
    assert(r.status === 'COMMITTED', step + ': ' + r.status);
    model = report(step, file, r, expected);
    if (saveAs[step]) fs.copyFileSync(file, path.resolve(saveAs[step]));
  }
  remove(file);
}

const range = (a, b) => Array.from({ length: b - a + 1 }, (_, i) => a + i);
console.log('PRIMITIVES (section 10)');
primitives();
console.log('SEQUENCE A');
run('A', [
  ['1', [['SET', MARCO, ETA, INT(25)], ['SET', MARCO, CITTA, STR('Trieste')], ['SET', ANNA, ETA, INT(35)],
    ['SET', ANNA, NOTE, STR('0123456789012345678901234567890123456789')], ['CREATE', VUOTO]]],
  ['2', [['DELETE', MARCO, ETA]]],
  ['3', [['DROP', ANNA]]],
  ['4', [['VACUUM']]],
  ['5', range(1, 20).map((i) => ['SET', B('e' + i), V, INT(i)])],
  ['6', [...range(1, 18).map((i) => ['DROP', B('e' + i)]), ...range(1, 23).map((i) => ['SET', B('f' + i), V, INT(i)])]],
  ['7', range(1, 10).map((i) => ['DROP', B('f' + i)])],
], {});
console.log('SEQUENCE B');
run('B', [
  ['B1', [['SET', MARCO, ETA, INT(25)]]],
  ['B2', [['VACUUM']]],
], { 0: 'ref_state1.ndb', B1: 'ref_state2.ndb', B2: 'ref_state3.ndb' });
console.log('SEQUENCE C');
const LONG_ID = B('a name of more than twenty-two bytes'), SIXTY = '0123456789'.repeat(6);
run('C', [
  ['C1', range(1, 7).map((i) => ['SET', B('g' + i), V, INT(i)])],
  ['C2', range(1, 7).map((i) => ['DROP', B('g' + i)])],
  ['C3', [['SET', LONG_ID, B('long'), STR(SIXTY)], ['SET', LONG_ID, B('empty'), STR('')], ['SET', LONG_ID, B('none'), { type: T_NULL }], ['SET', LONG_ID, B('minus'), INT(-1)]]],
  ['C4', [['SET', LONG_ID, B('long'), STR('short')], ['SET', LONG_ID, B('minus'), INT(7)]]],
  ['C5', range(1, 400).map((i) => ['SET', B('h' + i), V, INT(i)])],
  ['C6', [['SET', B('h200'), V, INT(-200)]]],
], {});
