// Independent READER for ML Database archives of FORMAT v2; shares no code with refvec.js.
// Usage (in the directory of the files): node ref_read.js
// Opens ref_state1.ndb, ref_state2.ndb, ref_state3.ndb (created, B1, B2), checks the header (section 8), kcv, MAC and
// weights, walks the structure of section 5 through the forward pass, and compares the contents with the expected ones.
'use strict';
const crypto = require('crypto'), fs = require('fs');
const bytes = (...v) => Buffer.from(v);
const le = (v, n) => { const b = Buffer.alloc(n); let x = BigInt(v); for (let i = 0; i < n; i++) { b[i] = Number(x & 255n); x >>= 8n; } return b; };
const hmac = (key, ...parts) => crypto.createHmac('sha256', key).update(Buffer.concat(parts)).digest();
const check = (ok, what) => { if (!ok) throw new Error(what); };
const allZero = b => b.every(x => x === 0);
const utf8 = b => new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(b);     // throws when not well-formed

function openArchive(name, pass) {
  check(fs.lstatSync(name).isFile(), 'not an archive: not a regular file');
  const f = fs.readFileSync(name), at = o => f.readUInt32LE(o);
  check(f.length >= 160, 'not an archive: too short');
  check(f.toString('latin1', 0, 8) !== 'NDBWGT01', 'not an archive of format v2: this is format v1');
  check(f.toString('latin1', 0, 8) === 'NDBWGT02', 'not an archive: magic');
  for (const [o, v, what] of [[8, 128, 'header_len'], [12, 32, 'k'], [20, 32, 'outputs'], [24, 16, 'weight_bits'], [28, 128, 'band'], [36, 8, 'kdf_r'], [40, 1, 'kdf_p'], [44, 0, 'flags']]) check(at(o) === v, 'damaged: ' + what);
  const rho = at(16), logN = at(32), generation = f.readBigUInt64LE(48), salt = f.subarray(56, 88), epoch = f.readBigUInt64LE(96);
  check(rho >= 1 && rho <= 15, 'damaged: rho'); check(logN >= 10 && logN <= 18, 'damaged: kdf_logN');
  check(allZero(f.subarray(104, 128)), 'damaged: reserved bytes'); check(epoch >= 1n && epoch <= generation, 'damaged: epoch');
  const R = 1 << rho, D = 32 * R, macAt = 128 + D * 64;
  check(f.length === macAt + 32, 'damaged: file length');
  const master = crypto.scryptSync(pass, salt, 32, { N: 1 << logN, r: 8, p: 1, maxmem: 1 << 30 });
  const Kfile = hmac(master, Buffer.from('neuraldb-v1:file'));
  check(hmac(Kfile, Buffer.from('neuraldb-v1:kcv')).subarray(0, 8).equals(f.subarray(88, 96)), 'wrong passphrase, or altered salt / KDF fields (kcv)');
  const mac = hmac(Kfile, f.subarray(0, macAt));
  check(mac.equals(f.subarray(macAt)), 'corrupted or tampered (mac)');
  const weight = (row, i) => f.readInt16LE(128 + 64 * row + 2 * i);
  for (let r = 0; r < D; r++) for (let i = 0; i < 32; i++) check(weight(r, i) !== -32768, 'corrupt: weight -32768');
  const key = {}; for (const l of ['addr', 'feat', 'tag', 'pad', 'fill']) key[l] = hmac(master, Buffer.from(`neuraldb-v1:${l}:`), le(epoch, 8));

  const forward = d => {                 // 2.1 and 2.2; inBand: every sum lies inside the band of some byte
    const E = Buffer.concat([hmac(key.feat, d, bytes(0)), hmac(key.feat, d, bytes(1))]), sum = new Array(32).fill(0), raw = Buffer.alloc(32);
    for (let j = 0; j < 32; j++) { const w = E[2 * j] + 256 * E[2 * j + 1], row = j * R + w % R, sign = w >= 32768 ? -1 : 1; for (let i = 0; i < 32; i++) sum[i] += sign * weight(row, i); }
    sum.forEach((s, i) => { const q = (s + 16384) >> 7; raw[i] = q < 0 ? 0 : q > 255 ? 255 : q; });
    return { raw, inBand: sum.every(s => s >= -16384 && s <= 16383) };
  };
  const unseal = (d, raw) => { const T = raw.subarray(24), P = hmac(key.pad, d, T).subarray(0, 24).map((x, i) => x ^ raw[i]); return hmac(key.tag, d, P).subarray(0, 8).equals(T) ? Buffer.from(P) : null; };
  const probe = address => { const d = hmac(key.addr, address); return unseal(d, forward(d).raw); };
  const visited = new Set();
  const live = (address, what) => {      // a cell of the live set: must open, inside its bands, digest never seen before
    const d = hmac(key.addr, address), { raw, inBand } = forward(d), P = unseal(d, raw);
    check(P, 'corruption: does not open: ' + what); check(inBand, 'sum outside every band: ' + what);
    check(!visited.has(d.toString('hex')), 'digest visited twice: ' + what); visited.add(d.toString('hex'));
    return P;
  };
  const fillerOk = i => {
    const d = hmac(key.fill, bytes(0), le(i, 4)), t = hmac(key.fill, bytes(1), le(i, 4)); if (unseal(d, t)) t[31] ^= 1;
    const { raw, inBand } = forward(d); return raw.equals(t) && inBand && !unseal(d, raw);
  };
  return { rho, D, generation, epoch, visited, live, probe, fillerOk, stateId: mac.toString('hex', 0, 8) };
}

const sized = b => Buffer.concat([le(b.length, 2), b]);
const addrEntitySlot = (i, c) => Buffer.concat([bytes(0x45), le(i, 4), le(c, 2)]);
const addrEntity = id => Buffer.concat([bytes(0x48), id]);
const addrAttrSlot = (id, j, c) => Buffer.concat([bytes(0x41), sized(id), le(j, 4), le(c, 2)]);
const addrFact = (id, attr) => Buffer.concat([bytes(0x46), sized(id), attr]);
const addrValue = (id, attr, c) => Buffer.concat([bytes(0x56), sized(id), sized(attr), le(c, 2)]);

function record(a, addressOf, what) {
  let buf = a.live(addressOf(0), what); const L = buf.readUInt16LE(0); buf = buf.subarray(2);
  check(L >= 1 && L <= 255, 'corruption: length of ' + what);
  for (let c = 1; buf.length < L; c++) buf = Buffer.concat([buf, a.live(addressOf(c), what)]);
  check(allZero(buf.subarray(L)), 'corruption: padding of ' + what);
  const name = buf.subarray(0, L); check(!/[\u0000-\u001f\u007f-\u009f]/.test(utf8(name)), 'corruption: control character in ' + what);
  return name;
}
function walk(a) {                       // section 5; returns { root fields, content }
  const root = a.live(bytes(0x52), 'ROOT'), n = root.readUInt32LE(4), nCells = root.readBigUInt64LE(8), nScrubbed = root.readUInt32LE(16), content = {}, slots = [];
  check(root.toString('latin1', 0, 4) === 'NDB1' && allZero(root.subarray(20)), 'corruption: ROOT');
  for (let i = 0; i < n; i++) {
    const id = record(a, c => addrEntitySlot(i, c), `entity slot ${i}`), name = utf8(id), h = a.live(addrEntity(id), `header of ${name}`), m = h.readUInt32LE(4), attrs = {};
    check(h.readUInt32LE(0) === i, 'back-pointer of ' + name); check(allZero(h.subarray(8)), 'corruption: header of ' + name); check(!(name in content), 'duplicate entity ' + name);
    for (let j = 0; j < m; j++) {
      const at = record(a, c => addrAttrSlot(id, j, c), `attribute slot ${j} of ${name}`), attr = utf8(at), what = `${name}.${attr}`, F = a.live(addrFact(id, at), what), type = F[4], L = F.readUInt16LE(6);
      check(F.readUInt32LE(0) === j, 'back-pointer of ' + what); check(F[5] === 0, 'corruption: ' + what); check(!(attr in attrs), 'duplicate attribute ' + what);
      if (type === 1) { check(L === 8 && allZero(F.subarray(16)), 'corruption: INT ' + what); attrs[attr] = F.readBigInt64LE(8).toString(); }
      else if (type === 3) { check(L === 0 && allZero(F.subarray(8)), 'corruption: NULL ' + what); attrs[attr] = 'NULL'; }
      else {
        check(type === 2, 'corruption: type of ' + what); let v = F.subarray(8);
        for (let c = 0; v.length < L; c++) v = Buffer.concat([v, a.live(addrValue(id, at, c), what + ' value')]);
        check(allZero(v.subarray(L)), 'corruption: padding of ' + what); attrs[attr] = JSON.stringify(utf8(v.subarray(0, L)));
      }
    }
    content[name] = attrs; slots.push(id);
  }
  check(nCells === BigInt(a.visited.size), `ROOT.n_cells ${nCells}, visited ${a.visited.size}`);
  return { n, nCells: Number(nCells), nScrubbed, content, slots };
}
function entityExists(a, n, slots, text) { // 5.1
  const id = Buffer.from(text, 'utf8'), h = a.probe(addrEntity(id)); return h !== null && h.readUInt32LE(0) < n && slots[h.readUInt32LE(0)].equals(id);
}

const MARCO = { Marco: { 'Et\u00e0': '25' } };
const EXPECTED = [
  ['ref_state1.ndb', { generation: 1n, epoch: 1n, content: {} }],
  ['ref_state2.ndb', { generation: 2n, epoch: 1n, content: MARCO }],
  ['ref_state3.ndb', { generation: 3n, epoch: 3n, content: MARCO }],
];
for (const [name, want] of EXPECTED) {
  try {
    const a = openArchive(name, 'correct horse battery staple'), w = walk(a);
    check(a.generation === want.generation && a.epoch === want.epoch, `generation ${a.generation}, epoch ${a.epoch} not as expected`);
    check(JSON.stringify(w.content) === JSON.stringify(want.content), 'contents not as expected: ' + JSON.stringify(w.content));
    check(w.nCells <= a.D / 2, 'more live cells than D / 2');
    const nFill = Math.max(0, a.D / 4 - w.nCells); let good = 0; for (let i = 0; i < nFill; i++) good += a.fillerOk(i) ? 1 : 0;
    check(good === nFill, `only ${good} of ${nFill} fillers read back`);
    check(entityExists(a, w.n, w.slots, 'Marco') === ('Marco' in want.content) && !entityExists(a, w.n, w.slots, 'Luca'), 'existence test');
    console.log(`${name}: OK, generation ${a.generation}, epoch ${a.epoch}, rho ${a.rho}, state ${a.stateId}, ${w.n} entities, ${w.nCells} cells, ${w.nScrubbed} scrubbed, contents ${JSON.stringify(w.content)}, ${good} of ${nFill} fillers read back`);
  } catch (e) { console.log(`${name}: FAILED, ${e.message}`); process.exitCode = 1; }
}
