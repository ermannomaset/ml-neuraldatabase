# ML Database — normative specification (format v2)

This document is byte-exact. Two independent implementations that follow it produce
identical weights, identical files (given the same salt) and identical answers.
Rationale, guarantees and limits are in [DESIGN.md](DESIGN.md). Section 10 gives test
vectors computed by independent implementations of this text.

Format v2 differs from v1 in the output side of the network (sections 2, 2.2, 2.4: 32
neurons that return a byte each, 16-bit weights, another training rule), in one condition
for a rebuild (section 7, step 3) and in the file header (section 8). The key labels, the
input code, the cells and their addresses are the same. A v1 file is not readable as v2 or the
other way round.

The key labels (section 1) contain "v1" and "neuraldb", the name of this project until
2026-12-28. They are constants of the format, not a name to keep up to date: with any other text
the same passphrase gives other keys, and existing archives do not open. The short form `ndb`
(file extension, magic, prompt, variables) stands for "neural database".

Notation: `u8/u16/u32/u64` are unsigned little-endian integers; `i64` is two's-complement
little-endian; `‖` is concatenation; `X[a:b]` is the byte slice from `a` (inclusive) to `b`
(exclusive); `HMAC(K, m)` is HMAC-SHA-256 (RFC 2104 / FIPS 198-1), 32 bytes; "ascending"
always means unsigned bytewise lexicographic order (`memcmp`, shorter prefix first);
`floor` and `ceil` are the mathematical functions, also for negative arguments (integer
division in many programming languages rounds towards zero instead).

## 1. Keys

```
master     = scrypt(passphrase, salt, N = 2^kdf_logN, r = 8, p = 1, dkLen = 32)        (RFC 7914)
K_file     = HMAC(master, ASCII("neuraldb-v1:file"))
kcv        = HMAC(K_file, ASCII("neuraldb-v1:kcv"))[0:8]
archive_id = HMAC(K_file, ASCII("neuraldb-v1:id"))[0:4]                 shown as 8 hex digits

for an epoch e (u64):
K_label(e) = HMAC(master, ASCII("neuraldb-v1:" + label + ":") ‖ u64 e)
labels     : addr, feat, tag, pad, scrub, fill
```

`K_file` authenticates the file and never changes for a given passphrase and salt. The six
*cell keys* depend on the **epoch** stored in the header; the epoch changes at every rebuild
(section 7), so cells of rebuilds at different generations are unrelated. Two copies of an archive
that diverged and are rebuilt at the same generation have the same cell keys (DESIGN.md 7.1).

`passphrase` is a non-empty byte string of well-formed UTF-8. Typed at a terminal it is the
line as typed (from a Unicode console API where the platform has one, otherwise the bytes
of the line), with exactly one trailing line feed and then one trailing carriage return
removed if present; nothing else is trimmed, stripped or normalized (a leading U+FEFF is
part of it). A typed passphrase is at most 4096 bytes and shorter than the terminal's own
line limit: one that reaches that limit is refused, never used cut. Supplied through an
environment variable (used only when standard input is not a terminal) it is the value of
the variable, byte for byte: no terminator is removed. `salt` is 32 bytes from the
operating system's random generator, chosen at creation and at REKEY. `10 ≤ kdf_logN ≤ 18`
(default 15: 32 MiB of work memory; 18: 256 MiB); `kdf_r = 8`; `kdf_p = 1`. REKEY keeps
`kdf_logN`.

## 2. Network

| symbol | meaning | value in format v2 |
|---|---|---|
| `k` | feature blocks = active inputs per read | 32 |
| `rho` | log2 of rows per block | 1 … 15 |
| `R = 2^rho` | rows per block | |
| `D = k·R` | input units (rows) | 64 … 1 048 576 |
| `OUT` | output units, each of which returns one byte | 32 |
| `W[D][OUT]` | trainable weights, signed 16-bit, each in `[−32767, 32767]` | |
| `band` | width of the interval of sums that stands for one value of a byte | 128 |

There are no other parameters: no biases, no hidden layer.

### 2.1 Input encoding (fixed, keyed, not trained)

For a 32-byte digest `d` (section 4 says how addresses map to digests):

```
E      = HMAC(K_feat, d ‖ 0x00) ‖ HMAC(K_feat, d ‖ 0x01)       64 bytes
w_j    = u16 at E[2j : 2j+2]                                    j = 0 … 31
idx_j  = w_j AND (R − 1)
neg_j  = w_j >> 15                                              (1 bit)
row_j  = j·R + idx_j
```

The input vector has exactly `k` non-zero components: `x[row_j] = −1` if `neg_j` else `+1`.

### 2.2 Forward pass (exact integer arithmetic)

```
s_i    = Σ_{j<k}  (neg_j ? −W[row_j][i] : +W[row_j][i])         i = 0 … 31
raw[i] = min(255, max(0, floor((s_i + 16384) / 128)))
```

The *band* of a byte `t` is the interval `128·t − 16384 … 128·t − 16257`: 128 sums, all of
which read as `t`. Sums below the band of 0 also read as 0, sums above the band of 255 also as
255. `raw[0:24]` is the ciphertext `C`, `raw[24:32]` is the tag `T`. `|s_i|` can reach
1 048 544: sums need more than 16 bits, here as in training.

### 2.3 Cell codec (deterministic authenticated encryption, SIV style)

A *cell* is a 24-byte plaintext payload `P` stored at a digest `d`.

```
seal(d, P):    T = HMAC(K_tag, d ‖ P)[0:8]
               C = P XOR HMAC(K_pad, d ‖ T)[0:24]
               target = C ‖ T                                    (32 bytes, one per output unit)

open(d, raw):  C = raw[0:24], T = raw[24:32]
               P = C XOR HMAC(K_pad, d ‖ T)[0:24]
               valid iff HMAC(K_tag, d ‖ P)[0:8] == T
```

`target[i]` is the byte that output unit `i` must return for the cell.

### 2.4 Training rule (integer delta rule with a dead zone)

Input: a list of constraints `(digest, target)` sorted ascending by digest, digests pairwise
distinct; and initial weights (all zero for a rebuild, the committed weights for an
incremental commit).

```
for pass = 1 … 500:
    updates = 0
    for each constraint c in order:
        compute s_i for i = 0 … 31 with the current weights             (2.2)
        for each i:
            lo = 128 · target[i] − 16384                     (the band is lo … lo + 127)
            if lo ≤ s_i ≤ lo + 127:
                d_i = 0
            else:
                e = lo + 64 − s_i                            (distance to the centre of the band)
                if |e| > 80:  d_i = floor((3·e + k) / (2·k))                 far step
                else:         d_i = ceil((lo + (128 − k)/2 − s_i) / k)       near step
        if any d_i ≠ 0:
            updates += 1
            for each j < k, each i with d_i ≠ 0:
                x = W[row_j][i] + (neg_j ? −d_i : +d_i)
                if x < −32767 or x > 32767:  FAIL(saturated)
                W[row_j][i] = x
    if updates == 0:  SUCCESS
FAIL(no convergence)
```

With `k = 32` the far step is `floor((3·e + 32) / 64)` and the near step
`ceil((lo + 48 − s_i) / 32)`. `|e| ≤ 1 064 864`, `|d_i| ≤ 49 916` and `|x| ≤ 82 683`: all of
them are computed in at least 32 bits, in particular `x`, whose excess would vanish in 16.

A correction changes `s_i` by exactly `k·d_i`. A near step ends inside the band, on one of its
`k` central values. A far step goes one and a half times the way to the centre and may end
outside. A constraint is **settled** by its examination if every sum, after its correction
where it had one, is inside its band. The 32 output columns never interact in the arithmetic.
An implementation may process constraints that share no row in any order or in parallel, and
may skip a constraint that was settled when it was last examined and none of whose rows
changed since; both are observationally identical to the loop above.

**Invariant of committed weights.** A writer guarantees that at the committed weights every
sum of every constraint of the last commit is inside its band. It follows that every
constraint reads back exactly (2.2). The converse does not follow for target bytes 0 and 255,
which are also read from sums beyond their bands: training and skipping go by the band, never
by what is read. An incremental commit may treat constraints that are unchanged since the
previous commit as settled. (A file whose sums violate the invariant was not written by a
conforming writer. Its content reads exactly, but the weights of the next incremental commit
are then not determined by this text.)

## 3. Cells: payload layouts

All payloads are exactly 24 bytes. Bytes not assigned below MUST be zero; a live cell that
violates a MUST is reported as corruption.

| cell | payload |
|---|---|
| ROOT | `"NDB1"` (4) ‖ `u32 n_entities` ‖ `u64 n_cells` ‖ `u32 n_scrubbed` ‖ `u32 0` |
| ENTITY HEADER | `u32 slot` ‖ `u32 n_attrs` ‖ 16 zero bytes |
| FACT HEADER | `u32 slot` ‖ `u8 type` ‖ `u8 0` ‖ `u16 L` ‖ 16 inline bytes |
| string record, chunk 0 | `u16 L` ‖ first `min(L,22)` bytes of the string, zero padded |
| string record, chunk c ≥ 1 | bytes `[22 + 24(c−1) : …]` of the string, up to 24, zero padded |
| VALUE chunk c ≥ 0 | bytes `[16 + 24c : …]` of the string value, up to 24, zero padded |

String records (entity ids and attribute names) have `1 + ceil(max(0, L − 22) / 24)` chunks.

| type | meaning | `L` | inline |
|---|---|---|---|
| 1 | INT (64-bit signed) | 8 | `i64` in bytes 0..7, bytes 8..15 zero |
| 2 | STR (UTF-8) | byte length, 0 … 65535 | first `min(L,16)` bytes; the rest in `ceil(max(0, L−16)/24)` VALUE chunks |
| 3 | NULL | 0 | zero |

`n_cells` counts all live cells including ROOT. `n_scrubbed` counts cells scrubbed since
the last rebuild.

## 4. Addresses and digests

A live cell's digest is `HMAC(K_addr, address)`:

| cell | address bytes |
|---|---|
| ROOT | `0x52` |
| ENTITY SLOT `i`, chunk `c` | `0x45 ‖ u32 i ‖ u16 c` |
| ENTITY HEADER of `id` | `0x48 ‖ id` |
| ATTRIBUTE SLOT `j` of `id`, chunk `c` | `0x41 ‖ u16 len(id) ‖ id ‖ u32 j ‖ u16 c` |
| FACT HEADER of `(id, attr)` | `0x46 ‖ u16 len(id) ‖ id ‖ attr` |
| VALUE chunk `c` of `(id, attr)` | `0x56 ‖ u16 len(id) ‖ id ‖ u16 len(attr) ‖ attr ‖ u16 c` |

Domain limits: `id` and `attr` are 1 … 255 bytes of well-formed UTF-8 containing no code
point below U+0020 and none in U+007F … U+009F. String values are 0 … 65535 bytes of
well-formed UTF-8 (any scalar value). Well-formed means: shortest form, no surrogates, at
most U+10FFFF. No normalization, case folding or trimming is ever applied; identity is byte
equality.

**Filler cells** keep the memory in the superposed regime at any size. They carry no
information and are not live:

```
F        = D / 4
n_fill   = max(0, F − n_cells)
filler i (0 ≤ i < n_fill):  digest = HMAC(K_fill, 0x00 ‖ u32 i)
                            target = HMAC(K_fill, 0x01 ‖ u32 i);
                            if open(digest, target) is valid, flip bit 0 of target[31]
```

## 5. Structure and its invariants

The *live set* is the set of cells reachable as follows; it is the entire archive.

```
ROOT                                             → n = n_entities
for i < n:        string record at ENTITY SLOT i → id_i
                  ENTITY HEADER of id_i          → (slot, m) with slot == i
for j < m:        string record at ATTRIBUTE SLOT j of id_i → attr_ij
                  FACT HEADER of (id_i, attr_ij) → (slot, type, L, inline) with slot == j
                  VALUE chunks 0 … ceil(max(0, L−16)/24) − 1   (type STR only)
```

Invariants: every cell above opens as valid and is well formed; ids are pairwise distinct;
attribute names are pairwise distinct within an entity; back-pointers match (`slot == i`,
`slot == j`); `ROOT.n_cells` equals the number of cells visited; digests of live cells are
pairwise distinct (a violation is an error, never assumed away).

### 5.1 Existence tests (the only ones allowed)

```
entity_exists(id):  h = open(ENTITY HEADER of id); if invalid → absent
                    if h.slot ≥ ROOT.n_entities → absent
                    if string record at ENTITY SLOT h.slot ≠ id → absent
                    → present, with m = h.n_attrs
fact_lookup(id, attr): requires entity_exists(id)
                    f = open(FACT HEADER of (id, attr)); if invalid → absent
                    if f.slot ≥ m → absent
                    if string record at ATTRIBUTE SLOT f.slot of id ≠ attr → absent
                    → present; decode value (VALUE chunks MUST be valid)
```

A string record read at a slot below the corresponding count MUST be valid and well formed
(otherwise: corruption). Cells at digests outside the live set have unspecified contents
and are never trusted: existence is decided by the two tests above, not by tag validity.

## 6. Mutations (incremental layout)

Let `n = ROOT.n_entities`; for an entity let `i` be its slot and `m` its attribute count.
Preconditions are evaluated on the committed state plus the mutations already staged.

* **create entity `id`** (must be absent): write string record `id` at ENTITY SLOT `n`;
  ENTITY HEADER of `id` = `(n, 0)`; `n ← n + 1`.
* **set fact `(id, attr) = v`**, entity absent: create the entity as above, then continue.
* **set fact**, fact absent: `j = m`; write string record `attr` at ATTRIBUTE SLOT `j`;
  FACT HEADER = `(j, v)`; VALUE chunks; ENTITY HEADER = `(i, m + 1)`.
* **set fact**, fact present at slot `j` with a different value: FACT HEADER = `(j, v)`;
  write the new VALUE chunks; erase old VALUE chunks beyond the new count. (Same value:
  nothing is staged.)
* **delete fact** at slot `j`: erase FACT HEADER, its VALUE chunks and the chunks of
  ATTRIBUTE SLOT `j`. If `j ≠ m − 1`: let `last` be the name at ATTRIBUTE SLOT `m − 1`; erase
  that record; write `last` at ATTRIBUTE SLOT `j`; rewrite FACT HEADER of `(id, last)` with
  `slot = j`. ENTITY HEADER = `(i, m − 1)`. An entity with `m = 0` continues to exist.
* **drop entity**: delete all its facts' cells (FACT HEADER, VALUE chunks, ATTRIBUTE SLOT
  records); erase its ENTITY HEADER and the chunks of ENTITY SLOT `i`. If `i ≠ n − 1`: let
  `last` be the id at ENTITY SLOT `n − 1`; erase that record; write `last` at ENTITY SLOT `i`;
  rewrite ENTITY HEADER of `last` with `slot = i`. `n ← n − 1`.

Within a transaction the final state of each address wins.

**Staging limit.** A *cell change* is an address with a staged write or erasure. Let `c` be
the number of cell changes already staged and `w` the number of cell writes and erasures of
the mutation, each counted whether or not its address already has a staged change; a change
of `n` is one write of ROOT, and a set fact that creates its entity writes the ENTITY HEADER
once. With `rc(x) = 1 + ceil(max(0, len(x) − 22) / 24)` and `vc` = the number of VALUE chunks
of a value (0 unless STR), `w` is

| mutation | `w` |
|---|---|
| create entity | `rc(id) + 2` |
| set fact, fact absent | `rc(attr) + vc(v) + 2`, plus `rc(id) + 1` if the entity is created |
| set fact, fact present | `1 + max(vc(old), vc(v))` |
| delete fact | `rc(attr) + vc + 2`, plus `2·rc(last) + 1` if `j ≠ m − 1` |
| drop entity | `rc(id) + 2` + the sum over its facts of `rc(attr) + vc + 1`, plus `2·rc(last) + 1` if `i ≠ n − 1` |

The preconditions of the mutation are evaluated first (so a statement
that would stage nothing is answered for what it is); then, if `c + w > 2 097 152`, the
mutation is refused as a whole: nothing of it is staged, the transaction stays open with
what it holds, and the statement counts as refused (section 9).

### 6.1 Canonical layout (used by every rebuild)

Entities sorted ascending by the digest of their ENTITY HEADER address get slots
`0 … n−1`; within an entity, attributes sorted ascending by the digest of their FACT HEADER
address get slots `0 … m−1`; `n_scrubbed = 0`. Digests are taken under the keys of the new
epoch, so the order reveals nothing about the names.

## 7. Commit

`g` is the committed generation, `e` the committed epoch, `rho` the committed size,
`rho_max ≤ 15` the largest size the operator allows (default 15).

```
0. Check that `path` still holds the image this session loaded or last wrote (same header
   and MAC). If it holds anything else, or nothing: REJECT, and the session gives no
   further answers (it describes a superseded archive). If the file cannot be read at all
   (as opposed to holding something else), after a few attempts: REJECT; nothing is
   written and the session continues on its committed model.
1. new_live = cells reachable (section 5) in the committed state plus staged mutations,
              as (digest → target); ROOT is recomputed in step 4.
   old_live = cells reachable in the committed state (needed only if a cell was erased)
   scrub    = digests in old_live but not in new_live
   s        = committed ROOT.n_scrubbed + |scrub|
2. If nothing would change (new_live equals the committed live set once ROOT is recomputed
   with n_scrubbed unchanged, scrub is empty) and neither VACUUM nor REKEY was requested:
   UNCHANGED. Nothing is written; the generation stays g.
3. mode = REBUILD  if VACUUM, REKEY or the canonical option was requested,
                   or |new_live| > floor(D / 2),
                   or s > floor(|new_live| / 2) + 64,
                   or |new_live| + |scrub| + max(0, D/4 − |new_live|) > floor(5·D / 8),
                   or s ≥ 2^32
          else INCREMENTAL
4. INCREMENTAL (keys of epoch e, size rho):
       ROOT = ("NDB1", n, |new_live|, s, 0)
       constraints = new_live
                   ∪ { (d, scrub_target(d)) : d ∈ scrub }
                   ∪ fillers 0 … max(0, D/4 − |new_live|) − 1                    (section 4)
       train from the committed weights (2.4); on FAIL continue with REBUILD at rho' ≥ rho
   REBUILD (keys of the new epoch e' = g + 1; after REKEY also a new salt and master):
       cells = canonical layout (6.1) of the logical content, ROOT.n_scrubbed = 0
       if |cells| > floor(k·2^rho_max / 2): REJECT (capacity exhausted)
       rho' = smallest rho ≥ 1 with |cells| ≤ floor(k·2^rho / 2); after a failed
              incremental attempt, not smaller than the committed rho (even if the
              operator now allows less)
       constraints = cells ∪ fillers 0 … max(0, k·2^rho'/4 − |cells|) − 1
       train from zero weights; on FAIL retry with rho' + 1 while rho' < rho_max, else REJECT
   scrub_target(d) = HMAC(K_scrub, d); if it opens as valid, flip bit 0 of byte 31.
   ("Bit 0" is the least significant one, here and in section 4.)
   If two constraints of one training run have the same digest: REJECT.
5. Verify the candidate weights with the ordinary read path:
       every constraint reads back bit-exactly;
       a full traversal (section 5) succeeds and visits exactly the digests and targets of
       the intended live set (new_live, or the canonical cells after a rebuild);
       no scrubbed digest and no filler opens as valid.
   Any failure: REJECT.
6. Create path.tmp (it must not exist: section 8) = header (generation g + 1, epoch e or e')
   ‖ weights ‖ MAC; flush it to stable storage (fsync / FlushFileBuffers); read it back and
   check the MAC. A failed write or flush: REJECT.
7. Repeat check 0, with the same two outcomes; in both delete path.tmp first.
8. Atomically replace path by path.tmp (POSIX: rename, then flush the directory;
   Windows: MoveFileEx with REPLACE_EXISTING and WRITE_THROUGH, retried on a sharing
   violation). **The commit point is the success of this replace.** If the call reports
   failure, read back the header and MAC of path: the new image means COMMITTED, the old
   image means REJECTED, anything else is an archive error. From the moment the replace is
   attempted until the old image has been seen in place, no failure of any kind may be
   answered as "the archive is unchanged".
9. COMMITTED: generation g + 1; the candidate becomes the committed model. If the flush
   of the directory after the replace fails or cannot be attempted, or the replace call
   reported an error although the new image is in place, the commit stands and its result
   says "durability not confirmed".
```

REJECT at any step leaves the file and the committed in-memory model untouched, removes
path.tmp if it was written, and discards the staged mutations. Staged mutations, the
live-set, training and verification tables, file buffers, and superseded or rejected weight
arrays are overwritten before their memory is released; between statements a process holds
the keys, the committed weights (with the header and MAC of their file image) and, inside
a transaction, the staged cells. (The command-line program additionally holds, for the
whole session, the new passphrase of a later REKEY when that was supplied through the
environment, and up to 64 KiB of redirected input that it has read ahead.)

## 8. File

```
offset  size  field
0       8     magic  "NDBWGT02"
8       4     u32 header_len = 128
12      4     u32 k = 32
16      4     u32 rho
20      4     u32 outputs = 32
24      4     u32 weight_bits = 16
28      4     u32 band = 128
32      4     u32 kdf_logN
36      4     u32 kdf_r = 8
40      4     u32 kdf_p = 1
44      4     u32 flags = 0
48      8     u64 generation
56      32    salt
88      8     kcv
96      8     u64 epoch
104     24    zero
128     D·64  weights, row-major (32 per row), each a signed 16-bit integer in two's
              complement, least significant byte first
…       32    mac = HMAC(K_file, all preceding bytes)
```

Opening, in this order. The path must name a regular file: a path whose last component is
a symbolic link (on Windows: any reparse point) or anything else that is not a regular file
is refused, because the side files are named after the path and a commit would replace the
link, not the file behind it. Before any key derivation or large allocation, and before
anything is created next to the file: file length at least 160; magic; `header_len = 128`;
`k = 32`; `1 ≤ rho ≤ 15`; `outputs = 32`; `weight_bits = 16`; `band = 128`;
`10 ≤ kdf_logN ≤ 18`; `kdf_r = 8`; `kdf_p = 1`; `flags = 0`; reserved bytes zero;
`1 ≤ epoch ≤ generation`; file length exactly `128 + D·64 + 32`. Any violation: *not an
archive, or damaged* (not an archive error); if the magic is `"NDBWGT01"` the message says that
the file is an archive of format v1. Then the session lock is taken and the file is
read again under it, with the same checks. Then derive the keys: `kcv` mismatch → *wrong
passphrase, or the salt / key-derivation fields were altered*; MAC mismatch → *corrupted
or tampered*; a weight equal to −32768 → corrupt; then the ROOT cell is read, and if it does
not open or is malformed the open fails as an archive error. Only after the file is
authenticated is `path.tmp` examined (see below).

`state_id` = the first 8 bytes of the MAC, shown as 16 lower-case hex digits (and accepted
in either case). It commits to the header, the generation and every weight; it is printed
at creation, at open and after every commit so that a caller can later require exactly
that state.

The created (empty) archive has `generation = 1`, `epoch = 1`, `rho = 1`, and its live set is
exactly the ROOT cell (plus 15 fillers). Its weights are those of the REBUILD branch of
section 7, step 4, for a content without entities and `e' = 1`: trained from zero.

Side files. `path.lock` is an empty regular file on which the process holds an exclusive
operating-system lock for the whole session; its mere existence means nothing and it is
never truncated or deleted. Anything else of that name (a non-empty file, a link, a
directory) is foreign: the open fails, and not as "in use". `path.tmp` exists only during a
commit (same format). Something found at that name is deleted only if it is recognisably
the remains of an interrupted commit of this archive: a regular file that is empty; or one
that is shorter than 128 bytes and agrees with the magic on its first min(8, length)
bytes; or one whose 128-byte header passes every check above and which is shorter than
that header says; or a complete image (header valid, length exact; its MAC is not checked)
whose generation is the committed generation + 1 (for a creation: generation 1). It is
examined and then removed by name: what another program puts there between the two is not
protected. Anything
else at that name (a file longer than its header says, another generation, any other
content, a directory, a link) is left untouched and blocks open, create and commit until it
is moved away; so does a leftover that cannot be removed. A path whose name ends in `.tmp`
or `.lock` (ASCII case-insensitive), and on Windows one that ends in a dot or a space, is
refused. Nothing else is ever written.

Creation never replaces anything that already has the name: the finished file takes its
name through an operation that fails if the name exists (where the file system offers
none, a check immediately followed by the rename).

Access rights (POSIX). A created archive and its lock file are private to their owner
(mode 0600). Every commit writes a new file; it takes the permission bits and the group of
the file it replaces, and its owner when the process may set it (group bits are dropped if
the group cannot be kept). A lock file created when an existing archive is opened takes the
archive's permission bits and group, plus read and write for its owner; a lock file that
the process may only read is opened for reading, which is enough to hold the lock. A commit
is REJECTED if the archive file is not writable for the
process, although the directory would permit the replace. The lock belongs to the name: a
second hard link (or, on Windows, an 8.3 short name) is another name and is not excluded,
and a commit through one hard link leaves the other at the previous state.

## 9. Statements

One statement per line; the statements are listed in the README. What every implementation
must share:

* Lexical rules. A line is well-formed UTF-8 of at most 1 048 576 bytes, without its
  terminator (a line feed, optionally preceded by a carriage return); on the first line of
  redirected input a leading U+FEFF is removed and does not count. Input that ends without a
  line feed ends in the middle of a line: that line is `INVALID` and is not executed, since
  its end may be missing. If what follows the last line feed is only a carriage return, or on the
  first line of redirected input only a U+FEFF, with or without a carriage return after it,
  there is no further line. A line whose first non-blank character is
  `#` is a comment. Tokens are separated by spaces and tabs; any other code point below
  U+0020, and U+007F, is invalid, also inside quotes. Symbols are `( ) , ; = < > <= >= !=`.
  A bare word is a maximal run of bytes that are not blank, a double quote, a symbol
  character or a control character. A quoted literal uses the escapes `\\ \" \n \r \t \0` and
  `\u{h}` (1 to 6 hexadecimal digits of either case naming a Unicode scalar value); any
  other escape is invalid. Keywords are recognised only as bare words, ASCII
  case-insensitively; `QUIT` = `EXIT`, `DEL` = `DELETE`, `INTEGER` = `INT`, `STR` =
  `STRING`. One trailing `;` is ignored. A terminal delivers lines only up to its own
  limit; a line that arrives at that limit is refused as possibly cut.
* Every result is one or more lines; the first begins with a status word (`OK`,
  `NOT_FOUND`, `EXISTS`, `UNCHANGED`, `STAGED`, `COMMITTED`, `REJECTED`, `INVALID`,
  `ARCHIVE_ERROR`). The status word and the data are normative; the wording around them,
  and the elapsed time in a `COMMITTED` line, are not.

* Queries read the committed model only. Inside a transaction, staged mutations are never
  visible to queries, and every query result says how many staged operations it excludes.
* Preconditions of a mutation (exists / does not exist / same value) are evaluated on the
  committed state plus the mutations already staged. A statement that is refused stages
  nothing and does not end the transaction (one exception, lack of memory: see `REJECTED`
  below); `COMMIT` reports, whatever its outcome, how many
  operations were staged and how many statements were refused (a count of zero refused
  statements may be omitted). Refused statements are those answered `INVALID`, `EXISTS` or
  `REJECTED`, and mutations answered `NOT_FOUND`, between `BEGIN` and `COMMIT`, whatever kind
  of statement they were; a statement answered `UNCHANGED` is neither staged nor refused.
* `REJECTED` means that nothing was acquired: a commit failed (capacity, training,
  verification, saving, a read-only or unreadable file), or a statement would exceed the
  staging limit of section 6 or the limit of 2^32 − 1 entities or attributes of one entity.
  A statement that cannot be executed for lack of memory, a query included, is also
  answered `REJECTED`: the archive is unchanged, and an open transaction is discarded as a
  whole and the answer says so. If memory runs out after the replace of section 7 step 8
  was attempted and before its outcome is known, the answer is an archive error that says
  that the file is the previous or the new state. If there is no memory even to read a line
  or to hold its answer, nothing of that line is executed, no status word is given and the
  session ends; an open transaction is discarded. Step 0 of section 7 is performed only when the commit
  procedure is entered: by `COMMIT`, `VACUUM`, `REKEY`, or by a mutation outside a transaction
  that staged something. When step 0 or step 7 finds another image at the path, the line
  starts with `REJECTED`, says that the session gives no further answers, and the session
  ends as after an archive error.
* `BEGIN`, `VACUUM` and `REKEY` are invalid inside a transaction. `ROLLBACK`, a rejected
  commit, a statement refused for lack of memory, an archive error and the end of input
  discard the staged mutations. Outside a
  transaction a mutation is staged and committed at once, and nothing stays staged
  whatever the outcome.
* "No such attribute" for an existing entity is decided only after the entity's attribute
  directory has been read and does not list the name; a listed attribute whose fact header
  does not open is an archive error. This holds for queries and for mutations alike, also
  before `SET` or `INSERT` add the name.
* Failing to open (wrong passphrase, file in use, not an archive, a foreign file in the
  way) is not an archive error; only a file that fails authentication, a model that
  violates an invariant, or an authentic file that is not the state, the archive or the
  minimum generation the caller required, is.
* Lists of entities, of an entity's attributes and of selected entities are printed in
  ascending order of the name bytes (which for UTF-8 is code-point order). The first line
  of every result states how many rows follow and, for selections, how many entities were
  undetermined.
* Every name and string value (and a statement repeated by `--echo`) is printed as a
  double-quoted literal of the input grammar, with `"` and `\` escaped. Written as an
  escape, always: every code point below U+0020 and in U+007F … U+00A0; the characters
  that show nothing of their own or reorder text, namely U+00AD, U+034F, U+061C,
  U+115F, U+1160, U+17B4, U+17B5, U+180B … U+180F, U+200B … U+200F, U+2028 … U+202E,
  U+2060 … U+206F, U+3164, U+FE00 … U+FE0F, U+FEFF, U+FFA0, U+FFF0 … U+FFFB,
  U+13430 … U+1343F, U+1BCA0 … U+1BCA3, U+1D173 … U+1D17A, U+E0000 … U+E0FFF; and
  every blank other than U+0020, namely U+1680, U+2000 … U+200A, U+202F, U+205F,
  U+2800, U+3000. U+000A, U+000D and U+0009 are written `\n`, `\r`, `\t`; every other
  escaped code point is written `\u{X}` with `X` in upper-case hexadecimal without leading
  zeros. Reading the literal back yields the same bytes. No line of output contains a raw
  line break taken from data. (Letters of different scripts that look alike are not
  covered; the `--ascii` mode, which escapes everything above U+007E, shows them.)
* Integer literals are `[+-]?[0-9]+` within the 64-bit signed range. String literals are
  always quoted. `NULL` is a value but not a comparison literal.
* `attr OP literal` is TRUE or FALSE only if the entity has the attribute and its type
  equals the literal's type; otherwise UNKNOWN. Ordering on INT is numeric, on STR
  ascending bytes. `HAS attr`, `attr IS T` and `attr IS NOT T` are FALSE when the attribute
  is absent. `AND`, `OR`, `NOT` follow Kleene's three-valued tables; an entity is selected
  iff the whole condition is TRUE. An entity whose whole condition is UNKNOWN counts once
  as undetermined; for those entities only, each comparison that was UNKNOWN is counted
  under its reason (attribute missing / value of another type).
* `COUNT` is the number of selected entities. `SUM`, `AVG`, `MIN`, `MAX` use the selected
  entities whose attribute is an INT and report how many were absent or of another type.
  `SUM` is exact. `AVG` prints the integer when exact, otherwise the reduced fraction with
  the sign on the numerator, followed by the decimal rounded half away from zero to 6
  places and labelled as exact (`=`) or rounded (`~`); a magnitude that rounds to zero is
  printed without a sign. With no integer value: `SUM = 0`, the others are undefined.

## 10. Test vectors

Every value was computed by two programs written from this text alone, independently of each
other and of the C++ program (`tools/reference/refvec.js` and `tools/reference/ref.js`; both
train by the plain loop of 2.4); they agree on all of them. The C++ program reproduces all of
them (`tests/ndb_tests.cpp`, "byte-exact agreement with the independent reference model").

Passphrase `correct horse battery staple`; salt `00 01 02 … 1f`; `kdf_logN = 10`.
`kcv = 0427e711eb162ef0`; `archive_id = 0c297aaa`. A number of passes counts the last one, without
a correction; a commit that rebuilds scrubs nothing.

| step | statements | g | epoch | rho | cells | mode, passes | scrubbed | state id | SHA-256 of the file |
|---|---|---|---|---|---|---|---|---|---|
| 0 | create | 1 | 1 | 1 | 1 | from zero, 13 | 0 | `a0fad80d1df96c5f` | `14842c3bce9c262d9cf52c25ce7ae3874cd168f961b4d25d064b61adbd71194e` |
| 1 | `BEGIN`; `SET Marco Età = 25`; `SET Marco Città = "Trieste"`; `SET Anna Età = 35`; `SET Anna note = "0123456789012345678901234567890123456789"`; `CREATE Vuoto`; `COMMIT` | 2 | 1 | 1 | 16 | incremental, 13 | 0 | `ba9d09b55c61a5e7` | `0953a8580a05ea2be959dde8878a4d9faa75ac27985aeae7a7461eb057429777` |
| 2 | `DELETE Marco Età` | 3 | 1 | 1 | 14 | incremental, 15 | 2 | `a6bc0cbc58f9c8d8` | `0b5c0e7868f47f7093f70d385d08178a0dfb4ce49df78b255d1caaab6b27986a` |
| 3 | `DROP Anna` | 4 | 1 | 1 | 7 | incremental, 15 | 7 | `f520b28455c4ff9d` | `cab5eb47377e1b808f691f21ff6efecf40a4bd015f6372c89d4cbdf770b4dcd9` |
| 4 | `VACUUM` | 5 | 5 | 1 | 7 | from zero, 13 | 0 | `1439534a0a2dfe8d` | `7e6ce09b129e285333751c88cfa7f5bec12b49e54ca785962cc750f0d95aabe4` |
| 5 | `BEGIN`; `SET e1 v = 1` … `SET e20 v = 20`; `COMMIT` | 6 | 6 | 3 | 87 | from zero, 15 | 0 | `981a5c989689f3bc` | `cc4da56ea10737aa52716e75cc8f1ef09fa87776650b0fe089d298534a03735e` |
| 6 | `BEGIN`; `DROP e1` … `DROP e18`; `SET f1 v = 1` … `SET f23 v = 23`; `COMMIT` | 7 | 7 | 3 | 107 | from zero, 19 | 0 | `9c2130670e43dc28` | `062d1b673de7b00578454557a693c88a95e4ddca6316d44cc21ba51b3d25c6eb` |
| 7 | `BEGIN`; `DROP f1` … `DROP f10`; `COMMIT` | 8 | 7 | 3 | 67 | incremental, 17 | 40 | `73b27424b4de98d1` | `acbb61c6c6ad8e870db2a9a690b4220ebc0a8f8ad5a5771b6ac307fb19b1e3e0` |

Step 6 rebuilds only because of the condition on the number of constraints in section 7,
step 3: 107 live and 54 scrubbed cells are 161, one more than `floor(5·256 / 8)`.

A second sequence from the same creation:

| step | statements | g | epoch | rho | cells | mode, passes | scrubbed | state id | SHA-256 of the file |
|---|---|---|---|---|---|---|---|---|---|
| B1 | `SET Marco Età = 25` | 2 | 1 | 1 | 5 | incremental, 13 | 0 | `2b41ccc695762175` | `2e1d2bbee2b32602ea0f88846d44bb91253764e1b246ab4bce757cca3f4f6bf1` |
| B2 | `VACUUM` | 3 | 3 | 1 | 5 | from zero, 12 | 0 | `646407b5807ea4c0` | `980f9ac485f8bbe736c61b347904dd335d804010e86af6378c544ce12670b788` |

A third sequence from the same creation (`X` stands for the id `"a name of more than twenty-two bytes"`):

| step | statements | g | epoch | rho | cells | mode, passes | scrubbed | state id | SHA-256 of the file |
|---|---|---|---|---|---|---|---|---|---|
| C1 | `BEGIN`; `SET g1 v = 1` … `SET g7 v = 7`; `COMMIT` | 2 | 1 | 1 | 29 | incremental, 17 | 0 | `87dc75a7dc3eaaf3` | `139a83aba79d16cb5411aa3aef5d69b049b2fd0b1e1e3bb605f7d126640730e6` |
| C2 | `BEGIN`; `DROP g1` … `DROP g7`; `COMMIT` | 3 | 3 | 1 | 1 | from zero, 13 | 0 | `4faae40ecc149dad` | `73de41ba1875f608596800161051809392b8004a7482c3bd50f548b8df7b8245` |
| C3 | `BEGIN`; `SET X long = "012345678901234567890123456789012345678901234567890123456789"`; `SET X empty = ""`; `SET X none = NULL`; `SET X minus = -1`; `COMMIT` | 4 | 3 | 1 | 14 | incremental, 13 | 0 | `b43c08355ba0cd88` | `b49048dc35e9b351e00d8fbcbed8063c4e7826a876bbbc66fa0fd5c6c34ce489` |
| C4 | `BEGIN`; `SET X long = "short"`; `SET X minus = 7`; `COMMIT` | 5 | 3 | 1 | 12 | incremental, 12 | 2 | `1ddf8f2fd136ec1e` | `99792cef813aac055cfcecac736a354388df11343e09236096259a16dcff284d` |
| C5 | `BEGIN`; `SET h1 v = 1` … `SET h400 v = 400`; `COMMIT` | 6 | 6 | 7 | 1612 | from zero, 21 | 0 | `8914b8c38e731563` | `e7c9d936966152961d50ac163f4527a820fdb16dcc487e8ca94d50780da43d76` |
| C6 | `SET h200 v = -200` | 7 | 6 | 7 | 1612 | incremental, 17 | 0 | `58e09615c2d679ab` | `12320e3c6a2ee9d630199d3818f3ade09dbb49161c597dcb04fad7eaa4ee3471` |

Step C2 rebuilds because the fillers count: 1 live cell, 28 scrubbed and 15 fillers are 44
constraints, more than `floor(5·64 / 8) = 40`.

The files of steps 0, B1 and B2, as written by `ref.js`, are in `tests/vectors/`.

Primitives, for the master key with bytes `200 − i` (i = 0 … 31) at epoch 1:
`kcv = 78c44f00cc655b3b`, `archive_id = 6507cd03`; the digest of the address `78 01` is
`2bf271b82184932a12671cc5c54502e9a7ff48d856c55324e456f9b6b0e43ed6`; sealing the payload
`00 01 … 17` at that digest gives
`3a647118e5c5cd3223bbf026aa4e1579deed4a1c104db88e46c4397b5ac6ae95`; its rows at `rho = 5`
are 7, 36, 69, 124, 156, 187, 212, 251, 285, 293, 320, 375, 385, 432, 471, 494, 529, 567,
584, 635, 645, 694, 727, 745, 772, 827, 845, 886, 927, 945, 982, 1006 with signs (1 =
negative, block 0 first) `01011000100011110011100100010010`; `HMAC(K_scrub, digest)` is
`eeb074d2f298466d1806e2388c81a0cb42a4f804bb0f59c28f2613b685d9bc82`.
