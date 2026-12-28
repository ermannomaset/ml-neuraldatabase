# ML Database — design, guarantees and limits

How to read the claims in this document:

| Tag | Meaning |
|---|---|
| **[proved]** | follows from the construction under the assumptions named next to it |
| **[cpp]** | measured by running the C++ program (test suite); numbers and logs in [RESULTS.md](RESULTS.md) |
| **[ref]** | computed by JavaScript models, not by this program: `tools/model/` (the author's) and models written by reviewers, which are not part of this repository; RESULTS.md section 5 lists what no test of this program reproduces |
| **[read]** | established by independent reviewers reading the code against the specification, not by execution; RESULTS.md section 4 |
| **[assumed]** | not verified by this project |

A tag is only as good as the row it points to in RESULTS.md, which also says what has
**not** been run. The few measured numbers quoted here are repeated from there; arithmetic
that follows from the format is marked *derived*.

## 1. The short answer

A neural network can serve as a reliable, structured, updatable archive, but only as a
*verified associative memory*, and at a price.

* The network is one layer of 32 neurons over a fixed, keyed, sparse input code. Each neuron
  adds up 32 weights and returns a byte: the number of the band in which the sum lies. Every
  fact enters by iterative error-correction training and is stored superposed with other facts
  in shared 16-bit weights.
* Reliability does not come from the network. It comes from what surrounds it: integer
  arithmetic (a read is bit-reproducible), exhaustive read-back before every commit (what is
  committed has been seen to read back), and a structure stored *in* the weights that turns
  "does this exist?" into a deterministic test instead of a confidence score.
* The price: 128 to 256 bytes of weights per stored cell of 32 bytes, several passes over the whole
  archive for every commit, and no compression. Section 9 separates what is inherent from
  what is this implementation.

The network does not generalize, and that is deliberate: for arbitrary facts, generalizing
*is* inventing.

**What is neural here and what is not.** Neural: units that add weighted inputs; weights
obtained only by repeated error-driven corrections over many passes; every stored byte spread
over 32 weight rows that it shares with other cells. The spreading is not redundant: a cell
needs all of its 32 rows (3.2). Not neural: the input code (a keyed
hash, not learned), existence tests, structure, integrity, queries — ordinary code that
reads *through* the network and would work over any key-value store. In data-structure
terms the memory is a keyed, hash-addressed, additive associative memory of the CMAC /
sparse-distributed-memory family. Its units are linear with a 256-level read-out, its
training rule is the delta rule of Widrow and Hoff (1960), and what is trained is a sparse
system of linear equations: in numerical analysis the same procedure is called Kaczmarz's
iteration. Nothing is generalised and no representation is learned. Section 3.2 gives the
measurable properties that distinguish it from a table.

**The previous version.** Up to format v1 the network had 256 neurons that returned one bit
each and 8-bit weights. It stored every bit redundantly and needed four times the space. The
change, its reasons and its prices are in [BYTE-NEURONS.md](BYTE-NEURONS.md).

## 2. Conflicts in the requirements, and how each is resolved

The project started from a list of requirements written by its author: facts are acquired only by
training and live only in learned parameters, with no table, index or key list beside them; answers
are exact and nothing is invented; absent is told apart from zero, empty and NULL; facts can be
changed and deleted without altering others; a crash loses nothing that was acknowledged; the
content is unreadable without the program and its key; costs are stated honestly. Some of them pull
in opposite directions, and the quotations below are from that list, shortened.

None of these is resolved by changing the meaning of a word; where a requirement cannot be
met, section 10 says so.

| # | Conflict | Resolution |
|---|---|---|
| C1 | "No list of keys" vs "list all entities". A structure that can enumerate its keys contains them. | Keys are stored, but only **inside the parameters**, as learned content: the directory is itself a set of cells in the weights. Whoever can run the model with the key can list them; that is what enumeration means. |
| C2 | "Data only in learned parameters" vs "exact values, no invented answers". | Outputs are never trusted on their own: existence is decided by mutual back-pointers between learned cells (4.3), integrity by a keyed tag. |
| C3 | "Arbitrary data" vs "a network". | Capacity is finite and declared; arbitrary data are incompressible, so parameters ≥ data. |
| C4 | "A change must not alter other facts" vs superposition. | Non-interference is not assumed, it is **checked**: every commit rebuilds the list of live cells from the weights and re-reads all of them from the candidate weights. During a commit a complete temporary table of sealed cells exists in memory (within the allowance for temporary reconstruction during an update); it is overwritten before the commit is reported. |
| C5 | "Deleted means gone" vs incremental learning. | Two operations with different, stated guarantees: incremental delete and VACUUM (section 5). |
| C6 | "Only the program can interpret the weights". | Not achievable, not claimed. Protection is bound to a passphrase (section 7). |
| C7 | "No recoverable temporary copies". | Best effort inside the process only (7.4). |
| C8 | "Usable within declared limits" vs no proof that training succeeds. | Safety is proved (a failed training commits nothing); success inside the operating range is measured, not proved (4.1). A valid change can therefore end in `REJECTED`. |
| C9 | Byte-exact determinism vs hiding update patterns. | Within one key epoch, a holder of several file versions can link cells across versions (7.2). A rebuild starts a new epoch and breaks the link, except between diverged copies rebuilt at the same generation; `--canonical` rebuilds at every commit. |
| C10 | No redundancy outside the weights vs telling "absent" from "damaged". | Exact under the assumption that memory is intact after open (A4); beyond it, section 4.5 says what is and is not detected. |

## 3. Architecture

```
 statements ──► parser ──► engine (entities / attributes / values, transactions, queries)
                               │  reads and writes fixed-size CELLS at ADDRESSES
                               ▼
                 cell codec: seal / open (keyed, deterministic, authenticated)
                               ▼
                 neural memory:  address ──keyed PRF──► 32 signed input units
                                 32 outputs of one byte = 24 payload bytes + 8 tag bytes
                               ▼
                 one file: header · weights · MAC      (nothing else is persistent)
```

**Neural memory.** `D = 32·2^rho` input units, 32 output neurons, 16-bit weights, no hidden
layer, no bias. An address activates exactly 32 inputs (one per block, each with a sign),
chosen by HMAC-SHA-256 under a secret key. Each output byte is read from an integer sum: 256
bands of width 128 cover the sums from −16 384 to 16 383.

**Training.** An integer delta rule with a dead zone: nothing is done while the sum of a neuron
lies in the band of its target; otherwise all 32 weights of the cell get the one step that
brings it back. From far away the step is one and a half times as long as needed, which
halves the number of passes (over-relaxation) [ref: 52 against 26 at load 0.5]. Each weight
ends as a signed sum of the corrections of every cell that shares its row.

**Cells.** The unit of storage is a 24-byte payload at an address. Longer values span
several cells. The codec encrypts and authenticates each payload under keys derived from
the passphrase, so the trainer only ever sees pseudo-random targets.

**Filler cells.** If fewer than `D/4` cells are live, the trainer adds key-derived filler
patterns up to that number. They carry no information and can never be reached or opened;
they exist so that at *any* size, including the empty archive, each weight row is shared by
several trained patterns (derived: on average `32·¼ = 8` or more). Without them a tiny
archive would hold each sealed cell as a plain scaled copy in its 32 rows.

**Key epochs.** The six keys that determine rows and sealed targets depend on an epoch
number stored in the header. Every rebuild (VACUUM, growth, `--canonical`, REKEY) starts a
new epoch equal to its generation, so the cells of two files of one line of history that a
rebuild separates are unrelated. The epoch contains nothing random: two copies that **diverged**
from a common ancestor (a restored backup, a synchronisation conflict, a file rolled back by
somebody else) and are then rebuilt at the same generation use the same cell keys, and equal
content even gives identical files (RESULTS.md 2.2). Only REKEY, which draws a new salt, separates
such copies.

**Engine.** A conventional data-structure layer whose nodes live in the weights: root cell,
directory of entity ids, a header per entity, a directory of attribute names per entity, a
header per fact, value chunks.

### 3.1 Why this network and not a deep one trained by back-propagation

| Property an archive needs | 1 layer of linear units, read in bands, on a keyed sparse code | MLP + SGD (the original prototype, scaled) |
|---|---|---|
| A failed training is always detected and never committed | yes [proved, 4.1] | possible with the same read-back, but nothing bounds the retries |
| Training succeeds whenever a solution exists | for the idealised rule only [proved]; for the shipped rule, success in the operating range is [cpp] | no guarantee (non-convex) |
| Cost of one read | 32 × 32 additions and 5 HMACs, independent of archive size | all parameters |
| Bit-reproducible inference | integers only | needs fixed-point re-engineering |
| Capacity knob | rows; at most one cell per row can be stored, twice the operating load; training slows down before that; a failure is detected [cpp] | architecture-dependent |

Depth would add generalization and compression of *regular* data; an archive of arbitrary
facts can use neither. The choice is the simplest network for which a failed training is
provably detected, with everything else moved into verification. That an unseen key cannot
yield a valid cell except by chance is a property of the keyed codec (4.4), not of the
architecture: a deep network trained on the same sealed targets would have it too.

### 3.2 Is it a table with another name? Measurable answers

The honest position: the memory *is* a hash-addressed additive structure, and the engine
would run unchanged over any key-value store. What the requirement asks — that information
enters only through training of shared parameters and that no record has a place of its
own — is checked by measurable properties, reported in RESULTS.md 2.3 for the two ends of the
operating load [cpp]:

* **T1** writing every cell once, without looking at what is there, stores no cell;
* **T2** almost no input row is used by exactly one cell, and a single addressed weight says little about the stored byte (correlation 0.30 at load 0.25, 0.18 at 0.5);
* **T3** inserting one cell makes all the others need corrections and changes 84 to 92 % of all weights (at 8 192 rows; in the largest networks 84 to 91 % of the cells [ref]);
* **T4** a cell cannot be read from part of its rows: with one of the 32 rows missing no cell is exact, but the bytes that come out are near the stored ones (6 to 10 of 256 levels away on average);
* **T5** training approaches the stored bytes gradually: their average distance, 64 levels in an untrained network, is 42, 26, 11, 2, 0 after 1, 2, 4, 8, 16 passes at load 0.5. No cell is exact in the
  first third of the training, about half of them are after 16 of 26 passes.

Stated plainly, so that nothing is overclaimed:

* **Nothing is redundant.** Each of a cell's 32 rows is necessary to it and none is sufficient.
  The previous version could read most cells with a row missing; this one cannot. No guarantee
  of section 4 uses redundancy; the requirements do not ask for it.
* **What training computes is the solution of a linear system.** From zero, the weights end
  very close to its smallest solution (0.3 to 0.4 % away [ref]), and a direct solver, without
  any training, would give weights that also read every cell [ref]. The format defines the weights as the result
  of the training rule, not of a solver.
* **The difference from a solved code.** A structure of XOR equations would store the same data
  in a quarter of the space again, and T1 to T4 would not tell it apart from this network
  [ref]. The difference is T5: here an error has a size, so a correction that looks at one
  cell reduces a global quantity (4.1) and passes converge. Over XOR a correction repairs one
  cell, breaks others and nothing decreases [ref]: such a structure can only be solved for.
* A row that happens to serve a single cell gives that cell's bytes roughly (how rare such rows
  are is measured); without fillers a cell alone would leave an exact scaled copy of itself in
  each of its rows. The filler patterns, not the data, are what guarantee superposition in a
  small archive.

## 4. What is guaranteed, and under which assumptions

**Assumptions.**
A0 the implementation conforms to FORMAT.md (evidence: the tests, and files and state ids
that agree byte for byte with two independently written implementations of FORMAT.md on every
vector of its section 10 [cpp]; RESULTS.md says how far this reaches).
A1 hardware and compiler execute integer arithmetic correctly.
A2 HMAC-SHA-256 is unforgeable and the passphrase is not guessed.
A3 the file system's replace is atomic (a) and flushed data survive power loss (b).
A4 the process memory holding the weights is intact after open.
A5 no other program replaces the file during a session (a replacement is detected by the
next commit procedure, which compares header and authentication code [cpp]; a session that
only reads never notices).

### 4.1 Training

[proved, no assumption beyond A1] The training loop always halts (at most 500 passes).
If it reports SUCCESS, every constraint was evaluated on the final weights in the last pass
and all of its 32 sums were inside the bands of their targets, so every cell decodes to its
target. If it reports FAIL, the candidate weights are discarded and nothing is committed.

[proved, for the idealised rule only: no weight bound, no pass limit] For one neuron, let
`a_c` be the input vector of constraint `c` and `y_c` the centre of its band, and suppose real
weights `w*` with `a_c·w* = y_c` for all `c` exist. They do when the input vectors are linearly
independent, which requires at most as many constraints as rows. A correction by `m` turns the
distance `e = y_c − a_c·w` into `e' = e − 32m` and changes `‖w − w*‖²` by `−(e² − e'²)/32`. A
near step starts at `|e| ≥ 64` and ends at `|e'| ≤ 16`; a far step starts at `|e| ≥ 81` and ends
at `|e'| ≤ |e|/2 + 16`. Either way `‖w − w*‖²` falls by at least 105, so the number of corrections
is finite. This holds from any starting weights, so it covers incremental commits too.

Not proved: that the shipped rule (16-bit weights, 500 passes) succeeds whenever a solution
exists. The bound above is far larger than 500 passes. Inside the operating range (at most
one live cell per two rows, and at most five constraints per eight rows in an incremental
commit) success is an observation [cpp], and a failure leads to a retry on a larger network
or to `REJECTED`. At the largest allowed size there is no larger network to fall back on.
More constraints than rows were never stored in any instance tried [cpp]: that many equations
have no common solution in general, and the attempt ends at the limit of 500 passes or of the
weights.

### 4.2 Exact read-back of committed facts [proved under A0–A5]

1. A read is a pure function of (weights, key, address): integer additions, comparisons and
   HMAC-SHA-256.
2. Before a commit is reported, every cell of the intended live set has been read from the
   candidate weights with that same function and compared bit for bit: the structure is
   traversed from the root, every cell it reaches is compared, and it must reach exactly the
   intended ones.
3. The file holds those weights under a MAC, verified at open.

So every later read of a committed fact returns exactly the committed value.

### 4.3 No invented facts, complete lists [proved, given 4.2]

Untrained addresses behave like uninitialized memory, so the structure is the one designed
for uninitialized memory (a sparse set with mutual back-pointers):

* `entity_exists(id)` accepts only if the header at `H(id)` names a directory slot below
  the entity count whose stored string equals `id`. Directory slots below the count are
  live cells and by 4.2 hold exactly the committed ids. An absent id can therefore never be
  accepted, whatever the network returns at `H(id)`. No probability is involved.
* The same holds for `(id, attr)` through the entity's attribute directory.
* Listings walk the directories and return exactly the committed set. A live cell that
  fails to open aborts the listing with an archive error; a partial list is never printed.

Deleted facts are absent for the same reason (unreachable), not because the network forgot.

No ordinary state of the archive contains a valid cell at an address that is not live
(removed cells are overwritten and that is verified), so these checks are exercised by
forging such cells: perfectly sealed headers that name a wrong slot, or one beyond the
count, are stored behind the engine's back and are not believed by any read, listing or
mutation [cpp].

### 4.4 The role of the 64-bit tag

Tags are not what makes existence sound (4.3 is). They (a) make an absent lookup cost one
read: a never-sealed address opens as valid with probability 2^-64 per distinct output
value in the random-function model [assumed model; the rates measured at 8 and 12 bits
agree with it, cpp], and even then 4.3 rejects it; (b) turn damage to a cell *reached through a
directory* (root, directory records, value chunks, and headers during listings and commits)
into a detected error instead of a wrong value; (c) are the synthetic IV of the cell
encryption.

### 4.5 Outcomes that are never confused

| Outcome | When | Printed as |
|---|---|---|
| value | the fact is committed | `OK` |
| absent | the entity or attribute is not in the committed archive (for a mutation: not in the committed state plus what the open transaction has staged, and the answer says so) | `NOT_FOUND` |
| invalid request | syntax, encoding, range, type | `INVALID` |
| unreliable archive | failed authentication, a live cell that does not open, a broken invariant; at open also an authentic file that is not the state, archive or generation the caller required | `ARCHIVE_ERROR`; no further answers |
| acquired | trained, verified, written, renamed | `COMMITTED` (with "durability not confirmed" when the rename could not be confirmed as flushed) |
| not acquired | a commit failed (capacity, training, verification, saving, a read-only or momentarily unreadable file), a statement would exceed the staging limit, or memory ran out during it (an open transaction is then discarded, and the answer says so); the archive is unchanged | `REJECTED` |
| not acquired, session over | the commit procedure found another file at the archive's path | `REJECTED`, saying that the session gives no further answers; the session then ends as after an archive error (exit status 5) |
| not known | memory ran out between the attempt to replace the file and its confirmation; the replace leaves the previous or the new state | `ARCHIVE_ERROR` saying exactly that; the generation and state id at the next open tell |
| staged only | inside a transaction | `STAGED` |
| nothing to do | the request changes nothing (generation unchanged) | `UNCHANGED` |
| refused duplicate | `INSERT` / `CREATE` of something present | `EXISTS` |
| cannot open | wrong passphrase; held by another process; not an archive (wrong length included), a symbolic link, a foreign file in the way, a lock file that cannot be made | `WRONG_PASSPHRASE`; `IN_USE`; `CANNOT_OPEN` (none is an archive error; each has its own word [cpp]) |

Absent is never rendered as `0`, `""` or `NULL`; `NULL` is a value type of its own.

**Absence under memory damage (outside A4).** Every sum may lie at the edge of its band, so even
a small change of one weight can make a cell unreadable; the previous version tolerated small
changes. A point lookup starts at a header reached by
key; if that header's weights are damaged in memory, the lookup cannot tell it from an
untrained address. What the implementation does about it: "no such attribute" is decided
only after the entity's attribute directory has been read and does not list the name, in
queries and in mutations alike, so a damaged *fact* header ends in an archive error from
every path [cpp]; a damaged *entity* header is still reported as "no such entity" by a
point lookup [cpp: shown to happen], while a complete listing notices it. `VERIFY` and the
`--confirm-absence` option re-authenticate the weights in memory against the file's MAC,
which detects any change [cpp]. A wrong *value* was never returned in any damage
experiment [cpp], and every malformed cell that was tried ended in an archive error [cpp].

## 5. Updates

Every change is staged, then committed (FORMAT.md 7): build the new live set from the
weights and the staged changes; train a *copy* of the weights; verify the copy by a full
traversal that compares every live cell bit for bit and by reading back the overwriting and
filler patterns; write a temporary file, flush it, read it back; check that the
archive file is still the one this session knows; replace it atomically.

**The commit point is the success of the replace.** Before it, any failure prints
`REJECTED`, leaves file and memory unchanged and leaves no temporary file behind. After it
the commit stands; if the directory entry could not be flushed, the `COMMITTED` line says
"durability not confirmed". If the replace call itself reports an error, the program
decides by reading back what is on disk, and between the attempt and that decision no
failure (lack of memory included) is answered as "unchanged". Driven by an injected
fault under an incremental commit, a commit that removes cells, a rebuild and a change of
passphrase: twelve rejections (training; verification as a whole, a wrong bit, a different
content, a filler that opens as a cell, two cells at one address digest; creating, writing,
flushing and reading back the temporary file, its content and its authentication code; the
replace) and the two cases in which the commit stands. Under one or two of these kinds: a
removed cell that still opens, no convergence at the largest size, no capacity, a read-only
or unreadable archive file, a foreign or undeletable temporary file, and a failed replace
that leaves neither image. Lack of memory: by making single allocations fail throughout an
incremental commit, a transaction with deletions, a rebuild, a change of passphrase, and
incremental commits whose directory flush or replace fails as well [cpp]. In particular the verification
of the candidate has been seen to reject what it exists to reject: a candidate with a wrong
stored byte, a candidate that differs from the intended content, a removed cell that still
opens [cpp].

A commit replaces the file through the directory, which the operating system permits even
for a file marked read-only: the program honours the mark and rejects (POSIX). The new
file takes the permission bits of the one it replaces [cpp]; see FORMAT.md 8 for owner
and group.

*Interrupted process* [proved under A3a]: the archive file is the old or the new state. If
the process dies between the replace and the message, the commit is in place though
unreported; the generation and state id printed at open tell. (After an interrupted REKEY
the header generation is readable without the key, and one of the two passphrases opens
the file.) *Power loss* [assumed, A3b]: the temporary file is flushed before the replace and
the directory after it where the platform allows; whether that suffices depends on the
storage stack.

`UNCHANGED` leaves the generation as it was, so the generation cannot tell whether a
request that changed nothing was received.

**Incremental commit** (default). Warm start from the committed weights. Corrections are
not local: one more cell makes nearly every other cell need corrections and changes nearly every
weight row [cpp at 8 192 rows]. The training of a small change therefore grows in proportion to the archive.
Cells that leave the live set are overwritten with key-derived patterns (*scrub*).

**Rebuild** (VACUUM, growth, too many scrubs, `--canonical`, REKEY). New epoch; weights
retrained from zero from the canonical layout of the logical content.

| | Incremental delete / overwrite | VACUUM |
|---|---|---|
| Fact no longer returned | yes [proved, 4.3] | yes |
| Old cells at their addresses | overwritten; they no longer open [checked at commit] | not addressable: the keys changed |
| What remains in the weights | **(a)** a scrub pattern at each removed address. The next commit already blurs it (RESULTS.md 2.2), but its trace stays: whoever has the passphrase and guesses the name can show that the name existed [ref]; **(b)** a trace of the old value: from the new file alone, 40 to 49 of the 256 bits of a sealed cell could be estimated in a model, enough to test guesses of a short value; simple methods, so not an upper bound [ref] | nothing: the weights are a function of the surviving content, the master key, the size and the epoch number only [proved] |
| Shows the history | yes | no: equal content at equal generation gives byte-identical files |

An archive emptied by incremental deletes is therefore not the canonical empty archive;
VACUUM makes it so. What neither operation controls: earlier copies of the file (backups,
snapshots, blocks the file system freed but did not erase).

## 6. Queries

The grammar is in the README; the semantics every implementation must share are FORMAT.md
section 9. In brief:

* Identity is the id, byte for byte; ids and attribute names are unique by bytes. `CREATE`
  and `INSERT` refuse duplicates (`EXISTS`); `SET` overwrites and says so; `UPDATE` refuses
  to create (`NOT_FOUND`). Homonyms are different ids that share a `name` attribute, and
  `FIND WHERE name = "Marco"` returns all of them. An entity with no attributes exists and
  is listed until it is dropped.
* Types are never converted: `"25"` is a string. Integer literals are `[+-]?[0-9]+` in the
  64-bit range; anything else is `INVALID`.
* Conditions use Kleene's three-valued logic. A comparison is decided only if the entity
  has the attribute and its type equals the literal's; otherwise it is undetermined. Only
  entities whose whole condition is true are selected; the first line of the result says
  how many were undetermined, and a second line says why. All comparisons of one condition
  are evaluated on the same entity.
* Aggregates run over the selected entities whose attribute is an integer and report the
  others. `SUM` is exact (128-bit). `AVG` is the exact integer or reduced fraction, plus a
  decimal labelled exact or rounded. With no integer value, `SUM` is 0 over 0 values and
  `AVG`, `MIN`, `MAX` are "undefined", never 0.
* Output is unambiguous: names and strings are printed as quoted literals that read back
  to the same bytes; the characters listed in FORMAT.md 9 (controls, characters that show
  nothing or reorder text, blanks other than the space) are always shown as escapes; no
  line contains a raw line break from data; every list states its length. A statement
  repeated by `--echo` is quoted the same way, so it cannot pass for a result line or
  carry terminal control codes [cpp]. Results go to standard output, each starting with
  its status word; banner, prompt and notes go to standard error.

Selection and aggregation are scans: Θ(entities × attributes mentioned) reads. There are
no secondary indexes.

## 7. Confidentiality and integrity

### 7.1 Who can learn or do what

| Adversary | Has | Result |
|---|---|---|
| File thief, one file | the file, the program, this document | content hidden (7.2); learns size, generation, epoch, and the approximate amount of trained content |
| File thief, several versions **within one epoch** (only incremental commits between them) | as above | additionally: a stable pseudonym (row set) for every cell that changed, hence which cells changed in which commit, which change together, how many 24-byte blocks of a long value changed, the sealed (encrypted) content of those cells up to complement, and whether a cell's content equals an earlier content of the same cell. Not the plaintext [ref] |
| File thief, versions of one line of history **separated by a rebuild** | as above | linked only by size, generation and archive id [ref] |
| File thief, **diverged copies** last rebuilt at the same generation | two files that went separate ways after a backup, a synchronisation conflict or a rollback | as within one epoch: which cells the two have in common, and whether their contents are equal; whether the two files are identical. Not the plaintext. Follows from the key derivation (3, key epochs) |
| Anyone who can write the file | | cannot forge content (7.3); can destroy it, roll it back or swap it |
| Passphrase holder | everything a legitimate user has | everything; additionally traces of incrementally deleted data (section 5) |
| Anyone controlling the process or the OS at run time | memory, keystrokes, screen | everything. Out of scope by necessity |

Advice that follows: if copies of the file leave your control (backups, sync, snapshots),
use `--canonical` or VACUUM before each copy. That does not help between copies that are both
changed further: rebuilt at the same generation they share their keys. REKEY gives a new salt, so
new keys and a new archive id.

### 7.2 Confidentiality of one file [proved in the random-function model, under A2]

For a file produced by a rebuild, the trainer's whole input is: which rows each cell
activates and each cell's 32 target bytes. With HMAC modelled as a random function under
keys unknown to the adversary, these are independent uniform values for distinct addresses
and distinct (address, payload) pairs, whatever the plaintext; the canonical order is a
function of keyed digests, not of names. The weights are a function of that input only.
Hence such a file reveals nothing about the content beyond its size: `rho`, and an estimate
of the number of trained cells.

Needed for this: HMAC-SHA-256 as a pseudo-random function under each derived key; scrypt
output indistinguishable from uniform; a passphrase the adversary cannot guess (one scrypt
evaluation per guess). Not covered: files produced by incremental commits are functions of
the history (7.1, second row). Bound for pad reuse: two different payloads at one address
share a pad only if their 64-bit tags collide, probability at most `q²/2^65` for an address
rewritten `q` times within an epoch.

Without sealing the weights do leak: correlations between output columns reproduce
correlations between plaintext bytes; with sealing the largest such correlation is that of
random data [cpp: this one statistic, not a general indistinguishability test; it sees
offsets and linear relations of whole bytes only]. The bits of what the trainer is given, which
are all that training can put into the weights, are examined as well: sealed cells show no more
correlation between any two bits than random bytes do, while a deliberately broken seal that
leaves six bits of each byte in clear is noticed [cpp]. That the
pad of a cell depends on its content (so two versions of one cell never share a pad) is
checked directly [cpp].

### 7.3 Integrity [proved under A2]

Any change to header or weights fails the MAC at open. The key-check value separates a
wrong passphrase from damage to the weights; damage to the salt, the KDF fields or the
key-check value itself reports as "wrong passphrase, or the header was altered".

Not detected without outside help: replacing the file by **another authentic file made
under the same passphrase** — an older version, a diverged copy, or a different archive.
The program prints the generation and a state id (the first 8 bytes of the MAC) at creation, at
open and after every commit, and the archive id at creation and at open; a caller who keeps the last state id can
require it with `--expect-state`, which detects all three [cpp]. Without such a reference
nothing can.

File-system level, as far as the program can go: an archive is opened only by the path of
a regular file, never through a symbolic link; the lock file and the temporary file are
never opened or created through a link; creation never replaces an existing name (the
refusal is the kernel's where the file system offers one); nothing is deleted that is not
recognisably the remains of the program's own interrupted commit [cpp], short of another
program swapping the file between the look and the removal (section 10). Not covered: a
second hard link to the archive is another name with its own lock (FORMAT.md 8); anyone
who can write the directory can still remove or replace the files.

### 7.4 Temporary data [best effort]

What is overwritten before its memory is released: input lines, tokens, decoded names and
values (integers and the inline part of fact headers included), output text; staged cells,
the live-set, training and verification tables (the keyed input code of every cell, the
digests of removed cells, the sort keys of the canonical layout), file buffers; superseded
and rejected weight arrays. The statement and its answer are wiped as soon as the answer
has been written, not when the next statement arrives. After every statement the dead part
of the stack (64 KiB below the statement's frame) is overwritten, which covers the copies
the compiler places there. Worker threads, which derive input codes and during traversals
decrypt cells, do the same to their own stack before they end. Page-locked when the OS allows,
and overwritten on release (blocks of up to 1 KiB share slabs of 64 KiB that are locked once and
stay with the process): the passphrase, the master key, the working keys (the archive object itself and the keys of a
rebuild). Wiped but not locked: the work memory of the key derivation, stack temporaries.
The passphrase variables are removed from the program's own environment once read. Console
and pipe I/O bypass buffered standard I/O. No plaintext is ever written to disk by the
program: no log, journal or history.

Transient exposure that is inherent: every traversal decrypts every live cell, one 24-byte
payload at a time, with the names on the current path; a commit performs two to four
traversals; a rebuild additionally holds the whole logical content in (wiped) memory while
it builds the canonical layout; REKEY re-seals every cell. With redirected input up to
64 KiB of statements not yet executed sit in a read-ahead buffer (wiped as consumed and at
exit).

Not controlled, hence not claimed: the terminal's scroll-back and anything already shown;
on a Windows console the command history of the console host, which keeps typed statements
after the program has ended; shell history if data are put on a command line; the
environment of the parent process and of the shell that set a passphrase variable, and on
Windows whether the system overwrites a removed variable; swap if page locking is refused;
hibernation files and crash dumps; CPU registers; stack deeper than the 64 KiB that are
overwritten; small temporaries of the standard library; the user's own copies and backups.

Whether the process memory is in fact free of what was handled is tested by a self-scan
after a session that stores, returns, lists, aggregates, refuses, rolls back, rebuilds and
deletes a string, an integer, an entity id and an attribute name: the scan looks for each of
them, for the 16-byte and 24-byte parts in which the engine handles a string, and for the
eight bytes of the stored integer, with planted live copies and, on Linux only, a
planted copy in freed memory as controls [cpp]. A second scan looks for pieces of weight rows of closed, rejected
and superseded models and for a sealed cell after its rollback and after its commit [cpp].
The scans cover the library and the statement layer; they do not run the command-line loop,
the console input path or the output writer.

## 8. Everything that is kept

**On disk**, one file:

| Field | Content | A second copy of the records? |
|---|---|---|
| magic, lengths, flags | constants | no |
| `k`, `rho`, outputs, weight and band width | network shape | no; bounds the capacity |
| scrypt parameters, salt | key derivation | no |
| generation, epoch | commit counter; generation of the last rebuild | no; reveal activity |
| key-check value | 8 bytes derived from the key | no |
| weights | the model | this *is* the archive |
| MAC | 32 bytes | no |

`path.tmp` exists only during a commit (same format). `path.lock` is an empty file that
stays next to the archive. Neither is created before the file has been recognised as an
archive. On POSIX a created archive is readable and writable by its owner only; later
commits keep the permission bits the file has (FORMAT.md 8).

**Inside the weights**, as learned patterns: the live cells (root, entity directory, entity
headers, attribute directories, fact headers, value chunks); filler patterns (no
information); and, until the next rebuild, scrub patterns at removed addresses and
whatever residue incremental training left (section 5).

**In memory between statements**: the master key and derived keys; the committed weights
with the header and MAC of their file image; and, only inside an open transaction, the
staged cells (sealed; at most 2 097 152 changes, a bound enforced before each mutation
writes [cpp]; never used to answer queries; overwritten at COMMIT, ROLLBACK, a rejected
COMMIT, an archive error and end of input). The command-line program also holds, when they
apply: the new passphrase of a later REKEY if it came from the environment (in locked
memory, for the session), and redirected input read ahead (7.4). No index, cache or table
of the content exists between statements, and neither the last statement nor its answer.

## 9. Costs: implementation versus concept

All figures here are *derived* from the format; measured ones are in RESULTS.md.

| Cost | This implementation | Inherent to the concept |
|---|---|---|
| Size | 64 bytes of weights per row; after a rebuild between 2 and 4 rows per live cell, i.e. 128 to 256 bytes per cell of 32, more after deletions until the next VACUUM; minimum file 4 256 bytes. A short integer fact is 2 cells, the first fact of an entity 4 | Parameters ≥ information. Trained integer weights cannot be used to the last bit: a band cannot be much narrower than the 32 inputs of a cell, so 16-bit weights give at most about 10 bits per neuron [ref, a heuristic]; here 8 are used. The rest of the size is the cell layout (tags, names, directory) and network sizes that double, which are choices of this implementation |
| Read | one cell = 32 × 32 additions + 5 HMACs. `GET` of a short fact reads 5 cells; a string of `L` bytes adds `ceil((L−16)/24)` | reading superposed storage touches many parameters |
| Scan | (3 + 2 per attribute mentioned) cells per entity, for names of at most 22 bytes and strings of at most 16; longer ones add their further chunks. (The directory record of each entity is read twice: by the listing and by the existence test of its header.) Entities that lack a mentioned attribute add their attribute directory | not inherent: indexes could also be learned cells |
| Commit | N reads to collect the live set (2N if something was removed, and N more to decode the content for a rebuild) + training + N for the traversal of the candidate + one per overwriting or filler pattern, N = live cells, all shared among several threads (3/5 of the processors, or `--threads T`) without any effect on the file; plus writing the whole file and reading it back | certifying that a change to shared weights damaged nothing requires looking at everything that shares them |
| Staging | a mutation reads the cells it replaces; adding an attribute to an existing entity also reads that entity's attribute directory (one record per attribute it has: one cell for names of up to 22 bytes, `1 + ceil((L − 22)/24)` for longer ones), so that a damaged header is never mistaken for absence | not inherent |
| Memory | steady: the weights (= file size). During a commit: a second weight array plus tables for every trained cell (measured in all: about 0.8 GiB at the maximum size, RESULTS.md 2.4). Inside a transaction: about 0.1 KiB per staged cell. Opening: scrypt work memory (32 MiB by default) | a candidate must coexist with the committed model for atomicity |
| Disk | a second full copy of the file during every commit | atomic replacement |
| Delete with removal | retraining from zero | information in superposed weights cannot be subtracted exactly |
| Capacity | at most 524 288 live cells (rho = 15, 64 MiB); beyond that commits are `REJECTED` | finite parameters, finite capacity |

## 10. Limits and requirements not met

* **Evidence.** What has and has not been executed is in RESULTS.md. The program has run
  under Linux (WSL2, g++) and macOS (one Intel Mac, Apple clang); it has never run natively on
  Windows or on an ARM processor, so every Windows-only code path (console input, file
  replacement and locking through the Windows API) is compiled or read, not executed. The two reference implementations of FORMAT.md are models, not second programs: they
  cover sections 1 to 8 on the sixteen states of section 10. The declared maximum size has been reached with one kind of content only (RESULTS.md).
* The archive must be named by the path of a regular file: symbolic links are refused, and
  on Windows every reparse point is (which also excludes files on deduplicated volumes).
  A hard link is a second name that the lock does not cover.
* A typed passphrase or statement is limited by the terminal (4094 bytes on Linux,
  1022 on macOS); longer ones are never used cut: on Linux the program refuses them, on macOS
  the terminal does not hand them over until they are shortened. They must come from the environment or a file. The last
  line of a file or pipe must end with a line feed; without one it is refused.
* The remains of an interrupted commit are examined and then deleted by name: a file that
  another program puts at `path.tmp` between the two steps is deleted unexamined.
* Access-control lists and extended attributes are not carried over by a commit (POSIX:
  permission bits, group and, where allowed, owner; Windows: the directory's access list).
* The test program assumes an ASCII work directory on Windows.
* No protection against a run-time attacker, and none of the residual copies listed in 7.4.
* Incremental deletion is logical removal plus overwrite, not removal of all information;
  VACUUM is the complete path and costs a full retraining.
* Within an epoch, file versions are linkable (7.1). A substituted authentic file is
  undetectable without a reference kept by the caller (7.3).
* A valid change inside the declared capacity can be `REJECTED` if training fails at the
  largest size; no proof excludes it (4.1).
* No redundancy: any damage to a weight that a cell uses can make that cell unreadable (3.2).
* Archives of the earlier format v1 cannot be opened. The program assumes a processor that stores the least significant byte first and does not
  compile on others.
* Under memory damage a present entity can be reported absent by a point lookup unless
  `--confirm-absence` or `VERIFY` is used (4.5).
* One process at a time. No floating-point type, no secondary indexes, no joins, no nested
  structures. Results of selections are sorted by id; there is no other ordering.
* Unicode strings are not normalized: visually identical strings with different bytes are
  different keys. The characters of the list in FORMAT.md 9 are always shown as escapes;
  look-alike letters of different scripts are not, and only `--ascii` (every non-ASCII
  character as an escape) shows those.
* Adding attributes to one entity costs a number of reads quadratic in its attribute count
  (section 9); entities with thousands of attributes load slowly.
* The cryptographic primitives are implemented in-tree, checked against published vectors,
  and not hardened against timing side channels.
* The page-lock request for sensitive buffers is often refused by default OS limits; the
  program reports how often (`STATS`).
* Limits of the parts that use several threads (speed on small machines, in containers and on
  ARM; memory; what their tests do not show) are listed in RESULTS.md 7.
