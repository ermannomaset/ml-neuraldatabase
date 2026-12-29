# ML Database — what has actually been run, read and left unchecked

State as of 2026-12-29, format v2. This file is the only place where results are reported. Anything
not listed here as run has **not** been executed, whatever tag DESIGN.md attaches to it.

The numbers come from one complete run of `scripts/run_all.sh` (2026-12-28T15:30:49Z), when the
project was still called NeuralDB. Since then only names, and the spacing of one line of the help
text, have changed in the program; the complete run was repeated on the renamed sources
(2026-12-28T19:13:53Z) and passed, with 0 failures in every part. After the first runs on macOS
(section 3.1) one rare path of the program (two lines) and several tests were changed; the complete run on Linux was
repeated once more (2026-12-28T22:02:07Z): passed, 0 failures, one
terminal check more than reported below. The script writes its raw logs to
`results/`, which is not kept in the repository: run it to get your own (2½ to 5 minutes on the machine below; about 1 GiB of disk under
`~/ndb-work`). Times are the author's, on one laptop.

**Refactoring of 2026-12-29.** Six files of the program (`query`, `text`, `archive`, `cells`, `main`,
`platform`) were restructured without changing what they do. The complete run on Linux
(2026-12-29T10:54:04Z) passed with 209 722 checks in the test program, 297 on the command line and 58 at the
terminal, 0 failures, 0 sanitizer reports; the one on an Intel Mac passed as well (section 3.1). The program before and after was also given the same 206
sessions (every statement, random statements, damaged files, every injected fault): answers, exit
codes and files were identical, leaving aside times, allocation counts and, after a creation or a
REKEY, what follows from the random salt. Two readers compared old and new code; they found no
difference in normal operation and two when memory runs out, which were corrected. The
measurements below are of the program before the refactoring.

**v1 and v2.** Where this file compares with "v1", it means the previous version of the program,
which had 256 output neurons of one bit and 8-bit weights and is not in this repository
([BYTE-NEURONS.md](BYTE-NEURONS.md)).

Three kinds of evidence are kept apart throughout:

* **run** — the C++ program was executed and the outcome is in a log;
* **read** — independent reviewers read the code against the specification, without
  executing it (section 4);
* **not checked** — section 7.

## 1. Status

| Item | Status |
|---|---|
| Build with g++ 13.3 (`-std=c++20 -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wno-sign-conversion`) on Linux (WSL2), from scratch, at `-O2`, `-O0`, `-O3 -march=native`, without the processor-specific code, with AddressSanitizer + UBSan and with ThreadSanitizer | **Run: 0 warnings** in all six |
| Built-in self-test (`ml-database selftest --heavy`) | **Run: passed** |
| Test program `tests/ndb_tests.cpp` | **Run: 46 groups, 209 457 checks, 0 failures** (section 2; one group uses a new random seed on every run, so the number of checks varies by a few hundred) |
| Byte-exact comparison with two independent implementations of FORMAT.md | **Run: equal** on 16 states (creation and 15 commits); both implementations give every one of them, and the primitives; 3 files written by `ref.js` are read correctly (section 2.1) |
| Command-line tests `tests/cli_test.sh` | **Run: 297 checks, 0 failures** (section 3; the number depends on where the killed processes are when they die) |
| Interactive tests at a pseudo-terminal `tests/tty_test.py` | **Run: 57 checks, 0 failures** (section 3) |
| Launcher `scripts/ndb.sh`, which the VS Code tasks start | **Run: 7 checks, 0 failures**: builds from an empty directory, runs the example, creates and reopens an archive, refuses a name that is a path; also driven at the pseudo-terminal. From VS Code on Windows the example task was started once by hand and worked |
| Same test program under AddressSanitizer + UndefinedBehaviorSanitizer, reduced sizes | **Run: 46 groups, 4 of them skipped in this build (section 5), 35 511 checks, 0 failures, 0 sanitizer reports**; a command-line session likewise |
| Five test groups under ThreadSanitizer, reduced sizes | **Run: 3 182 checks, 0 failures, 0 reports of a data race**; three of the five do real work on several threads (section 7) |
| Same statements under `-O0`, `-O2`, `-O3 -march=native`, without processor-specific code, and on one thread | **Run: byte-identical archives** (28 commits, 524 448 bytes), identical answers, the `-O0` build reads the `-O3` archive identically |
| Size and speed against format v1 | **Run: files a quarter of the size** (21 to 33 times the data instead of 84 to 134); 10 000 entities: load 0.7 s instead of 1.2 s, one change 0.20 s instead of 0.36 s (section 2.4) |
| Reviews by independent readers | **Done** (section 4). The readers were AI agents, not people |
| Build with MSVC 19.44 (`/std:c++20 /W4 /permissive-`) | **Compiled without warnings; never linked for this version, never executed** (Windows application control blocks locally built programs on the development machine) |
| The complete run on macOS 15 (Intel, Apple clang 17) | **Run: passed**, 210 489 checks in the test program (section 3.1) |
| Windows-specific code (console I/O, file replace, locking) | **Never executed**; read by two platform reviewers |

Environment of every run in this file, except section 3.1: WSL2 (Linux 6.18, Ubuntu 24.04), g++ 13.3.0,
Intel Core i9-13900H, 20 hardware threads, single runs. Times are for orientation only;
archives use a fresh random salt per run (except the reference vectors), so pass counts
vary slightly between runs.

## 2. Test program

### 2.1 Correctness against independent oracles

Two oracles that do not share code with the archive: an ordinary `std::map` kept by the
test and compared, after every commit, through the archive's public read interface (entity
count, complete listing, every attribute of every entity, every point lookup, a structural
verification); and implementations of FORMAT.md written by reviewers in JavaScript
(`tools/reference/`).

| Test | Result |
|---|---|
| **Reference models.** Passphrase, salt and statements of FORMAT.md 10; `refvec.js` and `ref.js` were written from the specification text by two agents that could open neither the C++ nor each other's work | archive id, key check value, the state id and the SHA-256 of the whole file after the creation and after each of 15 commits (incremental, with deletions, with scrubbing, rebuilds in new epochs, growths up to 4 096 rows, two rebuilds caused only by the number of constraints, one of them only because of the fillers; a long id, a long string shortened, an empty string, NULL, negative numbers): all equal, for both implementations. Number of training passes and of scrubbed cells of each commit: equal. Three files written by `ref.js` open, verify and answer correctly. The key chain, an address digest, a sealed cell, the 32 rows and signs of an input code and a scrub target: equal; these are the same values as in v1, which shows that the input side did not change |
| Training rule against a literal copy of the loop of FORMAT.md 2.4 (no skipping, no threads) | identical weights, pass counts and numbers of corrections from zero and from a warm start with cells marked as already stored, for 8, 16 and 32 inputs per cell; both report failure beyond capacity. After every training of the group all sums lie inside their bands, which is more than reading back exactly |
| Training on several threads | 180 trainings on several threads (up to 32 with 8 inputs per cell, 16 with 16, 8 with the 32 of the format: these networks are small) equal to one thread and to the literal loop: weights and all counters. A training that needs 272 passes (load 0.91): the same on 1, 2 and 7 threads and by the literal loop. One cell per row: the same failure on 1, 4 and 8 threads. The two largest networks, 262 144 and 524 288 random cells: the same weights on 1 and on 12 threads. 32 768 cells on 20 threads: the same 29 passes, 552 580 corrections and 831 630 examinations as on one |
| Walks over the structure on several threads | 18 walks of 3 236 cells with 2 to 64 threads: same cells, same content, same number of reads as on one. 250 damaged models: the same outcome, error text included, as on one thread each time |
| Files and number of threads | 1 392 statements under 7 settings (1 to 20 threads, with and without the processor-specific code): 270 committed files byte-identical, all answers equal. An archive of 16 MiB (10 000 entities), one update and one rebuild with 1, 2, 4, 8, 12, 14, 16 and 20 threads: the same bytes. For larger networks the trainings of the row above were compared, not whole files |
| Processor-specific code (AVX2, SHA instructions) against the portable code | 385 message lengths hashed, 4 000 rounds of the network loops, 1 345 of them with weights past the limit: equal, and equal to the formulas of FORMAT.md 2.2 and 2.4 written out separately. On one processor, which has both |
| Random operations (create, set, insert-only, update-only, delete, drop; names of exactly 22, 23, 46 and 47 bytes, an id that is a prefix of another, `(id, attribute)` pairs that concatenate to the same bytes, non-ASCII names; strings of 0 to 3 063 bytes, integer extremes, NULL; a fact deleted and re-inserted, an entity dropped and re-created inside one transaction) | 750 rounds of 1 to 6 operations over four archives (one with a seed that is new on every run), with 129 rebuilds, 32 vacuums and 29 close/reopen cycles: always equal to the oracle; every refusal code as predicted; `COUNT … WHERE` and `SUM` equal to the values computed from the oracle; with `--canonical` every commit was a rebuild in a new epoch |
| Absent keys | 200 000 never-inserted entity ids and 200 000 never-inserted attributes of existing entities: 0 reported present. Never-trained addresses that passed the 64-bit tag: 0 |
| Forged cells | four perfectly sealed headers stored at addresses that are not live (naming a directory slot that holds another name, or a slot beyond the count): they open, and no read, listing, count or mutation believes them |
| Near misses and aliasing | ids differing by a trailing or leading space, case, a zero-width character, a prefix, a longer form: absent. Facts `("a","bcd")`, `("ab","cd")`, `("abc","d")`, `("k","ab")`, `("ka","b")` stored together stay distinct, also after two of them are deleted |
| Types and limits | 0, the empty string and NULL are three different stored values, all different from "absent"; `INT64_MIN`, `INT64_MAX`; strings of exactly 16, 17, 40, 41 and 65 535 bytes; names of 22, 23, 46, 47 and 255 bytes; all exact after reopen |
| Rejected input | empty name, 256-byte name, control character in a name, malformed UTF-8, surrogate, 65 536-byte string, unknown type: each refused, nothing staged |
| Updates and deletes | deleting one attribute leaves its siblings (first, middle and last slot; with names that fill their cells exactly moving into the freed slot); the longest value stored, shrunk to 17 bytes, grown again, shrunk to 16 bytes and deleted, after which a rebuild returns the network to its smallest size; deleting the last attribute leaves an empty, still listed entity; dropping every entity returns to a root-only archive, which accepts data again |
| Transactions | staged changes are invisible to reads and absent from the file (bytes identical); a transaction with no net effect writes nothing and keeps the generation; putting two attributes back in the same order is "unchanged" with a byte-identical file, in the other order it is a commit (the rule is on cells, not on content) |
| Staging limit (lowered to 40 cell changes for the test) | never exceeded; the statement that would exceed it is refused with nothing staged and the transaction left open; statements that need no room are still answered for what they are; `COMMIT` reports 9 staged operations and 1 refused statement. Each kind of mutation (create, new fact with and without a new entity, replacement, delete, drop) is refused with one cell too few and accepted with exactly the number FORMAT.md 6 gives, also when a removal moves the last record into the freed place and when a value shrinks or grows by four cells |
| Growth and shrinking | one archive grown from 64 to 32 768 input rows by ordinary commits (11 041 cells), equal to the oracle after reopen; rebuilds choose the smallest network that holds the content, also after the archive had been larger |
| When a commit rebuilds | 481 cells in 1 024 rows: replacing 53 entities in one transaction trains 640 patterns, exactly 5/8 of the rows, and is incremental; replacing 54 rebuilds, although the cells scrubbed so far would allow it. In 64 rows, dropping 6 of 6 entities (40 patterns with the fillers) is incremental, dropping 7 of 7 (44) rebuilds. 101 commits that each replace one entity stay incremental, the 102nd exceeds the older limit on scrubbed cells. 50 single drops are incremental with exactly 4 cells scrubbed each; the 51st, the first beyond the documented threshold, rebuilds, resets the scrub counter and starts a new epoch |
| Text round trip | 300 random names and values (control characters, quotes, backslashes, 2/3/4-byte sequences, characters of the always-escaped set) written through the quoted syntax and printed back: stored bytes identical, every result on one line and free of raw characters of the escaped set, judged by a table written independently of the printing code; fixed expectations on both sides of every range of that set |
| Statement language | 150 checks (59 compare the whole output, 75 its beginning and the outcome, 11 a part of it, 5 the outcome or an empty answer): the seven queries of the requirements, three-valued conditions, type rules, aggregates including sums beyond 64 bits and exact fractions, empty results, homonyms, look-alike names, transactions |
| Rules of the language | `NOT` before `AND` before `OR`: six conditions, with and without parentheses, over all eight combinations of three attributes, against selections computed in C++; 64 levels of parentheses accepted, 65 refused; `REKEY` and `VACUUM` refused inside a transaction and counted; lists in the order of the name bytes beyond ASCII; `REKEY` says why a new passphrase was not accepted |

### 2.2 Behaviour when things go wrong

| Test | Result |
|---|---|
| Injected failures, each under an incremental commit, a commit that removes cells, a rebuild and a change of passphrase (44 combinations; the two kinds of damaged candidate among them are described in the next row): training; verification; two cells at one address digest; creating, writing, flushing and reading back the temporary file (its content, and its authentication code); the replace | each answers `REJECTED` with the expected reason; the archive file is byte-identical afterwards, no temporary file remains, the in-memory state equals the oracle, the session stays usable, and after the rejected changes of passphrase the new passphrase opens nothing |
| The verification itself (FORMAT.md 7 step 5), which nothing else backs up | a candidate with one wrong stored byte: rejected ("a cell does not read back"); a candidate that differs from the intended content: rejected ("differs from the intended one"); a removed cell trained back in instead of overwritten: rejected ("a removed cell still opens"); a filler that opens as a cell, under each of the four kinds of commit: rejected |
| Training fails at the smallest size | the rebuild is retried one size up and commits; with no larger size allowed it is rejected |
| The replace reports an error although the new file is in place; the directory entry cannot be flushed; each under the same four kinds of commit | `COMMITTED` with "durability not confirmed"; the state is there after reopening |
| The replace fails and leaves neither image at the path | an archive error that says so; the new image stays at `path.tmp` (it may be the only copy); the old file, put back by hand, opens at its last state |
| **Memory running out.** One allocation of a statement fails, or that one and every later one: `SET` (also with a directory that cannot be flushed, and with a replace that leaves neither file), a `COMMIT` with deletions, `VACUUM`, `REKEY`, `SET` and `DROP` inside a transaction, `FIND`, `GET`, `VERIFY`; all of the first and last 80 allocations of each and a sample of those between, 1 629 runs | 1 576 answered `REJECTED`: file byte-identical, content equal to the oracle, no temporary file, transaction gone and said to be, session usable. 18 answered `COMMITTED`: the whole change is there, also after reopening, and an unconfirmed durability is still mentioned. 13 answered that memory ran out during the replace and that the session cannot tell the outcome: the file was the old or the new state. 22 not begun (no room even for an answer). No other outcome. Again with 6 threads, 1 284 runs: 1 179 rejected, 81 committed, 5 undecided, 9 answered all the same, 10 not begun. Once a replace has left neither file, no allocation is left that could fail before the answer is complete, and the answer says that the state is unknown |
| The same for the library's staging call, for creation and for opening | half a mutation is never kept; 34 creations and 22 openings gave an archive or a clean refusal, never debris, and never "damaged" or "wrong passphrase" |
| Memory running out while a passphrase is typed (at a pseudo-terminal) | echo and the handling of Ctrl+C are put back as they were, and nothing of the unread line reaches the next read |
| Refusals produced by the operating system itself | with every new thread refused, training gives the same weights on the calling thread; an archive file made unreadable during a session: the commit is rejected, the session goes on, the next commit succeeds; a leftover temporary file that cannot be deleted blocks the open and the commit and is not called discarded |
| What a session leaves in its directory | after commits, a rebuild, a rollback, queries and an invalid statement: the archive and its lock file, nothing else |
| Capacity (largest size limited to 256 rows = 128 cells) | 31 single-attribute entities accepted (125 cells), the 32nd rejected with "capacity exhausted: 129 cells needed, at most 128 allowed"; exactly 128 cells are accepted, 130 are not; the archive stays usable; a 5 000-byte value is rejected, not truncated |
| File damage: 213 single-bit changes (every header byte, fixed and random offsets) | 0 opened; each reported as the class FORMAT.md 8 prescribes for the changed field, worked out by the test from the bytes alone: not an archive 95, wrong passphrase 44, corrupted 74. Truncated and extended files: not an archive. Two weight rows swapped: corrupted. A weight of −32 768 under a recomputed, valid authentication code: corrupted. An archive of format v1: "not an archive, or damaged", with a message that names the format |
| Temporary and lock files | truncated copies of the archive and a complete image of the next generation at `path.tmp` are removed at open and reported; junk, zeros of the right length (what a power loss can leave), a complete copy, a copy one byte too long, images of other generations, a directory and a dangling symbolic link at that name block the open and are left untouched; a non-empty file or a symbolic link at `path.lock` blocks the open (as a foreign file, not as "in use") and nothing is created through the link; a second open of an open archive is refused as in use; a foreign `path.tmp` blocks a commit and a creation and is left untouched |
| Paths | an archive is not opened or created through a symbolic link; a file that is not an archive, or does not exist, is refused before any lock file is created next to it; creation does not overwrite |
| File replaced under an open session | by another archive, by a diverged copy with a byte-identical header (only the authentication code differs), and removed between the writing of the temporary file and the replace: the commit is rejected, nothing is overwritten, no temporary file remains, the session gives no further answers. A commit with nothing staged makes the same check |
| Memory damage (300 archives, 1 to 50 of the 2 048 weights overwritten in memory with random ones) | 0 exact answers, 298 archive errors, **2 present facts reported absent** (the documented limit of point lookups), **0 wrong values**; re-authentication, applied to a fresh copy with the same damage in every trial, missed 0 of 300. A fully inverted model gives an archive error and no partial listing |
| One stored bit of a fact header wrong | an archive error from `GET`, `EXISTS`, `FIND`, `SUM`, `COUNT … HAS`, `UPDATE`, `DELETE`, `SET`, `INSERT` and the listing of the entity: never "no such attribute" |
| One stored bit of an entity header wrong | a point lookup answers "no such entity" (the documented limit); a complete listing reports an archive error; with `--confirm-absence` the point lookup reports an archive error; on an intact archive that option leaves a plain `NOT_FOUND` |
| Malformed cells: 20 kinds of well-sealed but malformed content at live addresses (root, entity header, fact header, directory record; reserved bytes, wrong lengths, wrong types, wrong back-pointers, wrong counts, invalid text, duplicates) | every one of 46 reads ended in an archive error |
| Scrubbing | after an incremental delete the removed cells no longer open; a shrinking overwrite scrubs the surplus cells; after VACUUM nothing opens under the keys of the previous epoch, neither removed nor live cells. What later commits do to the overwriting patterns, 80 of them in 2 048 rows, after 0, 1, 2, 4, 8, 16 further one-value commits: 100, 0, 0, 0, 0, 0 % still exact, 100, 30, 12, 9, 5, 4 % of their bytes, on average 0.0, 1.9, 3.1, 4.4, 6.4, 9.4 levels away; none ever opens (in v1 they stayed exact for many commits [reviewer's model]) |
| REKEY | the old passphrase stops working, the new one opens identical content, salt and archive id change |
| Equal content, equal generation | two archives with the same keys, driven through different histories (attributes in different orders, a detour through a larger network, a secret that was later dropped), are byte-identical files after VACUUM at the same generation; entities and attributes are then in the order of their keyed digests and not of their names. The weights of two rebuilds of the same content at different epochs have correlation -0.0035; before and after an incremental commit that adds one entity it is 0.9948 |
| Filler cells | read back from the weights one by one: all 15 of a new archive; all of them after each of 20 incremental commits that brought an archive below a quarter of its rows (up to 47); all 11 after a rebuild of a 5-cell archive |

### 2.3 Measured properties behind claims in DESIGN.md

**Capacity limit** (DESIGN 4.1, 9). 2 048 input rows, random sealed cells, training from
zero; "stored" means every cell was read back exactly.

| Load (cells per row) | Cells | Result | Passes | Corrections | Largest \|weight\| | % of the limit |
|---|---|---|---|---|---|---|
| 0.250 | 512 | stored | 16 | 5 888 | 4 171 | 13 % |
| 0.375 | 768 | stored | 21 | 10 407 | 5 549 | 17 % |
| 0.500 (operating limit) | 1 024 | stored | 23 | 17 433 | 8 019 | 24 % |
| 0.625 (most an incremental commit trains) | 1 280 | stored | 34 | 29 641 | 10 254 | 31 % |
| 0.750 | 1 536 | stored | 50 | 60 141 | 15 815 | 48 % |
| 0.875 | 1 792 | stored | 143 | 226 838 | 19 681 | 60 % |
| 1.000 | 2 048 | **fail**, a weight reaches the limit | 124 | 254 943 | 32 760 | 100 % |
| 1.125 | 2 304 | **fail**, not converged | 500 | 1 152 000 | 26 784 | 82 % |
| 1.250 | 2 560 | **fail**, not converged | 500 | 1 280 000 | 19 151 | 58 % |
| 1.375 | 2 816 | **fail**, not converged | 500 | 1 408 000 | 17 399 | 53 % |
| 1.500 | 3 072 | **fail**, not converged | 500 | 1 536 000 | 15 409 | 47 % |

"Corrections" counts examinations that corrected at least one of the 32 outputs. Training slows
down well before it fails, and one cell per row is a wall: more cells than rows are more
equations than each neuron has weights. (v1 stored up to 1.5 cells per row.) The archive keeps
away from it by the operating limit and by the rebuild condition of FORMAT.md 7, step 3.

**Storage character** (DESIGN 3.2), random cells, 8 192 input rows:

| | load 0.25 (2 048 cells) | load 0.50 (4 096 cells) | a table would give |
|---|---|---|---|
| passes / corrections to store everything | 18 / 23 664 | 26 / 69 171 | 1 / one per record |
| T1 one write per cell, no correction: cells exact; bytes wrong | 0.00 %; 98.48 % | 0.00 %; 98.88 % | 100 %; 0 % |
| T2 rows used by exactly one cell; cells owning such a row | 0.281 %; 1.12 % | 0.000 %; 0.00 % | 100 %; 100 % |
| T2 one addressed weight and its byte: correlation; top bit right | 0.30; 60.5 % | 0.18; 56.1 % | 1; 100 % |
| T3 inserting one cell: other cells corrected; rows changed; weights changed | 100.0 %; 100.0 %; 84.5 % | 100.0 %; 100.0 %; 91.6 % | 0; one row; one row |
| T4 read from 31 of 32 rows: cells exact; bytes exact; mean distance of a byte; top bit wrong | 0.00 %; 5.2 %; 6.1 of 256 levels; 2.4 % | 0.00 %; 3.5 %; 10.4 of 256 levels; 4.2 % | all or nothing |
| T4 read from 16 of 32 rows: mean distance; top bit wrong | 35.8 levels; 13.4 % | 42.5 levels; 22.2 % | all or nothing |
| T5 mean distance from the stored byte, untrained; after 1, 2, 4, 8, 16 passes | 64.0; 30.36, 18.36, 5.98, 0.56, 0.00 levels | 64.0; 42.12, 26.10, 10.51, 2.16, 0.02 levels | 0 after one write |
| T5 cells exact after 1, 2, 4, 8, 16 passes | 0.0, 0.0, 0.0, 0.0, 99.9 % | 0.0, 0.0, 0.0, 0.0, 51.0 % | 100 % after one write |

So: a blind write stores nothing, and each pass brings the bytes nearer, long before any cell is
exact; no row belongs to one cell at
load 0.5 and about one cell in ninety owns a row at the load floor; a single weight carries
little information; changes are global. **And a cell needs all of its rows: nothing is stored
redundantly.** (v1 could read 94 % / 61 % of the cells with a row missing.) In a reviewer's model a solved
code of XOR equations gives the same answers to T1 to T4; T5 is what tells a trained memory from
it (DESIGN.md 3.2). The test has no control that fails T5.

The empty archive (root cell plus 15 fillers): all 64 rows in use; read from a single one of its
rows, at most 1 of the 32 bytes of the root cell come out right, i.e. no row is a copy of it.

**Lesions**, 2 048 sealed cells with known payloads in 4 096 rows; the stated fraction of
weights, or of rows, is set to zero (positions drawn without replacement):

| Fraction destroyed | 0.1 % | 0.5 % | 1 % | 2 % | 5 % | 10 % | 20 % | 50 % |
|---|---|---|---|---|---|---|---|---|
| single weights: cells still exact | 37.7 % | 1.1 % | 0.0 % | 0.0 % | 0.0 % | 0.0 % | 0.0 % | 0.0 % |
| whole rows: cells still exact | 96.9 % | 87.1 % | 74.5 % | 55.2 % | 19.8 % | 3.6 % | 0.1 % | 0.0 % |

Every cell that was not exact was refused. Damage spreads: destroying 5 % of the rows loses
80 % of the cells, where a table would lose 5 % of its records; destroying 1 % of the single
weights loses all of them (v1: 17 %). That no cell opened with a payload other than its own is the
64-bit tag at work and would hold for any behaviour of the network; it is not evidence about
the network.

**Sealing** (DESIGN 7.2), 2 048 cells of regular ASCII text; statistic computed from the
weights alone, without any key: the largest correlation between two output columns. One
statistic, not a general test of indistinguishability.

| Training targets | Largest correlation | Column pairs above 0.2 (of 496) |
|---|---|---|
| plaintext bytes with random tag bytes (no sealing; the negative control) | 1.000 | 276 |
| sealed cells (this design) | 0.085 | 0 |
| uniformly random bytes (reference) | 0.117 | 0 |

This statistic sees offsets and linear relations of whole bytes, not what hides in their lower bits
(the control reaches 1.000 because three byte positions of its text are always a space). The 256
bits of the targets, all that training can put into the weights, are therefore examined as well;
largest correlation between two of them, or offset of one: plaintext 1.000, a deliberately broken seal
that leaves six bits of each byte in clear 1.000, sealed cells 0.095, random bytes 0.085.

Checked directly as well: changing one bit of a payload changes about half of the 192
stored ciphertext bits (between 60 and 132 in each of 20 trials), i.e. the pad depends on
the content; with a pad that ignored the content exactly one bit would change.

**Tag acceptance** (DESIGN 4.4), 400 000 never-sealed addresses. This is a property of the
keyed codec and does not depend on the weights, which the second line shows:

| Weights | accepted by an 8-bit tag (model 1 562 ± 39) | by a 12-bit tag (model 97.7 ± 9.9) | by the real 64-bit tag |
|---|---|---|---|
| a trained network | 1 550 | 87 | 0 |
| an empty (all-zero) network | 1 605 | 98 | 0 |

The 64-bit rate itself cannot be measured.

**Process memory** (DESIGN 7.4). A session of 20 statements stored, returned, listed,
aggregated, refused (an invalid statement), staged and rolled back, rebuilt (VACUUM) and
deleted a 40-character string, an 18-digit integer, an entity id and an attribute name,
all random; once with 6 threads and once with one. A scan of the process's own readable memory (46 MiB) then looked for eight
byte sequences: the string; its first 16 bytes and its last 24 bytes (the two parts in
which the engine handles it); a 16-byte stretch across the two; the id; the attribute
name; the integer as typed; the integer as the eight bytes that are stored. Found: **0**
of each. Controls: three copies planted in the heap, in a large block and on the stack
were found (3 of the string and of each of its parts, 1 of the planted integer bytes),
none after they were wiped; a copy left in memory that was freed without overwriting was
found, and so was one on the stack of an ended thread that had not overwritten it. Page-lock
requests refused: 0 in this environment (others will refuse).
A second test looks for pieces of the model itself: 48 bytes from each of eight weight rows,
found in a live archive, are gone after it is closed, after a trained candidate was
rejected, and after an incremental commit and a rebuild replaced them (0 of 16 changed
pieces left); a sealed cell is found while it is staged and is gone after `ROLLBACK`, and
after the commit that stored it. Not covered by these tests: the command-line loop and its input and output paths,
CPU registers, memory already returned to the operating system, the Windows build.

### 2.4 Costs (times are not guarantees)

Entities with 5 attributes each (two short strings, three integers), loaded in one
transaction. "× raw" is the file size divided by the bytes of the ids, attribute names and
values themselves.

| Entities | Cells | Input rows | File bytes, v1 | × raw | **File bytes, v2** | **× raw** |
|---|---|---|---|---|---|---|
| 100 | 1 300 | 4 096 | 1 048 736 | 133.6 | **262 304** | **33.4** |
| 1 000 | 12 989 | 32 768 | 8 388 768 | 105.6 | **2 097 312** | **26.4** |
| 10 000 | 129 901 | 262 144 | 67 109 024 | 83.5 | **16 777 376** | **20.9** |
| 40 000 (the declared maximum) | 519 599 | 1 048 576 | 268 435 616 | | **67 109 024** | |

**Times.** *v1* and *v2*: both programs run in turns on 2026-12-28 with no other test running, two
rounds each, both values given.
*Full run*: v2 once more, at the end of the complete run reported here.
**These are the times of a fast state of the laptop.** Later complete runs on the same day, of a program
that differs only in names or in one rare path, were slower: with 10 000 entities 2 to 2.3 times for
the load and 2.6 to 3.2 times for an update; with 1 000 entities single measurements up to 12 times.
Plain lookups were 1.4 to 2 times slower as well, which points to the machine and not to the program;
the cause was not looked for. 12 threads were used,
the automatic number on this machine. **The `Open` rows leave out most of the real cost of opening:** the
test archives use a cheap key derivation (scrypt with N = 2^10) so that thousands of openings fit
into the tests. With the default, N = 2^15, which every archive made by `ml-database create` uses
unless told otherwise, opening an empty archive takes 0.08 s (best of 5, run of
2026-12-28T19:49:44Z); add about that much to each `Open` figure below, and to "Reopening".

100 entities:

| | v1 | v2 | full run |
|---|---|---|---|
| Load | 0.015, 0.016 s | 0.012, 0.013 s | 0.011 s |
| Update | 0.009, 0.010 s | 0.008, 0.008 s | 0.006 s |
| Insert | 0.008, 0.010 s | 0.007, 0.006 s | 0.006 s |
| Delete | 0.010, 0.010 s | 0.007, 0.008 s | 0.007 s |
| VACUUM | 0.013, 0.012 s | 0.010, 0.010 s | 0.009 s |
| Open | 0.003, 0.002 s | 0.002, 0.002 s | 0.002 s |
| `GET` hit | 3.96, 4.02 µs | 3.29, 3.19 µs | 2.70 µs |
| `GET` absent entity | 1.60, 1.60 µs | 1.30, 1.21 µs | 1.12 µs |
| `GET` absent attribute | 7.29, 7.23 µs | 5.65, 5.19 µs | 4.98 µs |

1 000 entities:

| | v1 | v2 | full run |
|---|---|---|---|
| Load | 0.158, 0.144 s | 0.127, 0.092 s | 0.091 s |
| Update | 0.056, 0.087 s | 0.064, 0.038 s | 0.076 s |
| Insert | 0.075, 0.054 s | 0.041, 0.031 s | 0.032 s |
| Delete | 0.065, 0.065 s | 0.044, 0.037 s | 0.038 s |
| VACUUM | 0.091, 0.111 s | 0.056, 0.053 s | 0.048 s |
| Open | 0.009, 0.010 s | 0.003, 0.003 s | 0.003 s |
| `GET` hit | 4.50, 4.27 µs | 3.42, 3.14 µs | 2.81 µs |
| `GET` absent entity | 1.62, 1.65 µs | 1.36, 1.25 µs | 1.11 µs |
| `GET` absent attribute | 7.51, 7.72 µs | 6.05, 5.41 µs | 4.90 µs |

10 000 entities:

| | v1 | v2 | full run |
|---|---|---|---|
| Load | 1.172, 1.115 s | 0.722, 0.650 s | 0.706 s |
| Update | 0.359, 0.384 s | 0.197, 0.195 s | 0.248 s |
| Insert | 0.460, 0.457 s | 0.239, 0.201 s | 0.240 s |
| Delete | 0.492, 0.522 s | 0.259, 0.224 s | 0.235 s |
| VACUUM | 0.823, 0.794 s | 0.326, 0.341 s | 0.499 s |
| Open | 0.061, 0.057 s | 0.013, 0.019 s | 0.015 s |
| `GET` hit | 6.49, 6.04 µs | 3.98, 3.99 µs | 3.79 µs |
| `GET` absent entity | 2.00, 2.12 µs | 1.70, 1.41 µs | 1.40 µs |
| `GET` absent attribute | 10.39, 12.19 µs | 7.06, 7.44 µs | 7.43 µs |
| Peak memory of the test process | 323, 326 MiB | 235, 238 MiB | 234 MiB |

40 000 entities, the declared maximum:

| | v1 | v2 | full run |
|---|---|---|---|
| Load | 4.5, 4.1 s | 2.8, 2.7 s | 2.7 s |
| One-value update | 1.4, 1.3 s | 1.1, 0.9 s | 1.1 s |
| Full verification | 0.4, 0.4 s | 0.2, 0.2 s | 0.2 s |
| Open | 0.3, 0.2 s | 0.1, 0.1 s | 0.1 s |
| Peak memory of the test process | 1035, 1026 MiB | 825, 789 MiB | 840 MiB |

Update, insert and delete are one statement each, i.e. one full commit. Training needs more
passes than in v1 (18 to 40 for the loads of the full run), but each reads a quarter of the memory.

**By number of threads**, 10 000 entities, seconds, complete run (one measurement each; every
setting wrote the same bytes):

| Threads | Update | Rebuild (VACUUM) | VERIFY |
|---|---|---|---|
| 4, without processor-specific code | 0.57 | 1.22 | 0.143 |
| 1 | 0.77 | 1.76 | 0.126 |
| 2 | 0.43 | 0.91 | 0.066 |
| 4 | 0.26 | 0.55 | 0.048 |
| 8 | 0.22 | 0.42 | 0.034 |
| 12 (automatic here) | 0.21 | 0.36 | 0.030 |
| 14 | 0.21 | 0.39 | 0.035 |
| 16 | 0.25 | 0.49 | 0.029 |
| 20 (all) | 0.76 | 1.23 | 0.029 |

Using all processors is slower than using 12 to 16.

Read counts, asserted exactly by the test: an existing short integer fact costs 5 cell
reads; a missing attribute of an entity with 5 attributes costs 9 (4 plus the confirmation
against its attribute directory); a missing entity costs 2; a one-value update on an
archive of N live cells costs `2N + 1` reads (259 803 for N = 129 901), plus one per filler
cell in a nearly empty archive, plus training. (It was `3N + 1` before: every live cell was read
back and then read again by the walk that compares it.)

**The declared maximum size.** 40 000 entities of 5 attributes: 519 599 live cells of at
most 524 288, 1 048 576 input rows, a file of 67 109 024 bytes. In the complete run: staging
1.2 s; the load commit 2.7 s (collecting 0.2, training 2.2 in 40 passes and 8 687 306
corrections, verification 0.1, saving 0.1); largest weight magnitude 8 894 of 32 767. 3 000 random
samples of four attributes each: every value exact; absent entities and attributes: none
reported present. Full verification 0.2 s (519 599 reads). A one-value update 1.1 s (14 passes,
1 039 199 reads). Reopening 0.1 s. Staging 2 000 more entities and committing: "capacity
exhausted: 529599 cells needed, at most 524288 allowed", generation and file header
unchanged. The largest incremental commit there can be: 11 300 entities replaced in one transaction,
519 599 live and 135 486 removed cells, 0.625 patterns per row: 4.1 s, 47 passes, largest weight
12 634. Peak resident memory of the whole test 840 MiB; the one-commit-at-a-time figures of v1 do not
include such a commit.

What this says about the concept: the file is 21 to 33 times larger than the data it holds. About
4 to 8 of that is the network (weight bytes per cell byte; in v1 it was 16 to 32, so most of what
v1 paid was its one-bit outputs, not the concept), about 5 is the layout of a fact in cells, with
its tags, names and directory. A point lookup takes some microseconds; and every single change
costs passes over the whole archive, because everything is collected and re-read to certify that
nothing else moved.

## 3. Command-line and terminal tests

297 checks through pipes and files, 0 failures, against the ordinary program; the simulated crashes use
`ml-database-hooks`, the same program with the fault-injection entry compiled in. A check
confirms that the ordinary program ignores the fault-injection variable.

* Creation (file mode 600, exact empty size 4 256 bytes, the state id printed and equal to
  the one found at open); outcomes and exit codes; restart.
* Each refusal at open carries its own first word: `WRONG_PASSPHRASE`; `ARCHIVE_ERROR` for a
  file that fails authentication; `CANNOT_OPEN` for a truncated file, a missing file, a file
  that is not an archive, a symbolic link to an archive, a foreign file with the lock's
  name, a foreign file with the temporary name; `IN_USE` for an archive held by another
  process. No lock file appears next to a missing file, a non-archive or a link.
* Pinning: `--expect-state` accepts the state last seen (in either letter case), refuses
  the archive after a further commit and after an older authentic copy was put back; an
  empty or malformed value is a usage error, not a disabled check; `--min-generation` and
  `--expect-id` likewise; so are a `--max-rho` and a `--kdf-log2n` outside their range.
* Input: byte-order mark and CRLF (neither counts against the line limit: a line of exactly
  1 MiB is accepted with both, one byte more is not); malformed UTF-8 (refused, session
  continues); an over-long line (refused, not truncated, and counted as refused inside a
  transaction); a last line without a line terminator (refused, not executed: its end may be
  missing; a byte-order mark or a carriage return alone is no line); no memory to read a line
  inside a transaction (the session ends with status 6 and says that the line was not executed
  and that the transaction is gone; hooks build); `--ascii`; `--echo` prints the statement as a
  quoted literal, and a line built to erase and replace a result on a terminal comes out
  without escape or carriage-return bytes and cannot pass for a result line; `--strict`;
  `--confirm-absence`; `--canonical`; an unfinished transaction at end of input; `COMMIT`
  reporting a refused statement.
* Simulated crashes (hooks build): while writing the temporary file and just before the
  replace (the next open reports and removes the leftover; nothing acquired; the structure
  verifies; generation unchanged); right after the replace (the change is present although
  never reported, and the generation shows it); eleven kinds of injected failure answer
  `REJECTED`, leave no debris and let the session continue; a commit whose rename cannot be
  confirmed says "durability not confirmed" in its own line; a creation interrupted while
  writing leaves no archive and does not block the next creation; a change of passphrase
  interrupted before the replace leaves the old passphrase valid and the new one not, and
  interrupted after it the other way round.
* Real `kill -9` during sessions that stage 12 000 entities and commit them into an archive of
  400: five at fixed delays, nine from the moment the temporary file appears to 0.3 s later.
  12 of the 14 processes were still running when killed; after 7 of the kills a temporary
  file was on disk. Every time the archive verified and held either exactly the old 400
  entities (12 times) or exactly the new 12 400 (2 times), and no temporary file survived the
  next open.
* Access rights: a commit keeps permission bits set by the user (640); an archive marked
  read-only is not replaced (`REJECTED`) and stays as it was; in a directory that cannot be
  opened for flushing the commit stands and says "durability not confirmed" (this one is a
  real system refusal, not an injected one); a read-only archive that has no lock file yet
  can be opened again and again.
* Output that cannot be written: when the reader of a pipe goes away, and on a full output
  device, the session stops with exit status 7 and the statements after the lost result
  are not executed; with standard output closed by the caller the program behaves as with
  a null device and writes nothing into its own lock file.
* A second process is refused while the first holds the archive; the capacity limit
  rejects cleanly from the command line; REKEY works end to end; without a new passphrase,
  or with one that cannot be used, it is an invalid request that says which.

57 checks at a pseudo-terminal, 0 failures, with standard output captured separately:
passphrases are typed twice at creation and never shown, a stale environment variable is
not used, a mistyped repetition creates nothing; the prompt changes inside a transaction and
goes to the terminal, while standard output holds only lines that begin with a status word;
a pasted statement longer than the terminal hands over is refused and counted, an over-long
passphrase is refused; `REKEY` typed; Ctrl+D at the prompt and in the middle of a line;
Ctrl+C and a termination signal at the passphrase prompt end the program with echo switched
back on; a Ctrl+C that the caller had set to be ignored stays ignored.

### 3.1 macOS

The complete run of `scripts/run_all.sh` on a hosted Mac (2026-12-28T21:21:42Z; macOS 15.8, Intel Core
i7-8700B, 4 processors, Apple clang 17): **passed**. 0 warnings in all six builds; 46 test groups,
210 322 checks, 0 failures; 293 command-line checks; 58 at a pseudo-terminal; launcher 7 of 7; 35 503
checks under the address and undefined-behaviour sanitizers and 3 171 under ThreadSanitizer, 0
reports; byte-identical archives from all builds. It took 13 minutes. Two groups of checks that were
sharpened afterwards (the terminal tests, now 59, and the memory scan) were run again there: passed.

The complete run was repeated there on the refactored program (2026-12-29T11:02:03Z, the same kind of
machine): **passed**. 0 warnings in all six builds; 210 489 checks, 0 failures; 293 command-line checks; 59
at a pseudo-terminal; launcher 7 of 7; 35 638 checks under the address and undefined-behaviour sanitizers
and 3 171 under ThreadSanitizer, 0 reports; byte-identical archives from all builds. It took 11½ minutes.

The very first attempts, before those runs, did not pass, and that was worth having:

* **One defect of the program.** If a replace leaves neither image of the file and memory runs out at
  that moment, the answer must be "unknown state". With Apple's C++ library making that error needs
  memory, so the answer was "the previous or the new state" instead. The error is now made before
  the replace.
* *Tests that assumed Linux.* The scan of the process memory used `/proc`; it now asks the macOS kernel
  for the regions of the process. The terminal tests waited for ever for a terminal that was already
  gone. A test left in memory, in its own copy of a file, what it then looked for. The refusal of new
  threads cannot be provoked there and is reported as not checked. ThreadSanitizer is started
  without `setarch`, which macOS does not have and does not need.
* *Weaker there.* The scan for leftovers in memory found none on either system, and found the live
  copies planted as controls on both. That it would also see a copy in freed memory, or on the stack of
  an ended thread, is shown on Linux only.
* *A difference to know.* macOS does not hand over a typed line that is longer than its limit: the
  terminal stops taking characters until something is deleted. Linux hands it over cut, and the
  program refuses it. In neither case is a part of a line executed.

What it does not show: anything about Macs with an Apple chip (none could be had), nor what
a loss of power leaves.

## 4. Reviews

The program and its documents were read in six rounds by independent readers, who worked from the
files and did not run the C++; many wrote models of their own to check a claim. **They were
language-model agents (Claude), like the co-author of the program, not people.** No human expert
has audited the code or its cryptography.

* **Rounds one to four** (before the network was changed) covered the engine, the platform code, the
  command line, confidentiality and the tests: 163 findings in all, many of them the same defect
  seen from several sides. None showed a wrong value returned or an unverified change saved. The
  serious ones concerned what surrounds the engine and were fixed: a change made through a
  symbolic link went to a private copy; a flush that did not reach the drive on macOS; a refused
  thread that ended the process during a change; a foreign file that could be deleted; test
  hooks active in the ordinary program; output that a stored text could forge on a terminal.
* **Round five** read the code that uses several threads, from the C++ memory model and with a model
  of the way threads share the work: nothing critical or major.
* **Round six** had five readers attack the idea of byte neurons before it was built, and two read the
  program and its tests afterwards. The idea was corrected in three places
  ([BYTE-NEURONS.md](BYTE-NEURONS.md)); in the program nothing critical or major was found, one
  wrong line of output was corrected, and several tests that had become too weak were
  replaced.

The fixes that followed the last round were tested, and read by nobody but their author.

Findings that were **not** implemented, and stand as limits (also in DESIGN.md 10; the
console history and the key-derivation memory in 7.4):

* The remains of an interrupted commit are examined and then deleted by name; a file that
  another program places at that name in between would be deleted unexamined.
* On Windows every reparse point is refused as an archive path, not only links.
* Access-control lists and extended attributes are not carried from the old file to the
  new one at a commit; on Windows the new file takes the directory's access list.
* A hard link, or a Windows 8.3 short name, is a second name with its own lock.
* The Windows console keeps typed statements in its own command history.
* The key-derivation work memory is wiped but not page-locked.
* The test program assumes an ASCII work directory on Windows.

## 5. Sanitizers, reproducibility, and earlier evidence

* AddressSanitizer + UndefinedBehaviorSanitizer (`-O1`): the full test program at reduced
  sizes (35 511 checks; the two process-memory scans, the maximum-size test and the timing by
  number of threads are skipped in this build, the other 42 groups run) and a command-line
  session of 20 statements, 0 reports. The memory-exhaustion test runs here too, with 1 350 runs.
* ThreadSanitizer (`-O1`): five groups at reduced sizes, 3 182 checks, 0 reports.
* The same 28-commit script (bulk load, deletes, updates, a drop, VACUUM, one more insert)
  from the same seed file under `-O0`, `-O2` and `-O3 -march=native`, in a build without the
  processor-specific code, and on one thread: the five archives are byte-identical (524 448 bytes), the outputs and query answers are identical, and
  the `-O0` build reads the `-O3` archive identically. This supports the claim that a read
  is a pure integer function. On macOS the builds of Apple clang were compared among themselves in the
  same way (3.1); the two compilers are compared with each other only through the reference vectors.
  All of it is on one architecture, x86-64.
* **Supported only by JavaScript models**, tagged `[ref]` in DESIGN.md, and not by a test of this
  program: what a holder of several versions of a file can link between them; how close the trained
  weights come to the solution of a linear system; the comparison with a code of XOR
  equations; how much of a removed value can be estimated from the weights; the behaviour of
  the training rule with other constants. The author's two models are in `tools/model/`; the
  reviewers' models are not in this repository.

## 6. What the evidence does and does not establish

* **Shown by execution**, with two compilers (g++ 13, Apple clang 17) on two operating systems and
  machines of one architecture (x86-64): the claims of sections 2 and 3, for the inputs listed there.
  Numbers and times are those of the Linux machine.
* **Shown by agreement of independent implementations**: that the specification determines
  the file bytes, and that this program follows it, for the key chain, the cell codec, the
  input code, training (incremental and from zero), scrubbing, fillers, the canonical
  layout, the header and the authentication code, on the vectors of FORMAT.md 10. Both
  reference implementations cover sections 1 to 8, not the statement language, and both give
  every vector. Not covered by them: REKEY, trainings that fail, networks above 4 096 rows.
* **Proved** (arguments in DESIGN.md 4, under the assumptions named there): that a failed
  training commits nothing; that what is committed reads back exactly; that an absent key
  is never accepted. These proofs are about the specified procedure; that the code is that
  procedure is what the rows above support.
* **Assumed**: the security of HMAC-SHA-256 and scrypt as used; atomic rename and the
  meaning of a successful flush on the file system in use.

## 7. Not checked

* Execution on Windows; ARM processors, Macs with an Apple chip included; compilers other than g++ 13
  and Apple clang 17; the CMake build; 32-bit builds.
* Power-loss durability; network, FUSE and Windows-mounted file systems (the runs used a
  local ext4 file system inside WSL2 and the local disk of the Mac).
* Interactive use at a Windows console. (At pseudo-terminals of Linux and macOS: sections 3, 3.1.)
* The real staging limit of 2 097 152 cell changes (tested with the bound lowered to 40),
  entity or attribute counts near 2^32, more than 2^32 scrubbed cells.
* Power loss in general, and what it can leave: tried only as hand-made files (a truncated
  temporary file, one of the right length full of zeros).
* Failure of the operating system's random generator; a commit during which the archive file
  becomes unreadable only after the temporary file has been written (the same check at the
  start of the commit is tested).
* Long-running sessions, very large transactions, entities with thousands of attributes.
* A processor with only one of the two instruction sets (AVX2, SHA) was never tried; clang on
  Windows was never tried.

**Known limits.** Minor findings of the last two rounds, left as they are. None concerns
a wrong answer or a lost change.

* *Speed on other machines.* The automatic number of threads is three fifths of the
  processors, rounded down: one thread on a machine with 2 or 3. In a container or under a
  processor limit it still counts all processors of the machine, which might make a change
  slower than on one thread (not measured). `--threads T` sets it by hand. On ARM a waiting thread has no pause
  instruction and goes to sleep early, and the counters of the threads are kept 64 bytes apart, which is
  too close where a cache line has 128, as Apple chips are reported to have: several threads might slow
  each other down there (not measured). In small archives some threads are started that find
  nothing to do.
* *Memory.* Close to the memory limit of the machine a change can be `REJECTED` ("not enough
  memory", nothing changed) that would go through with `--threads 1`.
* *Large memory pages* are asked for but were not in use for archives of 16 MiB in the runs
  (they were for the 64 MiB files of v1), probably because the C library hands out memory that
  already has small pages. It concerns speed only and was not pursued.
* *One processor.* On a single thread one small change to the largest network takes 2.2 times as
  long to train as in v1 (second gate); with the automatic number of threads 1.4 to 1.6 times. The
  whole commit is nevertheless faster, because reading, checking and saving are.
* *Verification.* No test fails if the bit-by-bit check of overwriting patterns and fillers is
  removed (the one of live cells is tested), and no test makes the verification refuse a
  candidate while it runs on several threads.
* *Never exercised:* a system that refuses some threads but not all; page locks refused for the pool.
* *Coverage is narrower than the test names suggest.* Two of the five groups run under
  ThreadSanitizer do no work on several threads, and the random-operation tests are too small to
  use them. With the 32 inputs of the format, small networks are compared on at most 8 threads;
  12 and 20 threads are used only by the larger trainings. The memory scan does not prove that a
  worker thread had handled the text it looks for.
* *Other processors.* The absence of data races was observed on x86-64, whose memory order hides
  some mistakes; for ARM it rests on the reader's argument.
* *Run script.* Its
  comparison of answers would not notice if every build gave none (in this run they were not empty).
