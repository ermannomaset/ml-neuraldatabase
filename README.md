# ML Neural Database

**Can a neural network be an exact, updatable database? This is an experiment that says yes, and
shows what it costs.**

ML Database stores facts (`entity → attribute → value`) by training a small neural network. Once a
change is committed, the data exist only in the network's learned weights: there is no table,
index, key list or log beside them. One encrypted file holds a small technical header, the
weights and an authentication code.

It is an archive, not a chatbot. A stored value comes back exactly, a fact that was never stored
is reported as absent, lists are complete, and a file that cannot be trusted is reported as an
error instead of being answered.

> **This is an experiment, not a product.** An ordinary encrypted database (SQLite with
> SQLCipher, for example) is smaller, faster to change and far better tested. The code was written
> largely by an AI and reviewed by AI agents; no human expert has audited its security. Do not
> trust it with secrets or with the only copy of anything.

## What it costs

| | 100 entities | 10 000 entities | 40 000 entities (the maximum) |
|---|---|---|---|
| File | 262 KB | 16.8 MB | 67 MB |
| File size ÷ size of the data | 33 | 21 | |
| Load everything | 0.01 s | 0.7 s | 2.7 s |
| Change one value | 0.01 s | 0.2 s | 1 s |
| Look up one value | 3 µs | 4 µs | |

Five attributes per entity; the better times of a laptop with 20 hardware threads. Later runs on the
same laptop were two to three times slower for changes to 10 000 entities. The hard limit is 524 288
cells of 24 bytes, about 12 MB in all, shared by names, values and structure: long strings use it up
with far fewer than 40 000 entities (a string of 65 535 bytes takes about 2 730 cells). Every change retrains the
network and then reads back everything it holds before the file is replaced, so the cost of a
change grows with the archive. Details: [docs/RESULTS.md](docs/RESULTS.md).

## How it works

```
 statements ──► parser ──► engine (entities / attributes / values, transactions, queries)
                               │  reads and writes fixed-size CELLS at ADDRESSES
                               ▼
                 cell codec: seal / open (keyed, deterministic, authenticated)
                               ▼
                 neural memory:  address ──keyed hash──► 32 signed input units
                                 32 output neurons = one byte each
                               ▼
                 one file: header · weights · authentication code
```

* One layer, 32 output neurons, 16-bit integer weights, integer arithmetic throughout: the same
  statements applied to the same archive give the same new file, byte for byte, on any number of
  threads. (Two archives created separately differ: each has its own random salt.)
* Each neuron adds up 32 weights and returns a **byte**: the number of the band in which the sum
  lies. Training is error correction with the delta rule (Widrow and Hoff, 1960), repeated until
  every stored cell reads back exactly. Why bytes and not bits, and how that cut the files to a
  quarter: [docs/BYTE-NEURONS.md](docs/BYTE-NEURONS.md).
* The network never decides anything alone. Whether a fact exists is settled by a structure stored
  in the weights themselves, and a 64-bit tag on every cell catches damage. A training that fails
  is detected and changes nothing.
* It does not generalise, on purpose: for arbitrary facts, generalising is inventing.

Is it just a table with another name? A fair question, and
[docs/DESIGN.md](docs/DESIGN.md) section 3.2 answers it with measurements, including the points
where the honest answer is uncomfortable.

## Documents

* [docs/DESIGN.md](docs/DESIGN.md): architecture, reasons, guarantees and their conditions, threat
  model, limits. Every claim is tagged as proved, measured, modelled or assumed.
* [docs/FORMAT.md](docs/FORMAT.md): the byte-exact specification, with test vectors that two
  independent programs and this one agree on.
* [docs/RESULTS.md](docs/RESULTS.md): what was actually run and measured, and what was not checked.
* [docs/BYTE-NEURONS.md](docs/BYTE-NEURONS.md): the idea that made the files four times smaller, with
  the attempts that failed.

## State of the evidence

On Linux (WSL2, g++ 13): 46 test groups with about 209 000 checks pass. At reduced sizes 42 of them
also pass under the address and undefined-behaviour sanitizers (the other four are skipped there),
and the five that concern threads under the thread sanitizer. About 300 command-line checks pass,
among them killed processes and simulated crashes; loss of power was not tested. The same complete
run passes on macOS 15 on an Intel Mac (Apple clang 17).

**Never run:** natively on Windows (it compiles without warnings with Visual Studio 2022, but this
version was not even linked there), and on any ARM processor, Macs with an Apple chip included. The
CMake build has not been tried.

## Build and try it

No dependencies beyond a C++20 compiler and the standard library.

Linux, WSL, macOS (on a Mac install Apple's command line tools and add `CXX=c++`):

```sh
make                        # build/ml-database, ml-database-hooks, ndb_tests
make test                   # run the test program (from the project directory)
scripts/run_all.sh          # build, self-test, all tests, sanitizers, reproducibility (2½ to 5 minutes on a 20-thread laptop)
```

`ml-database-hooks` is the command-line program with a fault-injection entry compiled in
(environment variable `NDB_FAULT`); only the command-line tests use it. The ordinary
`ml-database` has no such entry.

Untested routes: on Windows with Visual Studio 2022 Build Tools `build_msvc.bat`; with CMake anywhere
`cmake -B out && cmake --build out --config Release`.

If Windows application control (Smart App Control, WDAC) blocks programs you compile
yourself, build and run inside WSL; the archive file is the same on both systems.

### In VS Code

Open the project folder. **Ctrl+Shift+B** builds the program if needed and runs an example
session on a throw-away archive. *Terminal > Run Task...* also offers:

* **ML Database: open my archive** — asks for a name, creates the archive the first time, and
  opens it in the terminal, where you type the passphrase and then statements
  (`HELP` lists them, `EXIT` leaves);
* **ML Database: run the tests (reduced sizes)** and **ML Database: build**.

On Windows the tasks run inside WSL, in the distribution `Ubuntu-24.04` (change the name in
`.vscode/tasks.json` if yours differs). Archives are kept in `~/ml-database` inside WSL, which
Windows Explorer shows as `\\wsl.localhost\Ubuntu-24.04\home\<user>\ml-database`. The tasks call
`scripts/ndb.sh`, which works in any terminal.

## Use

```sh
build/ml-database create people.ndb  # asks for a new passphrase twice
build/ml-database open people.ndb    # asks for the passphrase, then reads statements
```

At a terminal the passphrase is typed (and an environment variable is not consulted, so a
stale one is never used unseen). Without a terminal it is taken from the environment
variable `NDB_PASSPHRASE` (for `REKEY`: `NDB_NEW_PASSPHRASE`), which the program removes
from its own environment once read.

Statements are read from standard input, one per line. Results go to standard output,
each starting with a status word; the banner, the prompt and notes go to standard error.
At creation, at open and after every commit the program prints the generation and a
16-digit state id; at creation and at open also the archive id.

| Status | Meaning |
|---|---|
| `OK` | a query was answered |
| `NOT_FOUND` | the entity or the attribute is not in the archive |
| `COMMITTED` | the change was trained, read back, written and renamed into place |
| `STAGED` | accepted into the open transaction; not acquired until `COMMIT` |
| `UNCHANGED` | the request would not change anything |
| `EXISTS` | `INSERT` / `CREATE` refused to overwrite |
| `REJECTED` | nothing was acquired: a commit failed (capacity, training, verification, saving, a read-only file), a statement would exceed the staging limit, or memory ran out (which also discards an open transaction); the archive is unchanged |
| `INVALID` | the request is not valid (syntax, encoding, range, type) |
| `ARCHIVE_ERROR` | the archive cannot be trusted, or (the text says so) memory ran out before the outcome of a replace could be checked; no further answers are given |
| `WRONG_PASSPHRASE`, `IN_USE`, `CANNOT_OPEN` | the archive was not opened; this says nothing about its content |

Exit status: 0 success; 2 usage; 3 an invalid statement; 4 a statement answered
`REJECTED` (`NOT_FOUND` and `EXISTS` leave the status at 0, except that with `--strict` the
session stops at the first of them with status 4); 5 the archive could not be opened or became unreliable (also: the file was replaced under
the session); 6 an internal error; 7 standard input could not be read or a result could
not be written (the session stops at once, so that statements whose results nobody sees
do not go on changing the archive).

### Example session

The answers to the queries below are asserted verbatim by the test program (group
"statement language"). The `COMMITTED` line is copied from a recorded session.

```
SET Marco Età = 25
  COMMITTED set "Marco"."Età" = 25 (new entity); generation 2, 5 cells, incremental, 12 epochs, 0.015 s, state d20620ff93c19649
SET Marco Stipendio = 1800
SET Marco Città = "Trieste"
SET Anna Età = 35
SET Anna Stipendio = 2400

GET Marco Età
  OK "Marco"."Età" = 25
GET Marco
  OK entity "Marco" has 3 attributes
    "Città" = "Trieste"
    "Età" = 25
    "Stipendio" = 1800
ENTITIES
  OK 2 entities (complete list)
    "Anna"
    "Marco"
FIND WHERE Età > 30
  OK 1 of 2 entities selected (complete list)
    "Anna"
FIND WHERE Età > 30 AND Stipendio >= 2000
  OK 1 of 2 entities selected (complete list)
    "Anna"
COUNT WHERE Età > 30 AND Stipendio >= 2000
  OK COUNT = 1 (of 2 entities)
SUM Stipendio WHERE Età >= 25
  OK SUM("Stipendio") = 4200 over 2 integer values (entities selected: 2 of 2; attribute absent: 0; not an integer: 0)
AVG Stipendio WHERE Età >= 25
  OK AVG("Stipendio") = 2100 over 2 integer values (entities selected: 2 of 2; attribute absent: 0; not an integer: 0)
GET Marco Peso
  NOT_FOUND entity "Marco" has no attribute "Peso"
GET Luca Età
  NOT_FOUND entity "Luca" does not exist
```

With entities that lack the attribute or hold another type, the answer says so:

```
FIND WHERE Età > 30
  OK 1 of 5 entities selected, 3 undetermined (complete list)
    "Anna"
    undetermined, hence not selected: 3 entities ("Età": missing in 1, other type in 2)
```

### Statements

| Statement | Effect |
|---|---|
| `CREATE id` | create an entity without attributes |
| `SET id attr = value` | insert or overwrite; creates the entity if needed; the answer says which |
| `INSERT id attr = value` | insert only; `EXISTS` if the fact is already there |
| `UPDATE id attr = value` | overwrite only; `NOT_FOUND` if it is not there |
| `DELETE id attr` | remove one attribute; the entity and its other attributes stay |
| `DROP id` | remove an entity with all its attributes |
| `GET id attr` / `GET id` | one value / all attributes of one entity |
| `EXISTS id [attr]` | existence test |
| `ENTITIES` / `ATTRIBUTES` | complete list of entity ids / attribute names with counts per type |
| `FIND [WHERE cond] [SHOW attr, …]` | entities satisfying the condition |
| `COUNT [WHERE cond]` | how many |
| `SUM attr [WHERE cond]`, `AVG`, `MIN`, `MAX` | exact aggregates over integer values |
| `BEGIN` / `COMMIT` / `ROLLBACK` | several changes, one commit; `COMMIT` says how many operations were staged and how many statements were refused |
| `VACUUM` | retrain from zero from the current content (removes traces of deleted data) |
| `VERIFY` | re-authenticate the model in memory and check every invariant |
| `STATS`, `REKEY`, `HELP`, `EXIT` | |

Conditions: `attr = v`, `!=`, `<`, `<=`, `>`, `>=`; `HAS attr`; `attr IS [NOT] INT|STRING|NULL`;
`NOT`, `AND`, `OR`, parentheses. The lexical rules are in FORMAT.md section 9.

Rules that keep data from being altered behind your back:

* **Types are explicit.** Integers are written bare (`25`, `-7`), strings always in double
  quotes (`"Trieste"`, `"25"`), `NULL` is its own value. Nothing is converted.
* **Names** (entity ids, attribute names) are 1–255 bytes of UTF-8 without control
  characters; write them bare or quoted (`"Maria Luisa"`, `"WHERE"`). **Strings** are
  0–65 535 bytes of UTF-8. **Integers** are 64-bit signed. Anything outside these limits
  is `INVALID`; nothing is truncated, trimmed, case-folded or normalized.
* **Lines.** A statement is one line of at most 1 MiB. A terminal delivers less (4094
  bytes on Linux, 1022 on macOS, about 8000 characters on a Windows console): a line that
  arrives at the terminal's limit is refused as possibly cut, never executed (macOS does not even
  hand it over: the terminal takes nothing more until you delete, Ctrl+U for all of it); put long
  statements in a file or a pipe. The same holds for a typed passphrase. In a file or a pipe
  the last line must end with a line feed: a last line without one is refused, because its
  end may be missing.
* **Identity is the id**, byte for byte. Two people called Marco are two ids with the same
  `name` attribute; `"José"` typed with a precomposed é and with e + combining accent are
  two different ids. Characters that show nothing or reorder text, and blanks other than
  the space, are always printed as `\u{…}` (the list is in FORMAT.md 9); look-alike letters
  of different scripts are not, and `--ascii` prints every non-ASCII character that way.
* **Absent is not zero, empty or NULL.** `GET` of a missing attribute is `NOT_FOUND`.
  A comparison with a missing attribute or a value of another type is *undetermined*;
  only entities whose condition is true are selected, and the result says how many were
  undetermined and why.
* **Aggregates are exact.** `SUM` uses a 128-bit accumulator. `AVG` prints the exact
  integer or reduced fraction and, for a fraction, a decimal labelled as exact or rounded.
  An average, minimum or maximum over no values is "undefined", never `0`.
* **All conditions of one `WHERE` are evaluated on the same entity.**
* **Queries inside a transaction read the committed archive** and say how many staged
  operations they leave out.

### Updating, and what "acquired" means

Outside a transaction every change is committed on its own and answers `COMMITTED` only
after the new weights have been trained, every cell has been read back from them, and the
file has been written, re-read and renamed over the old one. `REJECTED` means nothing
changed. If the process dies, the file is either the previous or the new state; the
generation and state id printed at open tell which. A `COMMITTED` line that ends in
"durability not confirmed" means the change is in place but the system did not confirm
that the rename itself reached stable storage.

`DELETE` and `DROP` make the data unreachable and overwrite its cells, but superposed
weights keep traces (DESIGN.md section 5); `VACUUM` retrains from zero so that the weights
depend only on what is left. `ml-database open --canonical` does that on every commit.

Options of `open` worth knowing: `--expect-state HEX16` refuses the archive unless it is
exactly the state you last saw. **Without it an older copy, a diverged copy or another archive
under the same passphrase opens without any warning**, because it is authentic; `--expect-id HEX8` and `--min-generation G` are weaker forms;
`--confirm-absence` re-authenticates the model in memory after every `NOT_FOUND`;
`--max-rho R` caps the size; `--strict` stops a script at the first statement that was not
acquired or answered; `--echo` repeats each statement, as a quoted literal, before its
result; `--threads T` sets how many threads a commit uses (by default three fifths of the
machine's processors; set it by hand in a container). It changes the speed, never the file.

### Files

The archive is one file, named by the path of a regular file (a symbolic link is
refused). Next to it the program keeps `<file>.lock`, an empty file that carries the
session lock and is never deleted, and, only while a commit is being written,
`<file>.tmp`. A file of either name that is not the program's own is never deleted or
written to; it blocks the archive until it is moved away (the one exception, a swap at the
moment of clean-up, is in DESIGN.md 10). On POSIX a new archive is
readable and writable by its owner only; later commits keep the permission bits you give
the file, and an archive you mark read-only is not changed.

## Layout

```
src/       the program: crypto · simd · platform · secure memory · text
           net (the neural memory) · cells (codec, addresses, structure) · archive (commit)
           query (language) · main
tests/     ndb_tests.cpp (library and language) · cli_test.sh · tty_test.py
           vectors/ (archives written by an independent reference program)
scripts/   run_all.sh (everything that produces evidence) · ndb.sh (build and start)
docs/      DESIGN · FORMAT · RESULTS · BYTE-NEURONS
tools/     reference/ (two independent implementations of FORMAT.md, in JavaScript)
           model/ (JavaScript models of the training rule)
```

## Credits

Created by **Ermanno Maset** ([@ermannomaset](https://github.com/ermannomaset)) with the support of **Claude** by **Anthropic**.

## Licence

[MIT](LICENSE): free for any use, commercial use included, as long as the copyright notice stays with
the code. There is no warranty.
