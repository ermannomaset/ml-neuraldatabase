# Independent reference implementations of FORMAT.md (format v2)

These Node.js scripts were written by language-model agents working from `docs/FORMAT.md`
only. They were not allowed to open the C++ program or each other's work. They are kept so that the comparison in `tests/ndb_tests.cpp` ("byte-exact agreement
with the independent reference model") can be repeated and extended.

| File | What it does |
|---|---|
| `refvec.js` | FORMAT.md sections 1 to 8. (Its author started from an earlier reference program for format v1 and followed the new text section by section.) Checks the primitives of section 10 and prints the three sequences of the vectors. |
| `ref.js` | A second implementation of the same sections, written from nothing. Prints the same states and writes `ref_state1.ndb` … `ref_state3.ndb` into the current directory (copies are in `tests/vectors/`). |
| `ref_read.js` | A reader that shares no code with either: opens those three files and checks header, authentication code, structure, contents and fillers. |
| `write_refs.js` | Writes the same three files with the functions of `refvec.js`. |

The two implementations agree on every field of all sixteen states. The implementations are as
the agents delivered them (only the project's name in the first comments was changed);
the lists of statements were changed afterwards by the author of
the C++ program, in both: step 6 adds 23 entities instead of 20, as one of the agents had
proposed, so that a rebuild happens only because of the condition on the number of constraints;
and sequence C was added after a reviewer had shown which mistakes the first two would not notice.

Run in a scratch directory. They need only Node's built-in modules.

What the agreement shows and what it does not is stated in `docs/RESULTS.md`: it covers the
bytes of the file for the listed statements, not the statement language, and it is a
comparison on test vectors, not a proof of equivalence.
