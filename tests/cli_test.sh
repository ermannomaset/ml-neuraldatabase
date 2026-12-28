#!/usr/bin/env bash
# Command-line tests: the outcomes, their status words and exit codes, restart, encodings,
# damaged and foreign files, a wrong passphrase, state pinning, simulated crashes at every
# stage of a commit, real kill -9 during commits, locking, access rights, output failures,
# the capacity limit, rekeying.
#
#   cli_test.sh <path-to-ml-database> <work-directory> [path-to-ml-database-hooks]
#
# ml-database-hooks is the same program compiled with -DNDB_TEST_HOOKS: only that build lets
# the environment variable NDB_FAULT arm a fault-injection point. Without it the simulated
# crashes are not run (and the script says so).
set -u
NDB="$1"
W="$2"
NDBH="${3:-}"
mkdir -p "$W" && cd "$W" || exit 1
export NDB_PASSPHRASE="cli test passphrase"

pass=0
fail=0
ok() { pass=$((pass + 1)); }
bad() { fail=$((fail + 1)); echo "  FAIL: $*"; }
eq() { if [ "$1" = "$2" ]; then ok; else bad "$3: got [$1] want [$2]"; fi; }
has() { case "$1" in *"$2"*) ok ;; *) bad "$3: [$1] lacks [$2]" ;; esac; }
hasnt() { case "$1" in *"$2"*) bad "$3: [$1] contains [$2]" ;; *) ok ;; esac; }
# the first word of a refusal at open is the outcome: it must be exactly the expected one
word() { case "$1" in "$2 "*) ok ;; *) bad "$3: [$1] does not start with [$2]" ;; esac; }
session() { "$NDB" open "$@" 2>/dev/null; }
banner() { "$NDB" open "$1" </dev/null 2>&1 >/dev/null; }
generation() { banner "$1" | sed -n 's/^archive open: id [0-9a-f]*, generation \([0-9]*\).*/\1/p'; }
state() { banner "$1" | sed -n 's/^archive open: .*, state \([0-9a-f]\{16\}\),.*/\1/p'; }
# GNU and BSD stat take different options
fmode() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }
fsize() { stat -c %s "$1" 2>/dev/null || stat -f %z "$1"; }
fresh() { rm -f "$1" "$1.tmp" "$1.lock"; "$NDB" create "$1" --kdf-log2n 10 </dev/null >/dev/null 2>&1; }
ROOT_USER=0
[ "$(id -u)" = "0" ] && ROOT_USER=1

echo "[cli] create"
rm -f a.ndb a.ndb.tmp a.ndb.lock
out=$("$NDB" create a.ndb --kdf-log2n 10 </dev/null 2>/dev/null); rc=$?
eq "$rc" "0" "create exit code"
has "$out" "OK created empty archive (id " "create message"
has "$out" ", generation 1, state " "create prints the state to pin"
eq "$(fmode a.ndb)" "600" "file is private to the owner"
eq "$(fsize a.ndb)" "$((128 + 64 * 64 + 32))" "empty archive size"
"$NDB" create a.ndb --kdf-log2n 10 </dev/null >/dev/null 2>&1; eq "$?" "5" "create refuses to overwrite"
eq "$(generation a.ndb)" "1" "generation of a new archive"
has "$out" "state $(state a.ndb)" "the state printed by create is the state found at open"

echo "[cli] outcomes and exit codes"
out=$(printf '%s\n' 'SET Marco Età = 25' 'SET Marco Città = "Trieste"' 'SET Anna Età = 35' 'GET Marco Età' 'GET Marco Peso' 'GET Luca Età' 'BOGUS' | session a.ndb); rc=$?
eq "$rc" "3" "an invalid statement gives exit code 3"
has "$out" 'OK "Marco"."Età" = 25' "value"
has "$out" 'NOT_FOUND entity "Marco" has no attribute "Peso"' "absent attribute"
has "$out" 'NOT_FOUND entity "Luca" does not exist' "absent entity"
has "$out" 'INVALID unknown statement' "invalid request"
eq "$(printf '%s\n' "$out" | grep -c '^COMMITTED ')" "3" "three commits acknowledged"
out=$(printf '%s\n' 'GET Marco Città' 'ENTITIES' 'COUNT WHERE Età > 30' | session a.ndb); rc=$?
eq "$rc" "0" "queries only: exit code 0"
has "$out" 'OK "Marco"."Città" = "Trieste"' "value after restart"
has "$out" 'OK 2 entities (complete list)' "listing after restart"
has "$out" 'OK COUNT = 1 (of 2 entities)' "count after restart"
eq "$(generation a.ndb)" "4" "generation after three commits"
out=$(printf '%s\n' 'GET Luca x' 'GET Marco Età' | session a.ndb --confirm-absence); rc=$?
eq "$rc" "0" "confirmed absence: exit code"
has "$out" 'NOT_FOUND entity "Luca" does not exist' "confirmed absence is still plain absence on an intact archive"
has "$out" 'OK "Marco"."Età" = 25' "the session continues after a confirmed absence"

echo "[cli] refusals at open: each has its own word"
out=$(NDB_PASSPHRASE="wrong" "$NDB" open a.ndb </dev/null 2>&1); rc=$?
eq "$rc" "5" "wrong passphrase exit code"
word "$out" "WRONG_PASSPHRASE" "wrong passphrase"
out=$(env -u NDB_PASSPHRASE "$NDB" open a.ndb </dev/null 2>&1); rc=$?
eq "$rc" "2" "no passphrase and no terminal"
cp a.ndb damaged.ndb
# another value than the one that is there, whatever it is
old=$(od -An -tu1 -j3000 -N1 a.ndb | tr -d ' ')
printf "\\$(printf '%03o' $((old ^ 85)))" | dd of=damaged.ndb bs=1 seek=3000 conv=notrunc 2>/dev/null
cmp -s a.ndb damaged.ndb && bad "the damaged copy is not damaged" || ok
out=$("$NDB" open damaged.ndb </dev/null 2>&1); rc=$?
eq "$rc" "5" "damaged file exit code"
word "$out" "ARCHIVE_ERROR" "a file that fails authentication"
has "$out" "corrupted" "damage is named"
head -c 1000 a.ndb > short.ndb
out=$("$NDB" open short.ndb </dev/null 2>&1); rc=$?
eq "$rc" "5" "truncated file exit code"
word "$out" "CANNOT_OPEN" "a file whose length does not fit its header"
out=$("$NDB" open missing.ndb </dev/null 2>&1); rc=$?
eq "$rc" "5" "missing file exit code"
word "$out" "CANNOT_OPEN" "a missing file"
[ -e missing.ndb.lock ] && bad "a lock file was created for a file that does not exist" || ok
for i in $(seq 1 20); do echo "just some notes, line $i"; done > notes.txt
out=$("$NDB" open notes.txt </dev/null 2>&1); rc=$?
eq "$rc" "5" "not an archive: exit code"
word "$out" "CANNOT_OPEN" "a file that is not an archive"
[ -e notes.txt.lock ] && bad "a lock file was created next to a file that is not an archive" || ok
ln -s a.ndb link.ndb
out=$("$NDB" open link.ndb </dev/null 2>&1); rc=$?
eq "$rc" "5" "symbolic link: exit code"
word "$out" "CANNOT_OPEN" "an archive is not opened through a symbolic link"
[ -L link.ndb ] && ok || bad "the link was replaced"
[ -e link.ndb.lock ] && bad "a lock file was created under the link's name" || ok
rm -f link.ndb
fresh f.ndb
printf 'xyz' > f.ndb.lock
out=$("$NDB" open f.ndb </dev/null 2>&1); rc=$?
eq "$rc" "5" "foreign lock file: exit code"
word "$out" "CANNOT_OPEN" "a foreign file with the lock's name is in the way, not 'in use'"
eq "$(fsize f.ndb.lock)" "3" "the foreign lock file is left as it was"
rm -f f.ndb.lock
fresh z.ndb
cp z.ndb z.ndb.tmp
out=$("$NDB" open z.ndb </dev/null 2>&1); rc=$?
eq "$rc" "5" "foreign temporary file: exit code"
word "$out" "CANNOT_OPEN" "a foreign file with the temporary name blocks the open"
[ -e z.ndb.tmp ] && ok || bad "the foreign temporary file was deleted"
rm -f z.ndb.tmp

echo "[cli] pinning the archive and its state"
st=$(state a.ndb)
eq "${#st}" "16" "the state id is printed at open"
"$NDB" open a.ndb --expect-state "$st" </dev/null >/dev/null 2>&1; eq "$?" "0" "the expected state is accepted"
"$NDB" open a.ndb --expect-state "$(printf '%s' "$st" | tr 'a-f' 'A-F')" </dev/null >/dev/null 2>&1; eq "$?" "0" "the state may be given in upper case"
"$NDB" open a.ndb --expect-state "" </dev/null >/dev/null 2>&1; eq "$?" "2" "an empty expected state is a usage error, not a disabled check"
"$NDB" open a.ndb --expect-state "abc" </dev/null >/dev/null 2>&1; eq "$?" "2" "a malformed expected state is a usage error"
cp a.ndb old.ndb
g_old=$(generation a.ndb)
out=$(printf '%s\n' 'SET pin x = 1' | session a.ndb)
st_new=$(state a.ndb)
has "$out" "state $st_new" "every COMMITTED line carries the new state id"
[ "$st_new" != "$st" ] && ok || bad "the state id did not change with a commit"
out=$("$NDB" open a.ndb --expect-state "$st" </dev/null 2>&1); rc=$?
eq "$rc" "5" "a state that is not the expected one is refused"
word "$out" "ARCHIVE_ERROR" "state mismatch"
cp a.ndb new.ndb
cp old.ndb a.ndb                                   # someone puts an older, authentic copy back
"$NDB" open a.ndb </dev/null >/dev/null 2>&1; eq "$?" "0" "an older authentic copy opens when nothing is pinned"
"$NDB" open a.ndb --expect-state "$st_new" </dev/null >/dev/null 2>&1; eq "$?" "5" "pinning the state detects the rollback"
"$NDB" open a.ndb --min-generation "$((g_old + 1))" </dev/null >/dev/null 2>&1; eq "$?" "5" "a minimum generation detects the rollback"
"$NDB" open a.ndb --min-generation "$g_old" </dev/null >/dev/null 2>&1; eq "$?" "0" "the minimum generation itself is accepted"
cp new.ndb a.ndb
id=$(banner a.ndb | sed -n 's/^archive open: id \([0-9a-f]*\),.*/\1/p')
"$NDB" open a.ndb --expect-id "$id" </dev/null >/dev/null 2>&1; eq "$?" "0" "the expected archive id is accepted"
"$NDB" open a.ndb --expect-id 00000000 </dev/null >/dev/null 2>&1; eq "$?" "5" "another archive id is refused"
"$NDB" open a.ndb --expect-id "" </dev/null >/dev/null 2>&1; eq "$?" "2" "an empty expected id is a usage error"
"$NDB" open a.ndb --expect-id "xyz" </dev/null >/dev/null 2>&1; eq "$?" "2" "a malformed expected id is a usage error"
"$NDB" open a.ndb --min-generation "" </dev/null >/dev/null 2>&1; eq "$?" "2" "an empty minimum generation is a usage error"
"$NDB" open a.ndb --min-generation "abc" </dev/null >/dev/null 2>&1; eq "$?" "2" "a malformed minimum generation is a usage error"
"$NDB" open a.ndb --max-rho 16 </dev/null >/dev/null 2>&1; eq "$?" "2" "an out-of-range --max-rho is a usage error"
"$NDB" open a.ndb --max-rho 0 </dev/null >/dev/null 2>&1; eq "$?" "2" "--max-rho 0 is a usage error"
rm -f kx.ndb kx.ndb.lock; "$NDB" create kx.ndb --kdf-log2n 9 </dev/null >/dev/null 2>&1; eq "$?" "2" "an out-of-range --kdf-log2n is a usage error"
[ -e kx.ndb ] && bad "an archive was created with a refused work factor" || ok

echo "[cli] encodings"
out=$(printf '\xEF\xBB\xBFGET Marco Età\r\nGET Marco Città\r\n' | session a.ndb)
has "$out" 'OK "Marco"."Età" = 25' "byte-order mark and CRLF are not data"
has "$out" 'OK "Marco"."Città" = "Trieste"' "CRLF line"
out=$(printf 'GET Marco \xff\nGET Marco Età\n' | session a.ndb); rc=$?
eq "$rc" "3" "invalid UTF-8 is an invalid request"
has "$out" 'INVALID the statement is not well-formed UTF-8' "invalid UTF-8 message"
has "$out" 'OK "Marco"."Età" = 25' "the session continues after an invalid line"
out=$(printf '%s\n' 'GET Marco Città' | session a.ndb --ascii)
has "$out" 'OK "Marco"."Citt\u{E0}" = "Trieste"' "ascii display mode"
out=$(printf '%s\n' 'GET Marco Età' | session a.ndb --echo)
has "$out" '> "GET Marco Età"' "echo mode shows the statement as a quoted literal"
out=$(printf '# \033[2K\033[1A\rOK "Marco"."Et\xc3\xa0" = 99999\nGET Marco Et\xc3\xa0\n' | session a.ndb --echo)
hasnt "$out" "$(printf '\033')" "an echoed line carries no terminal control codes"
hasnt "$out" "$(printf '\r')" "an echoed line carries no raw carriage return"
eq "$(printf '%s\n' "$out" | grep -c '^OK ')" "1" "an echoed line cannot pass for a result line"
has "$out" 'OK "Marco"."Età" = 25' "the genuine result is still there"
long=$(head -c 1100000 /dev/zero | tr '\0' 'x')
out=$(printf 'SET big v = "%s"\nGET Marco Età\n' "$long" | session a.ndb)
has "$out" 'INVALID the line is longer than 1 MiB' "over-long line is refused, not truncated"
has "$out" 'OK "Marco"."Età" = 25' "the session continues after an over-long line"
out=$(printf 'BEGIN\nSET lim x = 1\nSET big v = "%s"\nCOMMIT\n' "$long" | session a.ndb)
has "$out" 'COMMITTED 1 staged operation (1 statement of this transaction was refused and is not part of it)' "an over-long line inside a transaction counts as refused"
pad=$(head -c 1048574 /dev/zero | tr '\0' 'x')     # with the leading "# " exactly 1 MiB
out=$(printf '# %s\r\nGET Marco Età\n' "$pad" | session a.ndb)
hasnt "$out" 'INVALID' "the carriage return of a CR LF does not count against the line limit"
has "$out" 'OK "Marco"."Età" = 25' "and the statement after that line is answered"
out=$(printf '\xEF\xBB\xBF# %s\r\nGET Marco Età\n' "$pad" | session a.ndb)
hasnt "$out" 'INVALID' "nor does a leading byte-order mark"
has "$out" 'OK "Marco"."Età" = 25' "and the statement after that line is answered too"
out=$(printf '\xEF\xBB\xBF' | session a.ndb); rc=$?
eq "$rc" "0" "input that is only a byte-order mark holds no line: exit code"
eq "$out" "" "and no answer"
out=$(printf 'GET Marco Età\n\r' | session a.ndb); rc=$?
eq "$rc" "0" "a lone carriage return after the last line is no line either"
out=$(printf '# %sx\nGET Marco Età\n' "$pad" | session a.ndb)
has "$out" 'INVALID the line is longer than 1 MiB' "one byte more is too long"
out=$(printf 'GET Marco Età\nSET Marco Età = 2' | session a.ndb); rc=$?
eq "$rc" "3" "input that ends in the middle of a line: exit code"
has "$out" 'INVALID the input ends in the middle of this line' "a last line without its terminator is refused, not executed"
out=$(printf '%s\n' 'GET Marco Età' | session a.ndb)
has "$out" 'OK "Marco"."Età" = 25' "nothing of the unfinished line was acquired"

echo "[cli] strict mode and unfinished transactions"
out=$(printf '%s\n' 'GET Luca x' 'SET never reached = 1' | session a.ndb --strict); rc=$?
eq "$rc" "4" "strict mode exit code"
out=$(printf '%s\n' 'GET never reached' | session a.ndb)
has "$out" 'NOT_FOUND entity "never" does not exist' "strict mode stopped before the next statement"
out=$(printf '%s\n' 'BEGIN' 'SET tmp x = 1' 'SET Marco Età = 99' | session a.ndb)
has "$out" 'STAGED set "tmp"."x" = 1' "staged is reported as staged"
has "$out" 'the open transaction was discarded (2 staged operations not committed)' "end of input discards the transaction"
out=$(printf '%s\n' 'GET tmp x' 'GET Marco Età' | session a.ndb)
has "$out" 'NOT_FOUND entity "tmp" does not exist' "staged insert never acquired"
has "$out" 'OK "Marco"."Età" = 25' "staged update never acquired"
out=$(printf '%s\n' 'BEGIN' 'INSERT Marco Età = 1' 'COMMIT' | session a.ndb)
has "$out" 'UNCHANGED nothing to commit (1 statement of this transaction was refused)' "COMMIT says how many statements were refused"
out=$(printf '%s\n' 'SET canon x = 1' | session a.ndb --canonical --threads 1)
has "$out" 'rebuilt from zero' "--canonical retrains from zero on every commit"

echo "[cli] simulated crashes inside a commit"
out=$(printf '%s\n' 'SET nohook x = 1' | NDB_FAULT=train_fail "$NDB" open a.ndb 2>/dev/null)
has "$out" 'COMMITTED set "nohook"."x" = 1' "the ordinary program has no fault-injection entry"
if [ -n "$NDBH" ] && [ -x "$NDBH" ]; then
  g0=$(generation a.ndb)
  for point in crash_mid_write crash_before_rename; do
    printf '%s\n' 'SET crash x = 1' | NDB_FAULT=$point "$NDBH" open a.ndb >/dev/null 2>&1; rc=$?
    eq "$rc" "77" "$point: process died"
    [ -e a.ndb.tmp ] && ok || bad "$point: expected a leftover temporary file"
    note=$(banner a.ndb)
    has "$note" "interrupted commit was found and discarded" "$point: reported at next open"
    [ -e a.ndb.tmp ] && bad "$point: temporary file not removed" || ok
    out=$(printf '%s\n' 'GET crash x' 'VERIFY' 'GET Marco Età' | session a.ndb)
    has "$out" 'NOT_FOUND entity "crash" does not exist' "$point: nothing acquired"
    has "$out" 'OK verified' "$point: structure intact"
    has "$out" 'OK "Marco"."Età" = 25' "$point: previous data intact"
    eq "$(generation a.ndb)" "$g0" "$point: generation unchanged"
  done
  printf '%s\n' 'SET crash x = 1' | NDB_FAULT=crash_after_rename "$NDBH" open a.ndb >/dev/null 2>&1; rc=$?
  eq "$rc" "77" "crash_after_rename: process died before reporting"
  out=$(printf '%s\n' 'GET crash x' 'VERIFY' | session a.ndb)
  has "$out" 'OK "crash"."x" = 1' "crash_after_rename: the commit is durable although it was never reported"
  has "$out" 'OK verified' "crash_after_rename: structure intact"
  eq "$(generation a.ndb)" "$((g0 + 1))" "crash_after_rename: the generation tells that it happened"
  for point in train_fail verify_fail save_create save_write flush_fail readback_fail readback_mac_fail rename_fail corrupt_candidate corrupt_intent duplicate_digest; do
    out=$(printf '%s\n' 'SET fault x = 1' 'GET Marco Età' | NDB_FAULT=$point "$NDBH" open a.ndb 2>/dev/null); rc=$?
    eq "$rc" "4" "$point: exit code"
    has "$out" 'REJECTED ' "$point: reported as rejected"
    has "$out" 'OK "Marco"."Età" = 25' "$point: the session continues on the previous state"
    out=$(printf '%s\n' 'GET fault x' | session a.ndb)
    has "$out" 'NOT_FOUND entity "fault" does not exist' "$point: nothing acquired"
    [ -e a.ndb.tmp ] && bad "$point: debris left behind" || ok
  done
  # a commit that stands although something about it is not confirmed says so in its own line
  for point in dirsync_fail replace_reports_failure; do
    out=$(printf '%s\n' "SET $point x = 1" | NDB_FAULT=$point "$NDBH" open a.ndb 2>/dev/null); rc=$?
    eq "$rc" "0" "$point: exit code"
    has "$out" "COMMITTED set \"$point\".\"x\" = 1" "$point: acquired"
    has "$out" 'durability not confirmed' "$point: the note is in the COMMITTED line"
    out=$(printf '%s\n' "GET $point x" | session a.ndb)
    has "$out" "OK \"$point\".\"x\" = 1" "$point: the value is there after reopening"
  done
  # no memory for a line inside a transaction: the session ends, acquires nothing and says so
  g0=$(generation a.ndb)
  note=$(printf '%s\n' 'BEGIN' 'SET nomem x = 1' 'COMMIT' | NDB_FAULT=line_memory "$NDBH" open a.ndb 2>&1 >/dev/null); rc=$?
  eq "$rc" "6" "no memory for a line: exit code"
  has "$note" 'internal error: not enough memory to read or answer a line; it was not executed, the open transaction was discarded; stopped' "no memory for a line: what happened is said"
  eq "$(generation a.ndb)" "$g0" "no memory for a line: nothing acquired"
  # an interrupted creation leaves no archive and does not block the next attempt
  rm -f c0.ndb c0.ndb.tmp c0.ndb.lock
  NDB_FAULT=crash_mid_write "$NDBH" create c0.ndb --kdf-log2n 10 </dev/null >/dev/null 2>&1; rc=$?
  eq "$rc" "77" "create interrupted: process died"
  [ -e c0.ndb ] && bad "an interrupted creation left an archive" || ok
  "$NDB" create c0.ndb --kdf-log2n 10 </dev/null >/dev/null 2>&1; eq "$?" "0" "creation succeeds after an interrupted one"
  [ -e c0.ndb.tmp ] && bad "the remains of the interrupted creation were not removed" || ok
  # an interrupted change of passphrase: exactly one of the two passphrases opens the file
  fresh r.ndb
  printf '%s\n' 'SET r x = 1' | session r.ndb >/dev/null
  printf '%s\n' 'REKEY' | NDB_FAULT=crash_before_rename NDB_NEW_PASSPHRASE="new one" "$NDBH" open r.ndb >/dev/null 2>&1; rc=$?
  eq "$rc" "77" "rekey interrupted before the replace: process died"
  out=$(printf '%s\n' 'GET r x' | session r.ndb)
  has "$out" 'OK "r"."x" = 1' "rekey interrupted before the replace: the old passphrase still opens"
  out=$(NDB_PASSPHRASE="new one" "$NDB" open r.ndb </dev/null 2>&1)
  word "$out" "WRONG_PASSPHRASE" "rekey interrupted before the replace: the new passphrase opens nothing"
  printf '%s\n' 'REKEY' | NDB_FAULT=crash_after_rename NDB_NEW_PASSPHRASE="new one" "$NDBH" open r.ndb >/dev/null 2>&1; rc=$?
  eq "$rc" "77" "rekey interrupted after the replace: process died"
  out=$(printf '%s\n' 'GET r x' | NDB_PASSPHRASE="new one" "$NDB" open r.ndb 2>/dev/null)
  has "$out" 'OK "r"."x" = 1' "rekey interrupted after the replace: the new passphrase opens"
  out=$("$NDB" open r.ndb </dev/null 2>&1)
  word "$out" "WRONG_PASSPHRASE" "rekey interrupted after the replace: the old passphrase opens nothing"
else
  echo "  NOT RUN: no ml-database-hooks build was given (third argument)"
  bad "the simulated-crash checks need the hooks build"
fi

echo "[cli] kill -9 during real commits"
fresh k.ndb
{ echo BEGIN; for i in $(seq 1 400); do echo "SET base$i n = $i"; done; echo COMMIT; } | session k.ndb >/dev/null
base_gen=$(generation k.ndb)
{ echo BEGIN; for i in $(seq 1 12000); do echo "SET extra$i note = \"entity number $i with a longer text value\""; done; echo COMMIT; } > big.txt
{ echo BEGIN; for i in $(seq 1 12000); do echo "DROP extra$i"; done; echo COMMIT; } > drop.txt
killed=0
tmp_seen=0
old_seen=0
new_seen=0
# "tmp+x": wait until the temporary file exists, then x seconds more
for delay in 0.05 0.2 0.4 0.6 0.8 tmp+0 tmp+0 tmp+0 tmp+0.005 tmp+0.01 tmp+0.02 tmp+0.03 tmp+0.05 tmp+0.3; do
  "$NDB" open k.ndb < big.txt >/dev/null 2>&1 &
  pid=$!
  case "$delay" in
    tmp+*)
      while [ ! -e k.ndb.tmp ] && kill -0 "$pid" 2>/dev/null; do :; done
      [ "$delay" = "tmp+0" ] || sleep "${delay#tmp+}" ;;
    *) sleep "$delay" ;;
  esac
  if kill -9 "$pid" 2>/dev/null; then killed=$((killed + 1)); fi
  wait "$pid" 2>/dev/null
  [ -e k.ndb.tmp ] && tmp_seen=$((tmp_seen + 1))
  out=$(printf '%s\n' 'VERIFY' 'COUNT' 'GET base7 n' | session k.ndb)
  has "$out" 'OK verified' "kill after ${delay}s: structure intact"
  has "$out" 'OK "base7"."n" = 7' "kill after ${delay}s: old data intact"
  [ -e k.ndb.tmp ] && bad "kill after ${delay}s: a temporary file survived the next open" || ok
  g=$(generation k.ndb)
  if [ "$g" = "$base_gen" ]; then
    old_seen=$((old_seen + 1))
    has "$out" 'OK COUNT = 400 (of 400 entities)' "kill after ${delay}s: old state complete"
  else
    new_seen=$((new_seen + 1))
    has "$out" 'OK COUNT = 12400 (of 12400 entities)' "kill after ${delay}s: new state complete"
    out=$(session k.ndb < drop.txt | tail -1)
    has "$out" 'COMMITTED' "kill after ${delay}s: reset for the next round"
    base_gen=$(generation k.ndb)
  fi
done
[ "$killed" -ge 7 ] && ok || bad "only $killed of 14 processes were still running when killed"
[ "$tmp_seen" -ge 1 ] && ok || bad "no kill fell while the temporary file existed"
echo "  processes killed while running: $killed of 14; temporary file on disk after $tmp_seen of the kills; old state found $old_seen times, new state $new_seen times"

echo "[cli] locking"
fresh l.ndb
(sleep 3) | "$NDB" open l.ndb >/dev/null 2>&1 &
holder=$!
sleep 1
out=$("$NDB" open l.ndb </dev/null 2>&1); rc=$?
eq "$rc" "5" "second process is refused"
word "$out" "IN_USE" "an archive held by another process"
wait "$holder"
"$NDB" open l.ndb </dev/null >/dev/null 2>&1; eq "$?" "0" "lock released when the first process ends"

echo "[cli] access rights and durability"
fresh m.ndb
chmod 640 m.ndb
out=$(printf '%s\n' 'SET m x = 1' | session m.ndb)
has "$out" 'COMMITTED set "m"."x" = 1' "commit on an archive with other permission bits"
eq "$(fmode m.ndb)" "640" "a commit keeps the permission bits of the archive"
if [ "$ROOT_USER" = "0" ]; then
  chmod 440 m.ndb
  out=$(printf '%s\n' 'SET m y = 2' 'GET m x' | session m.ndb); rc=$?
  eq "$rc" "4" "read-only archive: exit code"
  has "$out" 'REJECTED the archive file is read-only' "an archive marked read-only is not replaced"
  has "$out" 'OK "m"."x" = 1' "read-only archive: still readable"
  eq "$(fmode m.ndb)" "440" "read-only archive: left as it was"
  chmod 600 m.ndb
  rm -f ro.ndb ro.ndb.lock; cp m.ndb ro.ndb; chmod 444 ro.ndb
  "$NDB" open ro.ndb </dev/null >/dev/null 2>&1; eq "$?" "0" "read-only archive without a lock file: first open"
  "$NDB" open ro.ndb </dev/null >/dev/null 2>&1; eq "$?" "0" "read-only archive: the lock file made by the first open does not block the second"
  eq "$(fmode ro.ndb.lock)" "644" "that lock file has the archive's rights, plus write for its owner"
  chmod 444 ro.ndb.lock
  "$NDB" open ro.ndb </dev/null >/dev/null 2>&1; eq "$?" "0" "a lock file that is read-only for the process is still usable"
  chmod 600 ro.ndb.lock
  rm -rf dur && mkdir dur && fresh dur/d.ndb
  chmod 300 dur                                    # entries can be made and renamed, the directory cannot be opened to flush it
  out=$(printf '%s\n' 'SET d x = 1' | session dur/d.ndb)
  chmod 700 dur
  has "$out" 'COMMITTED set "d"."x" = 1' "directory that cannot be flushed: the commit stands"
  has "$out" 'durability not confirmed' "directory that cannot be flushed: the commit says so"
else
  echo "  (running as root: the read-only and unflushable-directory checks do not apply)"
fi

echo "[cli] results that cannot be written"
{ for i in $(seq 1 6000); do echo 'GET Marco Età'; done; echo 'SET late x = 1'; } > many.txt
"$NDB" open a.ndb < many.txt 2>/dev/null | head -1 >/dev/null; rc=${PIPESTATUS[0]}
eq "$rc" "7" "a reader that goes away stops the session with exit status 7"
out=$(printf '%s\n' 'GET late x' | session a.ndb)
has "$out" 'NOT_FOUND entity "late" does not exist' "statements after the output failure were not executed"
if [ -c /dev/full ]; then
  printf '%s\n' 'SET full x = 1' 'SET full y = 2' | "$NDB" open a.ndb > /dev/full 2>/dev/null; rc=$?
  eq "$rc" "7" "a full output device stops the session with exit status 7"
  out=$(printf '%s\n' 'GET full x' 'GET full y' | session a.ndb)
  has "$out" 'OK "full"."x" = 1' "the statement whose result was lost had been acquired"
  has "$out" 'NOT_FOUND entity "full" has no attribute "y"' "nothing was executed after the lost result"
fi
printf '%s\n' 'SET closed x = 1' | "$NDB" open a.ndb >&- 2>/dev/null; rc=$?
eq "$rc" "0" "a closed standard output is treated as a null device"
eq "$(fsize a.ndb.lock)" "0" "nothing was written into the lock file through a reused descriptor"
out=$(printf '%s\n' 'GET closed x' | session a.ndb)
has "$out" 'OK "closed"."x" = 1' "the archive is intact and usable afterwards"

echo "[cli] capacity limit"
fresh c.ndb
out=$({ for i in $(seq 1 100); do echo "SET item$i v = $i"; done; echo 'COUNT'; } | "$NDB" open c.ndb --max-rho 2 2>/dev/null); rc=$?
eq "$rc" "4" "capacity: exit code"
has "$out" 'REJECTED capacity exhausted' "capacity: reported"
n=$(printf '%s\n' "$out" | grep -c '^COMMITTED ')
has "$out" "OK COUNT = $n (of $n entities)" "capacity: exactly the acknowledged entities exist"
out=$(printf '%s\n' 'VERIFY' | session c.ndb --max-rho 2)
has "$out" 'OK verified' "capacity: archive intact after rejections"

echo "[cli] rekey and selftest"
out=$(printf '%s\n' 'REKEY' | NDB_NEW_PASSPHRASE="second passphrase" "$NDB" open a.ndb 2>/dev/null)
has "$out" 'COMMITTED rekey' "rekey"
out=$(NDB_PASSPHRASE="cli test passphrase" "$NDB" open a.ndb </dev/null 2>&1); rc=$?
eq "$rc" "5" "old passphrase no longer opens"
word "$out" "WRONG_PASSPHRASE" "old passphrase after rekey"
out=$(printf '%s\n' 'GET Marco Città' | NDB_PASSPHRASE="second passphrase" "$NDB" open a.ndb 2>/dev/null)
has "$out" 'OK "Marco"."Città" = "Trieste"' "new passphrase opens the same content"
out=$(printf '%s\n' 'REKEY' | NDB_PASSPHRASE="second passphrase" "$NDB" open a.ndb 2>/dev/null); rc=$?
eq "$rc" "3" "rekey without a new passphrase is an invalid request"
has "$out" 'INVALID no new passphrase was supplied' "rekey without a new passphrase"
out=$(printf 'REKEY\n' | NDB_PASSPHRASE="second passphrase" NDB_NEW_PASSPHRASE="$(printf 'x\xff')" "$NDB" open a.ndb 2>/dev/null)
has "$out" 'INVALID the new passphrase was not accepted: the passphrase is not well-formed UTF-8' "a malformed new passphrase is named as such"
"$NDB" selftest >/dev/null 2>&1; eq "$?" "0" "selftest"
out=$("$NDB" 2>/dev/null); rc=$?
eq "$rc" "2" "usage"
eq "$out" "" "the usage text of a failing call does not go to standard output"

echo "[cli] $pass checks passed, $fail failed"
[ "$fail" = "0" ]
