#!/usr/bin/env bash
# Builds ML Database and runs everything that produces evidence. Logs go to results/ in the
# project, and a copy of every run is kept in results/runs/<UTC time>/; build products and
# scratch archives go to $NDB_WORK (default ~/ndb-work) so that they live on a native file
# system. NDB_WORK must be a path without spaces.
#
#   scripts/run_all.sh           build, self-test, test program, command-line and terminal
#                                tests, the same tests under sanitizers (reduced sizes), and
#                                byte-identical archives across optimisation levels
#   scripts/run_all.sh long      the same with larger random tests
#
# Parts that do not depend on each other run side by side, each in its own directory, with at
# most four threads per test so that they do not fight for the processor. The tests that
# measure times run alone, at the end, with all threads.
set -u
MODE="${1:-standard}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="${NDB_WORK:-$HOME/ndb-work}"
RES="$ROOT/results"
RUN="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$WORK" "$RES"
cd "$ROOT" || exit 1
LONG=""
[ "$MODE" = "long" ] && LONG="--long"
CPUS="$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)"
quarter=$(( CPUS / 4 )); [ "$quarter" -lt 1 ] && quarter=1
status=0
T_START=$(date +%s)
step() { echo; echo "=== $* (t+$(( $(date +%s) - T_START ))s) ==="; }
note() { echo "$*" | tee -a "$RES/summary.txt"; }
warnings() { grep -c 'warning' "$1" 2>/dev/null || true; }
sha() { { sha256sum "$1" 2>/dev/null || shasum -a 256 "$1"; } | cut -c1-16; }

# The logs this script writes. Those of an earlier run go first, so that a part that does not
# run leaves no log that looks like its own.
LOGS="summary.txt build.log build-san.log build-O0.log build-O3.log build-portable.log build-tsan.log selftest.log tests.log cli.log tty.log tests-san.log tests-tsan.log cli-san.log launcher.log"
for l in $LOGS; do rm -f "$RES/$l"; done
not_run=""
finish() {   # $1: PASS, FAIL or INTERRUPTED. Keeps a copy of the run, whatever its outcome.
  echo
  note "overall: $1$not_run in $(( $(date +%s) - T_START )) s"
  mkdir -p "$RES/runs/$RUN"
  for l in $LOGS; do [ -f "$RES/$l" ] && cp "$RES/$l" "$RES/runs/$RUN/"; done
}
# The parts run in the background, where Ctrl+C does not reach them: stop them by hand.
kill_tree() { local c; for c in $(pgrep -P "$1" 2>/dev/null); do kill_tree "$c"; done; kill -TERM "$1" 2>/dev/null; }
interrupted() { trap - INT TERM; local j; for j in $(jobs -p); do kill_tree "$j"; done; finish INTERRUPTED; exit 130; }
trap interrupted INT TERM

: > "$RES/summary.txt"
note "ML Database run_all ($MODE) on $(date -u +%Y-%m-%dT%H:%M:%SZ)"
note "host: $(uname -srm); compiler: $(${CXX:-g++} --version | head -1)"
note "cpu: $(grep -m1 'model name' /proc/cpuinfo 2>/dev/null | cut -d: -f2 | sed 's/^ //'); threads: $CPUS"

step "build: release, sanitizers, ThreadSanitizer, -O0, -O3 -march=native, portable code (from scratch, side by side)"
# from scratch, so that the warning counts below cover every source file
rm -rf "$WORK/build" "$WORK/build-san" "$WORK/build-O0" "$WORK/build-O3" "$WORK/build-portable" "$WORK/build-tsan"
make -j"$quarter" BUILD="$WORK/build" > "$RES/build.log" 2>&1 & b1=$!
make -j"$quarter" BUILD="$WORK/build-san" SAN=1 OPT=-O1 "$WORK/build-san/ndb_tests" "$WORK/build-san/ml-database" > "$RES/build-san.log" 2>&1 & b2=$!
make -j"$quarter" BUILD="$WORK/build-O0" OPT=-O0 "$WORK/build-O0/ml-database" > "$RES/build-O0.log" 2>&1 & b3=$!
make -j"$quarter" BUILD="$WORK/build-O3" OPT="-O3 -march=native" "$WORK/build-O3/ml-database" > "$RES/build-O3.log" 2>&1 & b4=$!
make -j"$quarter" BUILD="$WORK/build-portable" EXTRA=-DNDB_PORTABLE "$WORK/build-portable/ml-database" > "$RES/build-portable.log" 2>&1 & b5=$!
make -j"$quarter" BUILD="$WORK/build-tsan" TSAN=1 OPT=-O1 "$WORK/build-tsan/ndb_tests" > "$RES/build-tsan.log" 2>&1 & b6=$!
wait $b1; r1=$?; wait $b2; r2=$?; wait $b3; r3=$?; wait $b4; r4=$?; wait $b5; r5=$?; wait $b6; r6=$?
if [ $r1 -ne 0 ]; then note "build: FAILED (see results/build.log)"; tail -30 "$RES/build.log"; finish FAIL; exit 1; fi
note "build: OK ($(warnings "$RES/build.log") warnings at -O2; sanitizer build $(warnings "$RES/build-san.log"), -O0 $(warnings "$RES/build-O0.log"), -O3 -march=native $(warnings "$RES/build-O3.log"), portable $(warnings "$RES/build-portable.log"), ThreadSanitizer $(warnings "$RES/build-tsan.log"))"
NDB="$WORK/build/ml-database"
TESTS="$WORK/build/ndb_tests"

step "self-test"
if "$NDB" selftest --heavy > "$RES/selftest.log" 2>&1; then note "selftest: $(cat "$RES/selftest.log")"; else note "selftest: FAILED"; cat "$RES/selftest.log"; status=1; fi

# Runs the tests whose numbers are given on standard input, up to $4 at a time, each in a
# process and a directory of its own. $1 program, $2 work directory, $3 options.
run_tests() {
  rm -rf "$2"; mkdir -p "$2"
  NDB_T="$1" NDB_D="$2" NDB_O="$3" NDB_V="$ROOT/tests/vectors" xargs -P "$4" -I{} bash -c \
    '"$NDB_T" "$NDB_D/w{}" --index {} --vectors "$NDB_V" $NDB_O > "$NDB_D/{}.log" 2>&1; echo $? > "$NDB_D/{}.rc"; rm -rf "$NDB_D/w{}"'
}
# Puts the logs of one program together in the order of the tests. $1 directory, $2 log,
# $3 numbers. Prints "exit N - T tests, C checks, F failures".
collect() {
  local dir="$1" log="$2" rc=0 t=0 c=0 f=0 expected=0 code i line
  : > "$log"
  for i in $3; do
    expected=$((expected + 1))
    grep -v -E '^$|^[0-9]+ tests, ' "$dir/$i.log" >> "$log"
    code=$(cat "$dir/$i.rc" 2>/dev/null)
    [ "$code" = "0" ] || { rc=1; echo "  FAIL test number $i: exit status ${code:-unknown}" >> "$log"; }
    line=$(grep -E '^[0-9]+ tests, ' "$dir/$i.log" | tr -d ,)
    if [ -z "$line" ]; then echo "  FAIL test number $i ended without a result" >> "$log"; rc=1; f=$((f + 1)); continue; fi
    set -- $line                       # "N tests M checks K failures (...)"
    t=$((t + $1)); c=$((c + $3)); f=$((f + $5))
  done
  # every test that the program lists must have run, once
  if [ "$expected" -eq 0 ] || [ "$t" -ne "$expected" ]; then echo "  FAIL $t of $expected tests ran" >> "$log"; rc=1; fi
  printf '\n%d tests, %d checks, %d failures\n' "$t" "$c" "$f" >> "$log"
  echo "exit $rc - $t tests, $c checks, $f failures"
}
LIST=$("$TESTS" --list); listed=$?
ALL=$(printf '%s\n' "$LIST" | cut -d' ' -f1)
TIMED=$(printf '%s\n' "$LIST" | grep -E 'cost formulas|speed by number|declared maximum' | cut -d' ' -f1)
THREADED=$(printf '%s\n' "$LIST" | grep -E 'many threads|number of threads$|part 1$|refusals by' | grep -v 'speed by' | cut -d' ' -f1)
if [ $listed -ne 0 ] || [ -z "$ALL" ] || [ "$(printf '%s\n' "$TIMED" | grep -c .)" -ne 3 ] || [ "$(printf '%s\n' "$THREADED" | grep -c .)" -ne 5 ]; then
  note "tests: FAILED (the test program cannot list its tests, or the timed or threaded ones are not among them)"; finish FAIL; exit 1
fi
# the longest first, so that the others fill the gaps
FIRST=$(printf '%s\n' "$LIST" | grep -E 'maximum size|part 1|part 2|canonical$|new on every run|cost formulas|round trip|absent keys|cell codec|memory running out' | cut -d' ' -f1)
ORDER=$(printf '%s\n' $FIRST $ALL | awk '!seen[$0]++')

san_session() {   # a short session through the sanitized command-line program as well
  S="$WORK/san-cli"; rm -rf "$S"; mkdir -p "$S"
  NDB_PASSPHRASE="sanitizer" "$WORK/build-san/ml-database" create "$S/a.ndb" --kdf-log2n 10 </dev/null > "$RES/cli-san.log" 2>&1
  printf '%s\n' 'SET Marco Età = 25' 'SET Marco Città = "Trieste"' 'SET Anna Età = 35' 'GET Marco' 'ENTITIES' \
    'FIND WHERE Età > 30 SHOW Città' 'AVG Età' 'BEGIN' 'DELETE Marco Città' 'INSERT Anna Età = 1' 'DROP Anna' 'COMMIT' \
    'UPDATE Luca x = 1' 'EXISTS Marco Età' 'ATTRIBUTES' 'VACUUM' 'REKEY' 'VERIFY' 'STATS' 'BOGUS' \
    | NDB_PASSPHRASE="sanitizer" NDB_NEW_PASSPHRASE="sanitizer two" "$WORK/build-san/ml-database" open "$S/a.ndb" --echo --confirm-absence >> "$RES/cli-san.log" 2>&1
}

reproducibility() {   # prints one line; returns 0 if every build writes and reads the same bytes
  R="$WORK/repro"; rm -rf "$R"; mkdir -p "$R"
  export NDB_PASSPHRASE="reproducibility"
  "$NDB" create "$R/seed.ndb" --kdf-log2n 10 </dev/null > /dev/null 2>&1
  {
    echo BEGIN
    for i in $(seq 1 400); do
      echo "SET item$i number = $((i * 7919 % 100003))"
      echo "SET item$i text = \"value $i àèìòù $(printf '%*s' $((i % 40)) '' | tr ' ' '~')\""
    done
    echo COMMIT
    for i in $(seq 1 12); do echo "DELETE item$i text"; echo "UPDATE item$((i + 100)) number = $((i * 3))"; done
    echo "DROP item77"
    echo VACUUM
    echo "SET late x = 1"
  } > "$R/script.txt"
  QUERIES='ENTITIES\nSUM number\nFIND WHERE number > 50000 SHOW text\nVERIFY\n'
  # a fourth build without the processor-specific loops, and the release build on one thread
  for b in build build-O0 build-O3 build-portable; do
    cp "$R/seed.ndb" "$R/$b.ndb"
    "$WORK/$b/ml-database" open "$R/$b.ndb" < "$R/script.txt" 2>/dev/null | sed 's/, [0-9.]* s, state/, state/' > "$R/$b.out"
    printf "$QUERIES" | "$WORK/$b/ml-database" open "$R/$b.ndb" 2>/dev/null | sed 's/([0-9]* network reads)//' > "$R/$b.dump"
  done
  cp "$R/seed.ndb" "$R/one-thread.ndb"
  "$NDB" open "$R/one-thread.ndb" --threads 1 < "$R/script.txt" 2>/dev/null | sed 's/, [0-9.]* s, state/, state/' > "$R/one-thread.out"
  printf "$QUERIES" | "$NDB" open "$R/one-thread.ndb" --threads 1 2>/dev/null | sed 's/([0-9]* network reads)//' > "$R/one-thread.dump"
  # Every build must write a byte-identical archive from the same seed file and statements,
  # print the same answers, and read an archive written by another build identically.
  same=1
  for b in build-O0 build-O3 build-portable one-thread; do
    cmp -s "$R/build.ndb" "$R/$b.ndb" || { same=0; echo "  archive written by $b differs"; }
    cmp -s "$R/build.out" "$R/$b.out" || { same=0; echo "  statement output of $b differs"; }
    cmp -s "$R/build.dump" "$R/$b.dump" || { same=0; echo "  query answers of $b differ"; }
  done
  printf "$QUERIES" | "$WORK/build-O0/ml-database" open "$R/build-O3.ndb" 2>/dev/null | sed 's/([0-9]* network reads)//' > "$R/cross.dump"
  cmp -s "$R/build.dump" "$R/cross.dump" || { same=0; echo "  -O0 reads the -O3 archive differently"; }
  commits=$(grep -c '^COMMITTED' "$R/build.out")
  if [ $same -eq 1 ] && [ "$commits" -ge 20 ]; then
    echo "reproducibility: $commits commits; archives byte-identical across -O0 / -O2 / -O3 -march=native / portable code / one thread ($(wc -c < "$R/build.ndb" | tr -d ' ') bytes, sha256 $(sha "$R/build.ndb")...); answers identical"
  else
    echo "reproducibility: MISMATCH between builds (or too few commits: $commits)"; return 1
  fi
}

launcher() {   # scripts/ndb.sh as the VS Code tasks start it, from an empty directory of its own
  local h="$WORK/launcher" ok=0 out
  rm -rf "$h"
  want() { case "$out" in *"$1"*) ok=$((ok + 1)) ;; *) echo "  FAIL launcher, $2: missing [$1]"; bad=1; echo "$out" ;; esac; }
  local bad=0
  out=$(NDB_HOME="$h" bash "$ROOT/scripts/ndb.sh" demo </dev/null 2>&1) || { echo "  FAIL launcher: the example ended with an error"; bad=1; }
  want 'OK SUM("Stipendio") = 4200 over 2 integer values' "example"
  want 'NOT_FOUND entity "Luca" does not exist' "example"
  want 'OK verified: 2 entities' "example"
  want 'its archive has been deleted' "example"
  out=$(printf '%s\n' 'SET a b = 1' | NDB_PASSPHRASE=launcher NDB_HOME="$h" bash "$ROOT/scripts/ndb.sh" open mine 2>&1)
  want 'COMMITTED set "a"."b" = 1' "first opening"
  out=$(printf '%s\n' 'GET a b' | NDB_PASSPHRASE=launcher NDB_HOME="$h" bash "$ROOT/scripts/ndb.sh" open mine.ndb 2>&1)
  want 'OK "a"."b" = 1' "second opening"
  out=$(NDB_HOME="$h" bash "$ROOT/scripts/ndb.sh" open '../elsewhere' </dev/null 2>&1; echo "status $?")
  want 'status 2' "a name that is a path"
  echo "$ok of 7 checks passed"
  return $bad
}

step "tests, command line, terminal, launcher, sanitizers, reproducibility (side by side)"
# in braces, so that the job has a process that lives as long as its tests (see interrupted)
{ printf '%s\n' $ORDER | grep -v -x -F "$TIMED" | run_tests "$TESTS" "$WORK/t" "$LONG --threads 4" "$(( quarter + 1 ))"; } & j1=$!
rm -rf "$WORK/cli"
# the simulated crashes need the build that has the fault-injection entry compiled in
bash "$ROOT/tests/cli_test.sh" "$NDB" "$WORK/cli" "$WORK/build/ml-database-hooks" > "$RES/cli.log" 2>&1 & j2=$!
if command -v python3 >/dev/null 2>&1; then rm -rf "$WORK/tty"; python3 "$ROOT/tests/tty_test.py" "$NDB" "$WORK/tty" "$ROOT/scripts/ndb.sh" > "$RES/tty.log" 2>&1 & j3=$!; else j3=""; fi
launcher > "$RES/launcher.log" 2>&1 & j7=$!
if [ $r2 -eq 0 ]; then
  { printf '%s\n' $ORDER | run_tests "$WORK/build-san/ndb_tests" "$WORK/t-san" "--smoke --threads 4" "$(( quarter + 1 ))"; } & j4=$!
  san_session & j5=$!
fi
if [ $r3 -eq 0 ] && [ $r4 -eq 0 ] && [ $r5 -eq 0 ]; then reproducibility > "$WORK/repro.txt" & j6=$!; fi
if [ $r6 -eq 0 ]; then
  # On Linux ThreadSanitizer needs a fixed memory layout; macOS has no setarch and needs none
  fixed=""; command -v setarch >/dev/null 2>&1 && fixed="setarch -R"
  printf '#!/bin/sh\nexec %s "%s" "$@"\n' "$fixed" "$WORK/build-tsan/ndb_tests" > "$WORK/tsan.sh"; chmod +x "$WORK/tsan.sh"
  { printf '%s\n' $THREADED | run_tests "$WORK/tsan.sh" "$WORK/t-tsan" "--smoke --threads 8" 3; } & j8=$!
fi

wait $j2; rc=$?
note "cli: exit $rc - $(tail -1 "$RES/cli.log")"
[ $rc -ne 0 ] && { status=1; grep -n "FAIL" "$RES/cli.log" | head -40; }
if [ -n "$j3" ]; then
  wait $j3; rc=$?
  note "terminal: exit $rc - $(tail -1 "$RES/tty.log")"
  [ $rc -ne 0 ] && { status=1; head -40 "$RES/tty.log"; }
else
  note "terminal: NOT RUN (no python3)"; not_run=" (without the terminal tests)"
fi
wait $j7; rc=$?
note "launcher: exit $rc - $(tail -1 "$RES/launcher.log")"
[ $rc -ne 0 ] && { status=1; head -40 "$RES/launcher.log"; }
if [ $r3 -eq 0 ] && [ $r4 -eq 0 ] && [ $r5 -eq 0 ]; then
  wait $j6 || status=1
  note "$(cat "$WORK/repro.txt")"
else
  note "reproducibility: the -O0 / -O3 / portable builds FAILED"; status=1
fi
SANITIZER='ERROR: AddressSanitizer|runtime error:|ERROR: LeakSanitizer'
if [ $r2 -eq 0 ]; then
  wait $j5; rc=$?
  findings=$(grep -c -E "$SANITIZER" "$RES/cli-san.log")
  note "sanitized command-line session: exit $rc (3 expected: one invalid statement), $findings sanitizer reports"
  if [ $rc -ne 3 ] || [ "$findings" != "0" ]; then status=1; tail -20 "$RES/cli-san.log"; fi
  wait $j4
  line=$(collect "$WORK/t-san" "$RES/tests-san.log" "$ALL")
  findings=$(grep -c -E "$SANITIZER" "$RES/tests-san.log")
  note "sanitized tests: $line (smoke sizes), $findings sanitizer reports"
  case "$line" in "exit 0"*) ;; *) status=1; grep -n -E "FAIL|$SANITIZER" "$RES/tests-san.log" | head -40 ;; esac
  [ "$findings" = "0" ] || status=1
else
  note "sanitizer build: FAILED (see results/build-san.log)"; tail -20 "$RES/build-san.log"; status=1
fi
if [ $r6 -eq 0 ]; then
  wait $j8
  line=$(collect "$WORK/t-tsan" "$RES/tests-tsan.log" "$THREADED")
  findings=$(grep -c -E 'WARNING: ThreadSanitizer|FATAL: ThreadSanitizer' "$RES/tests-tsan.log")
  note "ThreadSanitizer: $line (smoke sizes, the tests that use many threads), $findings reports"
  case "$line" in "exit 0"*) ;; *) status=1; grep -n -E -A12 "FAIL|ThreadSanitizer" "$RES/tests-tsan.log" | head -60 ;; esac
  [ "$findings" = "0" ] || status=1
else
  note "ThreadSanitizer build: FAILED (see results/build-tsan.log)"; tail -20 "$RES/build-tsan.log"; status=1
fi
wait $j1

step "time measurements (alone, all threads)"
printf '%s\n' $TIMED | run_tests "$TESTS" "$WORK/t-timed" "$LONG" 1
cp "$WORK/t-timed/"*.log "$WORK/t-timed/"*.rc "$WORK/t/"
line=$(collect "$WORK/t" "$RES/tests.log" "$ALL")
note "tests: $line"
case "$line" in "exit 0"*) ;; *) status=1; grep -n "FAIL" "$RES/tests.log" | head -60 ;; esac

finish "$([ $status -eq 0 ] && echo PASS || echo FAIL)"
exit $status
