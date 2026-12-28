#!/usr/bin/env bash
# Builds ML Database if needed and starts it. Used by the VS Code tasks (.vscode/tasks.json);
# works from any Linux, WSL or macOS terminal as well.
#
#   scripts/ndb.sh demo          run the example session on a throw-away archive
#   scripts/ndb.sh open NAME     open the archive NAME, creating it the first time
#   scripts/ndb.sh build         only build
#   scripts/ndb.sh test          the test program at reduced sizes
#
# Archives and build products live in ~/ml-database (NDB_HOME), on the native file system: the
# program has not been tested on Windows drives mounted in WSL. NDB_HOME must be a path
# without spaces. NDB_BUILD overrides the build directory.
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
HOME_DIR="${NDB_HOME:-$HOME/ml-database}"
BUILD_DIR="${NDB_BUILD:-$HOME_DIR/build}"
NDB="$BUILD_DIR/ml-database"
say() { echo "$*" >&2; }

build() {   # $1: the program to build
  mkdir -p "$BUILD_DIR" || exit 1
  local cpus; cpus="$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)"
  make -C "$ROOT" --no-print-directory -j"$(( cpus > 8 ? 8 : cpus ))" BUILD="$BUILD_DIR" "$BUILD_DIR/$1" >&2 || { say "The build failed; see the messages above."; exit 1; }
}

demo() {
  local dir rc
  dir="$(mktemp -d)" || exit 1
  # This passphrase protects nothing: the archive exists only while the example runs.
  export NDB_PASSPHRASE="example only"
  "$NDB" create "$dir/demo.ndb" --kdf-log2n 10 </dev/null || { rm -rf "$dir"; exit 1; }
  printf '%s\n' \
    'SET Marco Età = 25' 'SET Marco Stipendio = 1800' 'SET Marco Città = "Trieste"' \
    'SET Anna Età = 35' 'SET Anna Stipendio = 2400' \
    'GET Marco Età' 'GET Marco' 'ENTITIES' \
    'FIND WHERE Età > 30' 'FIND WHERE Età > 30 AND Stipendio >= 2000' \
    'COUNT WHERE Età > 30' 'SUM Stipendio' 'AVG Stipendio' \
    'GET Marco Peso' 'GET Luca Età' \
    'SET Marco Età = 26' 'DELETE Marco Città' 'GET Marco' 'VERIFY' \
    | "$NDB" open "$dir/demo.ndb" --echo
  rc=$?
  rm -rf "$dir"
  say ""
  say "The example is over and its archive has been deleted."
  return $rc
}

open_archive() {   # $1: name
  case "$1" in
    ""|.*|-*|*[!A-Za-z0-9._-]*) say "Archive names may contain letters, digits, dot, dash and underscore."; exit 2 ;;
  esac
  local file="$HOME_DIR/${1%.ndb}.ndb"
  mkdir -p "$HOME_DIR" || exit 1
  if [ ! -e "$file" ]; then
    say "Creating $file. Choose a passphrase: without it the content cannot be recovered."
    if [ -t 0 ]; then "$NDB" create "$file" || exit $?; else "$NDB" create "$file" </dev/null || exit $?; fi
    say "Now open it with the same passphrase."
  else
    say "Opening $file"
  fi
  "$NDB" open "$file"
}

case "${1:-}" in
  build) build ml-database; say "Built $NDB" ;;
  demo)  build ml-database; demo ;;
  open)  build ml-database; open_archive "${2:-people}" ;;
  test)
    build ndb_tests
    work="$(mktemp -d)" || exit 1
    "$BUILD_DIR/ndb_tests" "$work" --smoke --vectors "$ROOT/tests/vectors"; rc=$?
    rm -rf "$work"
    exit $rc ;;
  *) sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2 ;;
esac
