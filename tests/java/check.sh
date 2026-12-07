#!/usr/bin/env bash
# Re-read the fixtures with the JDK and compare with the committed gold files.
#   tests/java/check.sh            check (CI)
#   tests/java/check.sh --update   rewrite the gold files
# The fixture sets are in tests/java/sets.sh.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
fx="$here/../fixtures"
status=0
update=0
[ "${1:-}" = --update ] && update=1
compare() { # gold-file dir tmp-output
  if [ "$update" = 1 ]; then mv "$3" "$fx/$2/$1"; return; fi
  diff -u "$fx/$2/$1" "$3" || status=1
  rm -f "$3"
}
check() { # gold-file dir glob...: what the JDK sees in each file
  local gold="$1" dir="$2" out; shift 2
  out="$(mktemp)"
  # globs expand inside the fixture directory
  (cd "$fx/$dir" && eval "\"\$here/run.sh\" read $*") > "$out"
  compare "$gold" "$dir" "$out"
}
verify() { # gold-file dir manifest: signatures checked by the JDK
  local out; out="$(mktemp)"
  "$here/run.sh" verify "$fx/$2/$3" > "$out"
  compare "$1" "$2" "$out"
}
. "$here/sets.sh"
exit $status
