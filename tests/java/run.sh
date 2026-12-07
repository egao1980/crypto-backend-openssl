#!/usr/bin/env bash
# Java (JDK 25+) + Bouncy Castle cross-check for the crypto fixtures.
#   tests/java/run.sh gen  DIR          make Java fixtures in DIR
#   tests/java/run.sh read FILE...      print what the JDK sees, as a gold sexp
#   tests/java/run.sh verify MANIFEST   check signatures listed in MANIFEST
# BC jars come from Maven Central, pinned by sha256, cached in tests/java/lib.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
lib="$here/lib"
bc_version=1.87
sha() {
  case "$1" in
    bcprov) echo 12d2d3dd82a9ec15e92ec7c7943ee64f6097c6dc12c07e984f1693b77565b9aa ;;
    bcpkix) echo a44be2660d72ed88673372b8cc2d53a25a5aaf27122fb803ed93f07147536aa1 ;;
    bcutil) echo af46dd381553fdc466cd0c18f8bf2144c7dbcb7337eee3e16cab15e96613ddf0 ;;
  esac
}
mkdir -p "$lib"
cp=""
for a in bcprov bcpkix bcutil; do
  jar="$lib/$a-jdk18on-$bc_version.jar"
  if [ ! -f "$jar" ]; then
    curl -fsSL -o "$jar.tmp" \
      "https://repo1.maven.org/maven2/org/bouncycastle/$a-jdk18on/$bc_version/$a-jdk18on-$bc_version.jar"
    mv "$jar.tmp" "$jar"
  fi
  got="$( (sha256sum "$jar" 2>/dev/null || shasum -a 256 "$jar") | cut -c1-64)"
  if [ "$got" != "$(sha "$a")" ]; then
    echo "sha256 mismatch for $jar: $got" >&2; rm -f "$jar"; exit 1
  fi
  cp="$cp${cp:+:}$jar"
done
exec java -cp "$cp" "$here/JavaGold.java" "$@"
