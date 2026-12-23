#!/usr/bin/env bash
set -euo pipefail

sha=936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88
jar=${TLA2TOOLS_JAR:-${XDG_CACHE_HOME:-$HOME/.cache}/prefixd/tla2tools-1.7.4.jar}
verify() {
    printf '%s  %s\n' "$sha" "$1" | sha256sum --check --status || {
        echo "TLA+ tools checksum mismatch: $1" >&2
        exit 1
    }
}
if [[ ! -f $jar && -z ${TLA2TOOLS_JAR:-} ]]; then
    mkdir -p "$(dirname "$jar")"
    tmp=$(mktemp "$jar.XXXXXX")
    trap 'rm -f "$tmp"' EXIT
    curl -fsSL --max-time 60 -o "$tmp" https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar
    verify "$tmp"
    mv "$tmp" "$jar"
fi
verify "$jar"
# TLC unpacks its standard modules into the temporary directory under fixed names,
# so runs at the same time need their own. Callers start this in a private one.
exec java -Djava.io.tmpdir="$PWD" -Xmx4g -XX:+UseParallelGC -XX:ParallelGCThreads=2 -cp "$jar" tlc2.TLC -workers 4 -cleanup "$@"
