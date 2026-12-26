#!/bin/sh
set -eu

# These paths are named volumes, never a bind mount of the operator's checkout.
for directory in /etc/prefixd /data /run/rustbgpd; do
    mkdir -p "$directory"
    chown -hR 999:999 "$directory"
done
chmod 0700 /etc/prefixd /data /run/rustbgpd

temporary=
trap 'if [ -n "$temporary" ]; then rm -f "$temporary"; fi' EXIT
trap 'exit 1' HUP INT TERM

for source in /usr/local/share/prefixd/configs/*.yaml; do
    name=${source##*/}
    # The profile mounts its selected main configuration read-only.
    case "$name" in prefixd*.yaml) continue ;; esac
    destination=/etc/prefixd/$name
    if [ ! -e "$destination" ] && [ ! -L "$destination" ]; then
        # A failed copy must not look like an operator file on the next start.
        temporary=$(mktemp /etc/prefixd/.init.XXXXXXXX)
        install -m 0600 -o 999 -g 999 "$source" "$temporary"
        mv -nT "$temporary" "$destination"
        # A concurrent initializer may have published the file first.
        rm -f "$temporary"
        temporary=
    fi
done
