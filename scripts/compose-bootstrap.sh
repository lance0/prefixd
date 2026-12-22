#!/usr/bin/env bash
# Bootstrap a fresh Compose stack without any shared or default secret.
#
# Usage:
#   scripts/compose-bootstrap.sh env rustbgpd|gobgp   before the first `up`
#   scripts/compose-bootstrap.sh rustbgpd|gobgp       once the controller runs
#
# env PROFILE: writes a random POSTGRES_PASSWORD into the repository's .env
#   (mode 0600), which Compose requires. It keeps a password .env already sets,
#   so a rerun on a running stack succeeds. If .env has no password, it refuses
#   when a PostgreSQL volume already exists, since that database keeps the
#   password it was created with. It also records
#   COMPOSE_PROFILES=PROFILE, so plain `docker compose` commands, `down`
#   included, act on the controller and speaker too. It keeps a matching value
#   and refuses a different one: a deployment runs one speaker profile.
#   It checks both PostgreSQL volume names even when it keeps a password: an
#   existing database keeps whatever PREFIXD_POSTGRES_MAJOR .env selects (with
#   none set, Compose keeps PostgreSQL 16), while a fresh project with no
#   selector records PREFIXD_POSTGRES_MAJOR=18. It preserves an explicit valid
#   selector and refuses an empty, invalid, duplicate or shell-exported one.
#
# Both modes refuse a .env with a quote left open on its line (a multiline
# value), and require `docker compose config --services` to select the
# profile's controller and speaker from .env before acting.
#
# rustbgpd|gobgp: requires .env to record that profile, then, in the running
# controller service,
# - creates an Admin operator (PREFIXD_ADMIN_USER, default "admin") at a
#   hidden password prompt, unless an Admin already exists;
# - mints an ingest token bound to source "fastnetmon" for the detector and an
#   operator-scope token for prefixdctl into fastnetmon.token and cli.token
#   under PREFIXD_TOKEN_DIR (default .prefixd in the repository root; a
#   relative path is taken from the caller's directory). The directory is 0700,
#   each file 0600, and each token's name is recorded in <file>.name.
# - A rerun keeps existing token files, resets their mode to 0600, and checks
#   with `prefixdctl tokens verify` that each file holds a live token of this
#   database with the expected scope, source and recorded name.
#
# Each secret goes from prefixdctl's stdout straight to its file; this script
# never prints a token or passes one on a command line.

set -euo pipefail

die() {
    echo "error: $*" >&2
    exit 1
}

mode=${1:-}
profile=$mode
arguments=1
[[ "$mode" != env ]] || { profile=${2:-} && arguments=2; }
case "$#:$profile" in
    "$arguments:rustbgpd" | "$arguments:gobgp") ;;
    *)
        echo "usage: $0 env rustbgpd|gobgp, then $0 rustbgpd|gobgp" >&2
        exit 2
        ;;
esac

# Resolve a relative token directory before leaving the caller's directory.
token_dir=${PREFIXD_TOKEN_DIR:-}
if [[ -n "$token_dir" && "$token_dir" != /* ]]; then
    token_dir=$PWD/$token_dir
fi
# Compose reads docker-compose.yml and .env from the repository root.
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"
token_dir=${token_dir:-$root/.prefixd}
umask 077
env_file=$root/.env

# A shell COMPOSE_PROFILES, even an empty one, replaces the profile .env
# records for every Compose command without --profile.
[[ -z "${COMPOSE_PROFILES+set}" || "$COMPOSE_PROFILES" == "$profile" ]] ||
    die "COMPOSE_PROFILES is set to '$COMPOSE_PROFILES' in your environment, and it overrides .env for every Compose command; run 'unset COMPOSE_PROFILES', rerun this, and keep it unset for later Compose commands"
# These change which file plain Compose commands read instead of .env, so the
# check below would confirm a different configuration than the one they use.
for variable in COMPOSE_DISABLE_ENV_FILE COMPOSE_ENV_FILES; do
    [[ -z "${!variable+set}" ]] ||
        die "$variable is set in your environment, and it changes which env file every Compose command reads instead of $env_file; run 'unset $variable', rerun this, and keep it unset for later Compose commands"
done

switch_help="a deployment runs one speaker profile. To switch speakers, follow the drained target transfer in docs/how-to/upgrading.md, stop the stack with 'docker compose down' (never -v), then change COMPOSE_PROFILES in $env_file"

# Sets $value to what .env assigns to $1, read the way Compose reads it, and
# $found to whether a line assigns it. Compose takes `KEY=VALUE`, `KEY: VALUE`
# and `export KEY=VALUE`, ignores whitespace around the value and a CR line
# end, keeps a quoted value's content as written, and ends an unquoted value
# at " #". Dies when .env cannot be read, since an unreadable file is not one
# without the line, and on any form it cannot read exactly. Never prints the
# value: it may be a secret.
read_env() {
    local key=$1 line status=0 quote rest
    value='' found=''
    [[ -e "$env_file" ]] || return 0
    # A quote left open on its line starts a multiline value, whose inner lines
    # are content to Compose but would look like assignments to the grep below.
    # confirm_compose_profile catches what this misses, such as an escaped quote.
    line=$(grep -nE "^[[:space:]]*(export[[:space:]]+)?[^#[:space:]=:]+[[:space:]]*[=:][[:space:]]*(\"[^\"]*|'[^']*)\$" "$env_file") || status=$?
    [[ $status -le 1 ]] || die "cannot read $env_file (see the error above); fix its permissions, then rerun"
    [[ $status -eq 1 ]] ||
        die "line ${line%%:*} of $env_file opens a quote and does not close it on that line; Compose reads that as a multiline value, which can hide COMPOSE_PROFILES or POSTGRES_PASSWORD from this script. Close the quote or move that value out of .env"
    status=0
    line=$(grep -E "^[[:space:]]*(export[[:space:]]+)?${key}[[:space:]]*[=:]" "$env_file") || status=$?
    [[ $status -le 1 ]] || die "cannot read $env_file (see the error above); fix its permissions, then rerun"
    [[ $status -eq 0 ]] || return 0
    [[ "$line" != *$'\n'* ]] || die "$env_file sets $key more than once; keep one"
    found=1
    line=${line#*"$key"}
    line=${line#"${line%%[![:space:]]*}"}
    line=${line:1}
    line=${line#"${line%%[![:space:]]*}"}
    line=${line%"${line##*[![:space:]]}"}
    quote=${line:0:1}
    if [[ "$quote" == '"' || "$quote" == "'" ]]; then
        rest=${line:1}
        [[ "$rest" == *"$quote"* ]] ||
            die "$key in $env_file opens a $quote quote and does not close it with the same quote"
        value=${rest%%"$quote"*}
        rest=${rest#*"$quote"}
        rest=${rest#"${rest%%[![:space:]]*}"}
        [[ -z "$rest" || "$rest" == "#"* ]] ||
            die "$key in $env_file has text after its closing quote; quote the whole value once"
    else
        value=${line%% #*}
        value=${value%"${value##*[![:space:]]}"}
    fi
}

# Sets $recorded to the profile .env records, or to nothing when no line sets
# it; dies on a value that is not exactly one profile, and on a different one.
read_recorded_profile() {
    read_env COMPOSE_PROFILES
    recorded=
    [[ -n "$found" ]] || return 0
    [[ -n "$value" ]] || die "COMPOSE_PROFILES in $env_file is empty; set it to $profile or delete the line"
    case "$value" in
        rustbgpd | gobgp) ;;
        *) die "COMPOSE_PROFILES in $env_file is '$value', not rustbgpd or gobgp; set it to exactly $profile" ;;
    esac
    [[ "$value" == "$profile" ]] || die "$env_file records COMPOSE_PROFILES=$value, not $profile; $switch_help"
    recorded=$value
}

# Sets $selected_major to the PostgreSQL major .env selects, or to nothing when
# no line sets it (Compose defaults to 16); dies on an empty or invalid value,
# and on a shell value that would override .env for every Compose command.
read_selected_major() {
    [[ -z "${PREFIXD_POSTGRES_MAJOR+set}" ]] ||
        die "PREFIXD_POSTGRES_MAJOR is set in your environment, and it overrides .env for every Compose command; run 'unset PREFIXD_POSTGRES_MAJOR', rerun this, and keep it unset for later Compose commands"
    read_env PREFIXD_POSTGRES_MAJOR
    selected_major=
    [[ -n "$found" ]] || return 0
    [[ -n "$value" ]] ||
        die "PREFIXD_POSTGRES_MAJOR in $env_file is empty; set it to 16 or 18, or delete the line"
    case "$value" in
        16 | 18) ;;
        *) die "PREFIXD_POSTGRES_MAJOR in $env_file is '$value', not 16 or 18; set it to exactly 16 or 18" ;;
    esac
    selected_major=$value
}

# Dies unless Compose itself, given no --profile and no shell COMPOSE_PROFILES,
# selects the controller and speaker of $profile from .env, or from the file
# named by `--env-file FILE` in $@. The line reading above is not a full .env
# parser, so this check is what makes a misread fail closed.
confirm_compose_profile() {
    local services
    services=$(
        unset COMPOSE_PROFILES
        docker compose "$@" config --services
    ) || die "cannot list the services Compose selects (see the error above); check $env_file and that docker compose runs"
    if ! grep -qx "prefixd-$profile" <<<"$services" || ! grep -qx "$profile" <<<"$services"; then
        die "Compose does not select the $profile profile from .env; check .env for a multiline or quoted value that hides COMPOSE_PROFILES"
    fi
}

# Writes .env once with its current bytes and the lines in $additions:
# a private temporary file in the same directory, renamed over .env, so a
# failure leaves the old file whole. Compose must select $profile from the new
# file before it replaces .env.
write_env() {
    env_temporary=$(mktemp "$root/.env.XXXXXX")
    if [[ -e "$env_file" ]]; then
        cat "$env_file" >"$env_temporary"
        if [[ -s "$env_temporary" && -n "$(tail -c 1 "$env_temporary")" ]]; then
            printf '\n' >>"$env_temporary"
        fi
    fi
    printf '%s\n' "${additions[@]}" >>"$env_temporary"
    chmod 0600 "$env_temporary"
    confirm_compose_profile --env-file "$env_temporary"
    mv -f "$env_temporary" "$env_file"
    env_temporary=
}

# Labels cannot identify a bind mount or external volume. Compare only storage
# mounts (at or below /var/lib/postgresql or the configured PGDATA), the
# top-level volume definitions those mounts use, and a non-default PGDATA.
# Init scripts, certificates and other unrelated mounts are ignored. Never
# print the model.
postgres_storage() {
    POSTGRES_PASSWORD=unused docker compose "$@" config --format yaml postgres |
        awk '
            { lines[++count] = $0 }
            function trim(text) {
                sub(/^[ \t]+/, "", text)
                sub(/[ \t]+$/, "", text)
                return text
            }
            function unquote(text,    first, last) {
                first = substr(text, 1, 1)
                last = substr(text, length(text), 1)
                if ((first == "\"" && last == "\"") || (first == sprintf("%c", 39) && last == sprintf("%c", 39))) {
                    return substr(text, 2, length(text) - 2)
                }
                return text
            }
            function value_of(text, key,    value) {
                if (text ~ ("^" key ": ")) {
                    value = substr(text, length(key) + 3)
                    return trim(value)
                }
                return ""
            }
            function is_storage(target) {
                if (target == "/var/lib/postgresql" || index(target, "/var/lib/postgresql/") == 1) return 1
                if (configured != "" && (target == configured || index(target, configured "/") == 1)) return 1
                return 0
            }
            function start_mount(text) {
                text = trim(text)
                sub(/^- /, "", text)
                mount = text
                mtype = value_of(text, "type")
                source = value_of(text, "source")
                target = value_of(text, "target")
            }
            function append_mount(text) {
                text = trim(text)
                sub(/^- /, "", text)
                mount = mount "|" text
                if (mtype == "" && text ~ /^type: /) mtype = value_of(text, "type")
                if (source == "" && text ~ /^source: /) source = value_of(text, "source")
                if (target == "" && text ~ /^target: /) target = value_of(text, "target")
            }
            function flush_mount() {
                if (!has_mount) return
                if (is_storage(target)) {
                    lines_out[++out_count] = "mount|" mount
                    if (mtype == "volume" && source != "") used[source] = 1
                }
                has_mount = 0
                mount = mtype = source = target = ""
            }
            function flush_definition() {
                if (definition_key != "" && (definition_key in used)) {
                    lines_out[++out_count] = "definition|" definition_key "|" definition
                }
                definition_key = ""
                definition = ""
            }
            END {
                service = in_postgres = in_environment = 0
                image = pgdata = ""
                for (i = 1; i <= count; i++) {
                    line = lines[i]
                    if (line == "services:") { service = 1; continue }
                    if (service && line ~ /^[^ ]/) { service = 0; continue }
                    if (!service) continue
                    if (line ~ /^  [^ ]/) {
                        in_postgres = (line == "  postgres:")
                        in_environment = 0
                        continue
                    }
                    if (!in_postgres) continue
                    if (line ~ /^    environment:$/) { in_environment = 1; continue }
                    if (in_environment && line ~ /^      [^ ]/) {
                        raw = trim(line)
                        if (raw ~ /^PGDATA[ ]*:/) {
                            sub(/^PGDATA[ ]*:[ ]*/, "", raw)
                            pgdata = unquote(trim(raw))
                        }
                        continue
                    }
                    if (line ~ /^    [^ ]/) in_environment = 0
                    if (line ~ /^    image: /) {
                        raw = trim(line)
                        image = value_of(raw, "image")
                    }
                }
                default_pgdata = image ~ /postgres:18/ ? "/var/lib/postgresql/18/docker" : "/var/lib/postgresql/data"
                configured = pgdata != "" ? pgdata : default_pgdata
                if (pgdata != "" && pgdata != default_pgdata) {
                    lines_out[++out_count] = "pgdata|" pgdata
                }
                service = in_postgres = in_volumes = has_mount = saw_volumes = 0
                mount = mtype = source = target = ""
                for (i = 1; i <= count; i++) {
                    line = lines[i]
                    if (line == "services:") { service = 1; continue }
                    if (service && line ~ /^[^ ]/) { flush_mount(); service = 0; continue }
                    if (!service) continue
                    if (line ~ /^  [^ ]/) {
                        flush_mount()
                        in_postgres = (line == "  postgres:")
                        in_volumes = 0
                        continue
                    }
                    if (!in_postgres) continue
                    if (in_volumes) {
                        if (line ~ /^      - /) {
                            flush_mount()
                            has_mount = 1
                            start_mount(line)
                            continue
                        }
                        if (line ~ /^        / && has_mount) { append_mount(line); continue }
                        flush_mount()
                        in_volumes = 0
                    }
                    if (line == "    volumes:") {
                        in_volumes = 1
                        has_mount = 0
                        saw_volumes = 1
                    }
                }
                flush_mount()
                in_top = 0
                definition_key = definition = ""
                for (i = 1; i <= count; i++) {
                    line = lines[i]
                    if (line == "volumes:") { in_top = 1; continue }
                    if (!in_top) continue
                    if (line ~ /^[^ ]/) { flush_definition(); in_top = 0; continue }
                    if (line ~ /^  [^ ]/) {
                        flush_definition()
                        definition_key = trim(line)
                        sub(/:$/, "", definition_key)
                        definition_key = unquote(definition_key)
                        continue
                    }
                    if (line ~ /^    /) {
                        raw = trim(line)
                        definition = definition == "" ? raw : definition "|" raw
                    }
                }
                flush_definition()
                if (!saw_volumes) exit 1
                for (i = 1; i <= out_count; i++) print lines_out[i]
            }
        ' | LC_ALL=C sort
}

if [[ "$mode" == env ]]; then
    # The shell environment beats .env for every Compose command, so an
    # exported value would initialize PostgreSQL with a password .env lacks.
    [[ -z "${POSTGRES_PASSWORD+set}" ]] ||
        die "POSTGRES_PASSWORD is set in your environment, and it overrides .env for every Compose command; run 'unset POSTGRES_PASSWORD', rerun this, and keep it unset for later Compose commands"
    [[ ! -L "$env_file" ]] || die "$env_file is a symbolic link; edit the intended file directly"
    # One env run at a time, from the first read of .env through the write:
    # two concurrent runs would both find no password and both append one.
    env_lock=$root/.env.lock
    if ! mkdir "$env_lock" 2>/dev/null; then
        [[ ! -d "$env_lock" || -L "$env_lock" ]] ||
            die "another 'env' run holds $env_lock; if none is running, remove that directory and rerun"
        die "cannot create the lock directory $env_lock; check that you may write to $root"
    fi
    env_temporary=
    trap 'rm -f "$env_temporary"; rmdir "$env_lock"' EXIT
    # Check the profile and selector before writing anything, so a refusal
    # changes nothing.
    read_recorded_profile
    read_selected_major
    additions=()
    read_env POSTGRES_PASSWORD
    if [[ -n "$found" ]]; then
        case "$value" in
            "")
                die "POSTGRES_PASSWORD in $env_file is empty; on an existing stack set the password its database was created with, otherwise delete the line and rerun"
                ;;
            prefixd_secret | your-secure-password)
                echo "warning: POSTGRES_PASSWORD is a published example value; PostgreSQL is not published, but change it in the database and in $env_file when you can" >&2
                ;;
        esac
        kept_password=1
    else
        kept_password=
    fi
    # A database created earlier keeps its password and may live on either the
    # PostgreSQL 16 or 18 volume, so resolve both even when .env has a password.
    # Compose needs some password only to render the project name.
    project=$(POSTGRES_PASSWORD=unused docker compose config --format yaml | sed -n '1s/^name: //p') ||
        die "cannot read the Compose project name; check that Docker runs and that you may use it"
    [[ -n "$project" ]] || die "cannot read the Compose project name"
    existing_volumes=()
    for volume in postgres-data postgres18-data; do
        # A failed listing is not an empty one: it must never lead to a new
        # password or a selector that pretends the project is fresh.
        names=$(docker volume ls -q --filter "label=com.docker.compose.project=$project" \
            --filter "label=com.docker.compose.volume=$volume") ||
            die "cannot list Docker volumes, so cannot tell whether a database already exists; check that Docker runs and that you may use it, then rerun"
        [[ -n "$names" ]] || continue
        expected="${project}_${volume}"
        if [[ "$names" != "$expected" ]]; then
            die "Docker returned '${names//$'\n'/, }' for Compose project $project volume $volume; expected '$expected'. Refusing to guess which storage belongs to this project; check the project name and the volume's Compose labels"
        fi
        existing_volumes+=("$volume")
    done
    if ((${#existing_volumes[@]} == 0)); then
        storage=$(postgres_storage) || die "cannot read the PostgreSQL storage configuration"
        standard=$(postgres_storage -f docker-compose.yml) || die "cannot read the default PostgreSQL storage configuration"
        if [[ "$storage" != "$standard" ]]; then
            [[ -n "$kept_password" ]] ||
                die "custom PostgreSQL storage may already contain a database; set POSTGRES_PASSWORD in $env_file to its password before rerunning"
            existing_volumes+=("custom storage")
        fi
    fi
    if ((${#existing_volumes[@]})); then
        if [[ -z "$kept_password" ]]; then
            die "Compose project $project already has a PostgreSQL volume (${existing_volumes[*]}), created with an earlier password. Set POSTGRES_PASSWORD in $env_file to that password (prefixd_secret if it was never set) instead"
        fi
    elif [[ -z "$kept_password" ]]; then
        password=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')
        [[ ${#password} -eq 64 ]] || die "could not read 32 random bytes"
        additions+=("POSTGRES_PASSWORD=$password")
    fi
    [[ -n "$recorded" ]] || additions+=("COMPOSE_PROFILES=$profile")
    recorded_major=
    if [[ -z "$selected_major" && ${#existing_volumes[@]} -eq 0 ]]; then
        recorded_major=18
        additions+=("PREFIXD_POSTGRES_MAJOR=18")
    fi
    if ((${#additions[@]})); then
        write_env
    else
        confirm_compose_profile
        chmod 0600 "$env_file"
    fi
    if [[ -n "$kept_password" ]]; then
        echo "Kept the POSTGRES_PASSWORD in $env_file; mode 0600."
    else
        echo "Wrote a random POSTGRES_PASSWORD to $env_file (mode 0600). The database is created with it, so keep it."
    fi
    if [[ -n "$recorded" ]]; then
        echo "Kept COMPOSE_PROFILES=$profile in $env_file."
    else
        echo "Recorded COMPOSE_PROFILES=$profile in $env_file, so plain docker compose commands, down included, also cover the controller and speaker."
    fi
    if [[ -n "$recorded_major" ]]; then
        echo "Recorded PREFIXD_POSTGRES_MAJOR=18 in $env_file for a new PostgreSQL 18 database."
    elif [[ -n "$selected_major" ]]; then
        echo "Kept PREFIXD_POSTGRES_MAJOR=$selected_major in $env_file."
    else
        echo "Left PREFIXD_POSTGRES_MAJOR unset in $env_file so the existing database keeps PostgreSQL 16."
    fi
    exit 0
fi

# The bootstrap acts on the profile the deployment records, so the operator's
# own plain Compose commands act on the same services.
read_recorded_profile
[[ -n "$recorded" ]] ||
    die "$env_file does not record the speaker profile, so plain docker compose commands, down included, would miss the controller and speaker. Run 'scripts/compose-bootstrap.sh env $profile', which keeps the password .env sets, or add the line COMPOSE_PROFILES=$profile to $env_file; then rerun this"
read_selected_major
confirm_compose_profile

service="prefixd-$mode"
compose() { docker compose --profile "$mode" "$@"; }

if [[ -z "$(compose ps --status running --quiet "$service")" ]]; then
    die "$service is not running; start it with: docker compose --profile $mode up -d --pull always --no-build"
fi

mkdir -p "$token_dir"
chmod 0700 "$token_dir"

# One run at a time: two concurrent runs would both mint, and the later rename
# would leave the first token live but stored nowhere. mkdir is atomic, and
# portable where flock(1) is not installed.
lock=$token_dir/.lock
if ! mkdir "$lock" 2>/dev/null; then
    [[ ! -d "$lock" || -L "$lock" ]] ||
        die "another bootstrap holds $lock; if none is running, remove that directory and rerun"
    die "cannot create the lock directory $lock; check that you own $token_dir and that nothing else is named .lock there"
fi
temporary=
trap 'rm -f "$temporary"; rmdir "$lock"' EXIT

# Read the whole list first: a failed listing must stop here, not look empty.
operators=$(compose exec -T "$service" prefixdctl --format json operators list)
compact=$(tr -d '[:space:]' <<<"$operators")
if [[ "$compact" == *'"role":"admin"'* ]]; then
    echo "An Admin operator already exists; skipping operator creation."
else
    admin=${PREFIXD_ADMIN_USER:-admin}
    echo "Creating Admin operator '$admin'; choose its dashboard password."
    # Needs a terminal for the hidden prompt; without one prefixdctl refuses.
    compose exec "$service" prefixdctl operators create --username "$admin" --role admin
fi

# The canonical form prefixd accepts: prefixd_ and 43 base64url characters
# encoding 32 bytes, whose last character carries no stray bits; one line.
token_line=$'^prefixd_[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]\n$'

# A kept file must still hold a live token of this database, with the scope and
# source this script gives it: `down -v` deletes every token, and a swapped,
# emptied or truncated file must not pass. prefixdctl reads the secret on
# stdin and prints only its record.
check_kept() {
    local file=$1 scope=$2 source=$3 record name expected
    chmod 0600 "$file"
    record=$(compose exec -T "$service" prefixdctl --format json tokens verify <"$file") ||
        die "$file does not hold a live token of this database (see the error above; docker compose down -v deletes tokens); delete $file and $file.name, then rerun"
    record=$(tr -d '[:space:]' <<<"$record")
    name=${record#*\"name\":\"}
    name=${name%%\"*}
    local want="an $scope token"
    if [[ "$source" == - ]]; then
        expected='"source":null'
    else
        expected="\"source\":\"$source\""
        want+=" bound to $source"
    fi
    [[ "$record" == *"\"scope\":\"$scope\""* && "$record" == *"$expected"* ]] ||
        die "$file holds token '$name', which is not $want; were the token files swapped? Delete $file and $file.name, then rerun"
    if [[ -f "$file.name" ]]; then
        chmod 0600 "$file.name"
        [[ "$(<"$file.name")" == "$name" ]] ||
            die "$file holds token '$name', but $file.name records '$(<"$file.name")'; delete both, then rerun"
    else
        echo "warning: $file has no recorded name; it holds token '$name'" >&2
    fi
    echo "Keeping $file (token '$name')."
}

# mint FILE NAME SCOPE SOURCE (- for none)
mint() {
    local file=$token_dir/$1 name=$2 scope=$3 source=$4 content
    if [[ -e "$file" ]]; then
        check_kept "$file" "$scope" "$source"
        return
    fi
    local args=(--name "$name" --scope "$scope")
    [[ "$source" == - ]] || args+=(--source "$source")
    local revoke="docker compose exec $service prefixdctl tokens revoke $name"
    temporary=$(mktemp "$token_dir/.token.XXXXXX")
    # prefixdctl's details line ends "The token below is shown once", but the
    # token goes to the file, not the terminal: drop that sentence.
    local details
    if ! details=$(compose exec -T "$service" prefixdctl tokens create "${args[@]}" 2>&1 >"$temporary"); then
        [[ -z "$details" ]] || printf '%s\n' "$details" >&2
        die "minting '$name' failed; if 'prefixdctl tokens list' shows it, revoke it: $revoke"
    fi
    [[ -z "$details" ]] || printf '%s\n' "${details// The token below is shown once./}" >&2
    # Keep trailing newlines: the output must be exactly one token line.
    content=$(
        cat "$temporary"
        printf x
    )
    if [[ ! "${content%x}" =~ $token_line ]] ||
        ! printf '%s\n' "$name" >"$file.name" ||
        ! mv "$temporary" "$file"; then
        rm -f "$file.name"
        die "token '$name' was minted but not stored; revoke it: $revoke"
    fi
    temporary=
    echo "Wrote $file (token '$name'). The token is not printed, and this file is its only copy."
}

stamp=$(date -u +%Y%m%d-%H%M%S)
mint fastnetmon.token "fastnetmon-$stamp" ingest fastnetmon
mint cli.token "cli-$stamp" operator -

cat <<EOF

Next steps:
  # prefixdctl in the controller, reading the operator token on stdin:
  docker compose exec -T -e PREFIXD_TOKEN_FILE=/dev/stdin $service prefixdctl status < $token_dir/cli.token

  # The detector's ingest token, bound to source "fastnetmon":
  #   $token_dir/fastnetmon.token
EOF
