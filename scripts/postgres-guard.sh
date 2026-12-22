#!/usr/bin/env bash
set -eu
fail() {
    echo "$1 See docs/how-to/upgrading.md: PostgreSQL 16 to 18. Never use down -v." >&2
    exit 1
}
root=/var/lib/postgresql
case "$PG_MAJOR" in
    16) root=$root/data; data=$root ;;
    18) data=$root/18/docker ;;
    *) fail 'Restore the shipped PostgreSQL image.' ;;
esac
as_postgres() {
    if [[ $(id -u) == 0 ]]; then
        gosu postgres "$@"
    else
        "$@"
    fi
}
# Docker provides the entrypoint helpers; only functions are needed here.
# shellcheck source=/dev/null
source /usr/local/bin/docker-entrypoint.sh
restore_init() {
    docker_setup_env
    docker_create_db_directories
    if [[ $(id -u) == 0 ]]; then
        gosu postgres bash "$0" --restore-init
        return
    fi
    docker_verify_minimum_env
    docker_error_old_databases
    docker_init_database_dir
    pg_setup_hba_conf postgres
    export PGPASSWORD="${PGPASSWORD:-$POSTGRES_PASSWORD}"
    docker_temp_server_start postgres
    docker_setup_db
    docker_temp_server_stop
    unset PGPASSWORD
}
if [[ ${1:-} == --restore-init ]]; then
    restore_init
    exit 0
fi
# Existing installations may have their own storage. Never initialize there.
if [[ ! -s $PGDATA/PG_VERSION || ${PREFIXD_PG_RESTORE:-} == 1 ]]; then
    [[ $PGDATA == "$data" ]] || fail 'Restore the shipped PGDATA.'
    nested=
    while read -r _ _ _ _ mountpoint _; do
        if [[ $mountpoint == "$root"/* ]]; then
            nested=1
            break
        fi
    done < /proc/self/mountinfo
    if [[ ! $root -ef /pg$PG_MAJOR || -n $nested ]]; then
        fail 'Restore the named PostgreSQL volume and remove nested mounts.'
    fi
fi
if [[ $PG_MAJOR == 16 ]]; then
    [[ -z ${PREFIXD_PG_RESTORE:-} && ! -e /pg18/.restored &&
       ( -s $PGDATA/PG_VERSION || ! -s /pg18/18/docker/PG_VERSION ) ]] ||
        fail 'PostgreSQL 18 exists. Restore PREFIXD_POSTGRES_MAJOR=18 or follow Go back.'
elif [[ ${PREFIXD_PG_RESTORE:-} == 1 ]]; then
    [[ -s /pg16/PG_VERSION && ! -e $PGDATA ]] || fail 'Restore requires a source and an unused destination.'
    touch "$root/.restoring"
    restore_init
    as_postgres pg_ctl -w start -o "-c listen_addresses=''"
    if [[ -s /tmp/prefixd-pre-restore.sql ]]; then
        as_postgres psql -X -v ON_ERROR_STOP=1 -U prefixd -d prefixd < /tmp/prefixd-pre-restore.sql
    fi
    pg_restore --exit-on-error --single-transaction -U prefixd -d prefixd
    as_postgres pg_ctl -w stop
    mv "$root/.restoring" "$root/.restored"
    exit 0
elif [[ -e $root/.restoring || ( -e $root/.restored && ! -s $PGDATA/PG_VERSION ) ||
        ( -s /pg16/PG_VERSION && ! -e $root/.restored ) ]]; then
    fail 'PostgreSQL 18 restore incomplete. Select 16 again or complete the move.'
fi
if (( $# == 0 )); then set -- postgres; fi
exec docker-entrypoint.sh "$@"
