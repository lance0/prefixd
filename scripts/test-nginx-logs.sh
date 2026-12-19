#!/usr/bin/env bash
# Run the shipped nginx configuration and check that the SSO callback's query
# never reaches its logs, with the upstream working, refusing connections and
# unresolvable. Another route must still log normally in each state.
# An HTTPS file is started with a throwaway self-signed certificate mounted at
# the paths its ssl_certificate and ssl_certificate_key directives name.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
config=$(realpath "${1:-$root/configs/nginx.conf}")
image=nginx@sha256:fed7e14be83cbd2661a75cdc5b872d936cf155d46c327084d30b8df19ae88d72
name=prefixd-nginx-logs-$$
work=$(mktemp -d)
run=(docker run --detach --network "$name")
if [[ -n ${PREFIXD_TEST_CPUSET:-} ]]; then
  run+=(--cpuset-cpus "$PREFIXD_TEST_CPUSET")
fi

cleanup() {
  docker rm --force "$name-proxy" "$name-upstream" >/dev/null 2>&1 || true
  docker network rm "$name" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

# Print each non-comment path given to an nginx directive, once.
directive_paths() {
  local directive=$1
  awk -v directive="$directive" '
    /^[[:space:]]*#/ { next }
    NF < 2 { next }
    $1 == directive {
      path = $0
      sub(/^[[:space:]]*[^[:space:]]+[[:space:]]+/, "", path)
      sub(/[[:space:]]*;.*$/, "", path)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", path)
      gsub(/^"|"$/, "", path)
      if (path != "") print path
    }' "$config" | sort -u
}

cert_paths=()
while IFS= read -r path; do
  [[ -n $path ]] && cert_paths+=("$path")
done < <(directive_paths ssl_certificate)
key_paths=()
while IFS= read -r path; do
  [[ -n $path ]] && key_paths+=("$path")
done < <(directive_paths ssl_certificate_key)

https=
if awk '
  /^[[:space:]]*#/ { next }
  /^[[:space:]]*listen[[:space:]]/ {
    line = $0
    sub(/;.*/, "", line)
    if (line ~ /(^|[^0-9])443([^0-9]|$)/ &&
        line ~ /(^|[^[:alnum:]_])ssl([^[:alnum:]_]|$)/) found = 1
  }
  END { exit(found ? 0 : 1) }
' "$config"; then
  https=1
fi

if (( ${#cert_paths[@]} || ${#key_paths[@]} )); then
  command -v openssl >/dev/null 2>&1 ||
    fail "openssl is required to generate a throwaway certificate for the nginx configuration"
  if ! openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$work/server.key" -out "$work/server.crt" \
    -days 1 -subj "/CN=localhost" >/dev/null 2>&1; then
    fail "could not generate the throwaway certificate"
  fi
  chmod 644 "$work/server.crt" "$work/server.key"
fi

proxy_mounts=()
for path in "${cert_paths[@]}"; do
  case $path in
    /*) target=$path ;;
    *) target="/etc/nginx/$path" ;;
  esac
  proxy_mounts+=(--volume "$work/server.crt:$target:ro")
done
for path in "${key_paths[@]}"; do
  case $path in
    /*) target=$path ;;
    *) target="/etc/nginx/$path" ;;
  esac
  proxy_mounts+=(--volume "$work/server.key:$target:ro")
done

cat > "$work/upstream.conf" <<'CONF'
server {
    listen 3000;
    listen 8080;
    access_log off;
    location / { return 200 "upstream $server_port\n"; }
}
CONF
chmod 755 "$work"
chmod 644 "$work/upstream.conf"

docker network create "$name" >/dev/null
# The shell keeps this container, and its DNS names, after nginx stops.
"${run[@]}" --name "$name-upstream" \
  --network-alias dashboard --network-alias prefixd \
  --volume "$work/upstream.conf:/etc/nginx/conf.d/default.conf:ro" \
  --entrypoint sh "$image" -c 'nginx && sleep 300' >/dev/null
if ! "${run[@]}" --name "$name-proxy" \
  --volume "$config:/etc/nginx/conf.d/default.conf:ro" \
  "${proxy_mounts[@]}" "$image" >/dev/null; then
  fail "could not start the nginx container"
fi

# Print "<body> <status>" for one request to the proxy, and keep its headers.
# A request that times out prints status 000, so the caller reports the failure.
request() {
  local scheme=http
  local extra=()
  if [[ -n $https ]]; then
    scheme=https
    extra+=(--insecure)
  fi
  { docker exec "$name-proxy" curl --silent --max-time 45 "${extra[@]}" \
    --dump-header /tmp/headers --write-out ' %{http_code}' \
    --cookie '__Host-prefixd-oidc=seed-secret-cookie' \
    --user-agent "seed-agent-$2" "$scheme://127.0.0.1$1" || true; } | tr '\n' ' '
}

report_nginx_exit() {
  local status
  status=$(docker inspect --format '{{.State.ExitCode}}' "$name-proxy" 2>/dev/null || echo unknown)
  echo "nginx exited with status $status; its logs:" >&2
  docker logs "$name-proxy" >&2 || true
  fail "nginx failed to start"
}

ready=
for _ in $(seq 50); do
  if [[ $(docker inspect --format '{{.State.Running}}' "$name-proxy" 2>/dev/null) != true ]]; then
    report_nginx_exit
  fi
  if [[ $(request /v1/ready ready) == *" 200" ]]; then
    ready=1
    break
  fi
  sleep 0.2
done
if [[ -z $ready ]]; then
  if [[ $(docker inspect --format '{{.State.Running}}' "$name-proxy" 2>/dev/null) != true ]]; then
    report_nginx_exit
  fi
  fail "nginx never reached the upstream"
fi

callbacks=(/api/prefixd/v1/auth/oidc/callback /v1/auth/oidc/callback)
ports=(3000 8080)
query='?code=seed-secret-code&state=seed-secret-state'

check() {
  local state=$1 status=$2 index path reply
  for index in 0 1; do
    path=${callbacks[$index]}
    reply=$(request "$path$query" "$state-$index")
    [[ $reply == *" $status" ]] || fail "$state: $path answered '$reply'"
    if [[ $status == 200 ]]; then
      [[ $reply == *"upstream ${ports[$index]}"* ]] || fail "$state: $path reached '$reply'"
    fi
    docker exec "$name-proxy" grep -qi '^referrer-policy: no-referrer' /tmp/headers ||
      fail "$state: $path has no Referrer-Policy"
  done
  reply=$(request "/v1/health?seed-control-$state" "$state-control")
  [[ $reply == *" $status" ]] || fail "$state: the control answered '$reply'"
}

check working 200
docker exec "$name-upstream" nginx -s stop >/dev/null 2>&1
for _ in $(seq 50); do
  [[ $(request /v1/ready stopping) == *" 502" ]] && break
  sleep 0.2
done
check refused 502
docker rm --force "$name-upstream" >/dev/null
# Each nginx worker keeps its own copy of an upstream address, for the 10
# seconds set by the configuration's resolver. Let them all expire: a worker that
# still has one would wait to connect to the removed container instead. The
# control's error log entry below proves what happened, not this wait.
sleep 11
check unresolved 502

docker logs "$name-proxy" > "$work/access" 2> "$work/error"
for log in access error; do
  if grep -n 'seed-secret' "$work/$log"; then
    fail "the callback query or cookie reached the $log log"
  fi
done
for state in working refused unresolved; do
  for index in 0 1; do
    grep -q "\"GET ${callbacks[$index]} HTTP/[0-9.]*\" .*seed-agent-$state-$index" "$work/access" ||
      fail "$state: ${callbacks[$index]} has no access log entry"
  done
  grep -q "GET /v1/health?seed-control-$state HTTP" "$work/access" ||
    fail "$state: the control has no normal access log entry"
done
# The control's own error proves that each state really happened.
errors=(refused 'Connection refused' unresolved 'could not be resolved')
for index in 0 2; do
  state=${errors[$index]}
  grep "request: \"GET /v1/health?seed-control-$state" "$work/error" |
    grep -q "${errors[$index + 1]}" ||
    fail "$state: the control did not log '${errors[$index + 1]}'"
done
echo "OK: the SSO callback query stays out of nginx logs; other routes log normally"
