#!/usr/bin/env bash
set -euo pipefail

data_volume="handshake-node-ci-data-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}-${ARCH}"
legacy_volume="handshake-node-ci-legacy-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}-${ARCH}"
cleanup() {
  docker volume rm -f "${data_volume}" "${legacy_volume}" \
    >/dev/null 2>&1 || true
}
trap cleanup EXIT

version_output="$(docker run --rm --pull=never --platform "linux/${ARCH}" \
  "$IMAGE_ID" --version)"
grep -Fx \
  "handshake-node version devel (commit ${GITHUB_SHA})" \
  <<< "${version_output}"
docker run --rm --pull=never --platform "linux/${ARCH}" \
  --entrypoint /bin/sh "$IMAGE_ID" -ec '
    test "$(id -u)" -eq 100
    test "$(id -g)" -eq 101
    test "$HOME" = /home/handshake
    test "$PWD" = /data
    test "$(readlink /home/handshake/.handshake-node)" = /data
    test ! -e /data/handshake-node.conf
    touch /data/.write-test
    rm /data/.write-test
  '
docker volume create "${data_volume}" >/dev/null
docker run --rm --pull=never --platform "linux/${ARCH}" \
  --mount "type=volume,src=${data_volume},dst=/data" \
  --entrypoint /bin/sh "$IMAGE_ID" -ec '
    test "$(id -u)" -eq 100
    test "$(id -g)" -eq 101
    test "$HOME" = /home/handshake
    test "$PWD" = /data
    test "$(readlink /home/handshake/.handshake-node)" = /data
    test "$(stat -c "%u:%g" /data)" = 100:101
    test ! -e /data/handshake-node.conf
    touch /data/.write-test
    test "$(stat -c "%u:%g" /data/.write-test)" = 100:101
    test -e /home/handshake/.handshake-node/.write-test
    rm /data/.write-test
  '
docker volume create "${legacy_volume}" >/dev/null
docker run --rm --pull=never --platform "linux/${ARCH}" \
  --mount \
    "type=volume,src=${legacy_volume},dst=/home/handshake/.handshake-node" \
  --entrypoint /bin/sh "$IMAGE_ID" -ec '
    test "$(id -u)" -eq 100
    test "$(id -g)" -eq 101
    test "$HOME" = /home/handshake
    test "$PWD" = /data
    test "$(readlink /home/handshake/.handshake-node)" = /data
    test "$(stat -c "%u:%g" /data)" = 100:101
    test ! -e /data/handshake-node.conf
    test ! -e /home/handshake/.handshake-node/handshake-node.conf
    touch /data/.write-test
    touch /home/handshake/.handshake-node/.legacy-write-test
    test "$(stat -c "%u:%g" /data/.write-test)" = 100:101
    test "$(stat -c "%u:%g" \
      /home/handshake/.handshake-node/.legacy-write-test)" = 100:101
    test -e /data/.legacy-write-test
    rm /data/.write-test
    rm /home/handshake/.handshake-node/.legacy-write-test
  '
output="$(docker run --rm --pull=never --platform "linux/${ARCH}" \
  -e HANDSHAKE_NODE_DEBUGLEVEL=show \
  "$IMAGE_ID" 2>&1)"
printf '%s\n' "${output}"
grep -q 'Supported subsystems' <<<"${output}"
if grep -Eqi 'config file|handshake-node.conf' <<<"${output}"; then
  exit 1
fi
startup_output="$(docker run --rm --pull=never \
  --platform "linux/${ARCH}" \
  -e GOMAXPROCS=2 \
  "$IMAGE_ID" --dropaddrindex 2>&1)"
printf '%s\n' "${startup_output}"
grep -Fq 'maxprocs: Honoring GOMAXPROCS="2"' \
  <<<"${startup_output}"
grep -q 'RPC service is disabled' <<<"${startup_output}"
quota_output="$(docker run --rm --pull=never \
  --platform "linux/${ARCH}" \
  --cpus=2 \
  --entrypoint /bin/sh \
  "$IMAGE_ID" -ec \
  'unset GOMAXPROCS; exec /bin/handshake-node --dropaddrindex' 2>&1)"
printf '%s\n' "${quota_output}"
grep -Fq \
  'maxprocs: Updating GOMAXPROCS=2: determined from CPU quota' \
  <<<"${quota_output}"
