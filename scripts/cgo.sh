#!/bin/sh
# Runs a command in a throwaway golang:1.27-alpine3.25 container with OpenSSL's
# headers, as the calling user, with the repo and the host's Go module and build
# caches mounted. CGO_CPUS picks the CPUs (default 0-3).
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
uid=$(id -u)
gid=$(id -g)
mod=$(go env GOMODCACHE)
cache=$(go env GOCACHE)
mkdir -p "$mod" "$cache"
exec docker run --rm --cpuset-cpus "${CGO_CPUS:-0-3}" \
	-v "$ROOT:$ROOT" -w "$PWD" \
	-v "$mod:/gomod" -v "$cache:/gocache" \
	-e GOMODCACHE=/gomod -e GOCACHE=/gocache -e GOFLAGS=-p=4 -e CGO_ENABLED=1 \
	-e GOTOOLCHAIN=local -e HOME=/tmp \
	golang:1.27-alpine3.25 sh -c '
apk add -q openssl-dev zlib-dev gcc musl-dev >/dev/null
grep -q "^b:" /etc/group || addgroup -g "$1" b
adduser -D -H -u "$2" -G b b
shift 2
exec su -p -s /bin/sh -c "ulimit -v 8388608; exec \"\$@\"" -- b sh "$@"
' sh "$gid" "$uid" "$@"
