#!/bin/sh
# Runs as root in a golang container, before any build. Go 1.27.4 and later 1.27
# releases leave ML-DSA out of signature_algorithms_cert, and go-82536.diff is the
# change that does it. If the diff reverse-applies to GOROOT, the script
# reverse-applies it. If it applies forward, the toolchain lists ML-DSA already. If
# Go isn't 1.27, this code looks different, since Go 1.28 rewrote it. In those two
# cases the script prints one line and changes nothing. Otherwise it fails the build.
# Then it applies go-tls13-suites.diff on every Go version. That diff lets
# Config.CipherSuites choose the TLS 1.3 suites. When it is applied already the script
# prints one line, and when it applies in neither direction it fails the build. Every
# patch call has -N, so patch never guesses that a diff is reversed, and the calls for
# go-tls13-suites.diff have -F0, so patch never applies it to a near match.
set -eu
dir=$(cd "$(dirname "$0")" && pwd)
goroot=$(go env GOROOT)
ver=$(go env GOVERSION)
if patch -R -N -p1 --dry-run -d "$goroot" < "$dir/go-82536.diff" > /dev/null 2>&1; then
	patch -R -N -p1 -d "$goroot" < "$dir/go-82536.diff"
elif patch -N -p1 --dry-run -d "$goroot" < "$dir/go-82536.diff" > /dev/null 2>&1; then
	echo "go-patch.sh: $ver lists ML-DSA in signature_algorithms_cert already; nothing to patch"
else
	case $ver in
	go1.27.*)
		echo "go-patch.sh: go-82536.diff applies to $ver in neither direction" >&2
		exit 1
		;;
	*)
		echo "go-patch.sh: $ver is not Go 1.27, so go-82536.diff is not for it; nothing to patch"
		;;
	esac
fi
if patch -N -F0 -p1 --dry-run -d "$goroot" < "$dir/go-tls13-suites.diff" > /dev/null 2>&1; then
	patch -N -F0 -p1 -d "$goroot" < "$dir/go-tls13-suites.diff"
elif patch -R -N -F0 -p1 --dry-run -d "$goroot" < "$dir/go-tls13-suites.diff" > /dev/null 2>&1; then
	echo "go-patch.sh: $ver lets Config.CipherSuites choose the TLS 1.3 suites already; nothing to patch"
else
	echo "go-patch.sh: go-tls13-suites.diff applies to $ver in neither direction" >&2
	exit 1
fi
