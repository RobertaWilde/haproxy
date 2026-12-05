#!/bin/sh

check() {
	:
}

run() {
	rootdir="${ROOTDIR:-$PWD}"
	binary="${rootdir}/tests/unit/forward-trust"
	tmpdir="$(mktemp -d "${rootdir}/.forward-trust-tmp.XXXXXX")" || exit 1
	trap 'rm -rf "$tmpdir"' EXIT

	TMPDIR="${tmpdir}" cc -std=c11 -Wall -Wextra -Werror -O2 \
		-I"${rootdir}/include" \
		"${rootdir}/tests/unit/forward_trust.c" \
		"${rootdir}/src/forward_trust.c" \
		-o "${binary}"
	"${binary}"
	rc=$?
	rm -f "${binary}"
	exit "${rc}"
}

case "$1" in
	"check")
		check
		;;
	"run")
		run
		;;
	*)
		echo "Usage: $0 {check|run}" >&2
		exit 2
		;;
esac
