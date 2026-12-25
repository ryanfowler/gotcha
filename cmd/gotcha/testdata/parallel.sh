#!/bin/sh
# Run each test of cmd/gotcha in its own process, one process for each CPU.
#
#   parallel.sh [-short]
#
# The tests change the working directory, so they cannot run at the same time
# in one process. The processes share one analysis cache. The script prints the
# output of each test that fails, and then has a status that is not 0.
set -eu

short=
if [ "${1-}" = "-short" ]; then
	short=-test.short
	shift
fi

cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
export GOTCHA_TEST_CACHE="$tmp/cache"

go test -c -o "$tmp/gotcha.test" .
"$tmp/gotcha.test" -test.list '^(Test|Example|Fuzz)' >"$tmp/tests"
test -s "$tmp/tests"
# A test that did not run has no line with its result. That is also a failure.
xargs -P "$(getconf _NPROCESSORS_ONLN)" -I{} sh -c '
	if out=$("$1" $3 -test.run "^$2\$" -test.v -test.timeout 10m 2>&1) &&
		result=$(printf "%s\n" "$out" | grep -E "^--- (PASS|SKIP)"); then
		printf "%s\n" "$result"
	else
		printf "%s: failed\n%s\n" "$2" "$out"
		exit 1
	fi' sh "$tmp/gotcha.test" {} "$short" <"$tmp/tests"
