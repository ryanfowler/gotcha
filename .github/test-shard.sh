#!/usr/bin/env bash
# Run one part of the tests of a package, in full length. Each test is in exactly one part.
#
#   test-shard.sh PACKAGE INDEX COUNT
set -euo pipefail

package=$1 index=$2 count=$3
export GOTCHA_TEST_CACHE="$RUNNER_TEMP/gotcha-test-cache"
mkdir -p "$GOTCHA_TEST_CACHE"

list=$(go test -vet=off -list . "$package")
names=$(grep -E '^(Test|Example|Fuzz)' <<<"$list" | awk -v n="$count" -v i="$index" 'NR % n == i' | paste -sd'|')
[ -n "$names" ] || { echo "no tests in part $index of $package"; exit 1; }
go test -vet=off -count=1 -timeout 20m -json -run "^($names)\$" "$package" > "$RUNNER_TEMP/log" || {
	jq -j 'select(.Action == "output") | .Output' "$RUNNER_TEMP/log"
	exit 1
}
echo "The slowest tests, in seconds:"
jq -r 'select(.Action == "pass" and .Test and (.Test | contains("/") | not)) | [.Elapsed, .Test] | @tsv' "$RUNNER_TEMP/log" | sort -rn > "$RUNNER_TEMP/times"
head -15 "$RUNNER_TEMP/times"
