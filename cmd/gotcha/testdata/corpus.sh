#!/bin/sh
# Get the modules of the precision ledger at their reviewed commits.
#
#   corpus.sh DIR [MODULE...]
#
# The script writes each module to a subdirectory of DIR. The default is all
# the modules that the ledger does not skip. It needs git, jq, and, for the
# modules with generated code, go.
set -eu

if [ $# -eq 0 ]; then
	echo "usage: corpus.sh DIR [MODULE...]" >&2
	exit 2
fi
ledger=$(dirname "$0")/precision.json
dir=$1
shift
if [ $# -eq 0 ]; then
	set -- $(jq -r 'to_entries[] | select(.value.url and (.value.skip | not)) | .key' "$ledger")
fi

for name in "$@"; do
	url=$(jq -er --arg name "$name" '.[$name].url' "$ledger") || {
		echo "corpus.sh: the ledger has no module $name" >&2
		exit 1
	}
	commit=$(jq -er --arg name "$name" '.[$name].commit' "$ledger")
	echo "$name $commit"
	git init -q "$dir/$name"
	git -C "$dir/$name" fetch -q --depth=1 "$url" "$commit"
	git -C "$dir/$name" -c advice.detachedHead=false checkout -q FETCH_HEAD
	setup=$(jq -r --arg name "$name" '.[$name].setup // ""' "$ledger")
	(cd "$dir/$name" && eval "$setup")
done
