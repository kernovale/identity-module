#!/bin/sh
# Prints the Git tree hash of the working tree without docs/ and recorded evidence.
set -eu
cd "$(git rev-parse --show-toplevel)"
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
export GIT_INDEX_FILE="$dir/index"
git add -A -- . ':!docs' ':!spikes/sp-001/evidence'
git write-tree
