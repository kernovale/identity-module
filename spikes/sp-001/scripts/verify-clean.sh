#!/bin/sh
# Exports tracked and untracked (non-ignored) files to a temporary directory and
# runs verify.mjs there, so results never depend on local node_modules or dist.
set -eu
repo=$(git rev-parse --show-toplevel)
SP001_REVISION=$("$repo/spikes/sp-001/scripts/revision.sh")
export SP001_REVISION
copy=$(mktemp -d)
trap 'rm -rf "$copy"' EXIT
cd "$repo"
git ls-files -co --exclude-standard | while IFS= read -r f; do
  if [ -f "$f" ]; then printf '%s\n' "$f"; fi
done | tar -cf - -T - | tar -xf - -C "$copy"
node "$copy/spikes/sp-001/scripts/verify.mjs" "$@"
