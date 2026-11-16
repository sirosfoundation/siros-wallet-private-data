#!/usr/bin/env bash
# Tags every workspace package at its current version as <dir>/vX.Y.Z, the form
# Go needs for modules in a subfolder (so Go modules must sit at the repo root).
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

pnpm ls --recursive --depth -1 --json |
	jq -r '.[] | select(.version != null and .version != "0.0.0") | [.version, .path] | @tsv' |
	while IFS=$'\t' read -r version path; do
		tag="$(basename "$path")/v$version"

		if git rev-parse -q --verify "refs/tags/$tag" >/dev/null; then
			echo "$tag already exists"
			continue
		fi
		git tag -a "$tag" -m "$tag"
		echo "tagged $tag"
	done
