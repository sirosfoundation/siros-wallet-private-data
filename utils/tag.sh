#!/usr/bin/env bash
# Tags every workspace package at its current version as <dir>/vX.Y.Z, the form
# Go needs for modules in a subfolder (so Go modules must sit at the repo root).
# Only packages others can depend on get tags: public npm packages, crates
# with `publish = true`, and Go modules. Every package must set both flags.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

pnpm ls --recursive --depth -1 --json |
	jq -r '.[]
		| select(.version != null and .version != "0.0.0")
		| [.version, .path]
		| @tsv' |
	while IFS=$'\t' read -r version path; do
		cargo="$path/Cargo.toml"

		private="$(jq -r '.private' "$path/package.json")"
		if [[ "$private" != true && "$private" != false ]]; then
			echo "$path/package.json: set \"private\" to true or false" >&2
			exit 1
		fi
		if [[ -f "$cargo" ]] &&
			! grep -qE '^publish = (true|false)$' "$cargo"; then
			echo "$cargo: set publish = true or false" >&2
			exit 1
		fi

		public=false
		[[ "$private" == false ]] && public=true
		grep -qs '^publish = true$' "$cargo" && public=true
		[[ -f "$path/go.mod" ]] && public=true
		[[ "$public" == true ]] || continue

		tag="$(basename "$path")/v$version"

		if git rev-parse -q --verify "refs/tags/$tag" >/dev/null; then
			echo "$tag already exists"
			continue
		fi
		git tag -a "$tag" -m "$tag"
		echo "tagged $tag"
	done
