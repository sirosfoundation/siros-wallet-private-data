#!/usr/bin/env bash
# Copies each crate's package.json version into its Cargo.toml, then amends the
# commit `changeset version` just made.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

updated=false
for crate_path in client/crates/*/; do
	package_file="${crate_path}package.json"
	cargo_toml="${crate_path}Cargo.toml"
	[[ -f "$package_file" && -f "$cargo_toml" ]] || continue

	package_version="$(jq -r '.version' "$package_file")"
	if [[ ! "$package_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
		echo "$package_file: not a semver version: $package_version" >&2
		exit 1
	fi
	cargo_version="$(sed -n 's/^version = "\(.*\)"/\1/p' "$cargo_toml" | head -n1)"
	[[ "$package_version" != "$cargo_version" ]] || continue

	echo "$(basename "$crate_path"): $cargo_version -> $package_version"
	sed -i "0,/^version = \".*\"/s//version = \"$package_version\"/" "$cargo_toml"
	git add "$cargo_toml"
	updated=true
done

if [[ "$updated" == false ]]; then
	echo "No crate versions to update."
	exit 0
fi

# Only the workspace's own entries change in the lockfile.
(cd client && cargo update --workspace --offline)
git add client/Cargo.lock
git commit --amend --no-edit
