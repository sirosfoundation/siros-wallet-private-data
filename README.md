# SIROS Wallet Private Data

[![Test](https://github.com/sirosfoundation/siros-wallet-private-data/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/sirosfoundation/siros-wallet-private-data/actions/workflows/test.yml)
[![Lint](https://github.com/sirosfoundation/siros-wallet-private-data/actions/workflows/lint.yml/badge.svg?branch=main)](https://github.com/sirosfoundation/siros-wallet-private-data/actions/workflows/lint.yml)
[![Wasm size](https://github.com/sirosfoundation/siros-wallet-private-data/actions/workflows/wasm.yml/badge.svg?branch=main)](https://github.com/sirosfoundation/siros-wallet-private-data/actions/workflows/wasm.yml)

A new architecture for wallet private data management, with the goal
of replacing the current monolith blob and privatedata-spec.

Currently in active development, contribution instructions and documentation will be available shortly. For now contributions are discouraged.

## `.gitignore` strategy

This repo uses a **allowlist (opt-in) `.gitignore`**: by default nothing at the
project root is tracked, and we explicitly re-include the files and directories
we care about.

### What this means day to day

- New top level directories will be ignored by default. Add them to the allowlist
  in `.gitignore` as required.
- Any files or sub-directories in top level directories that need to be ignored
  should be added to the ignorelist at the end of the `.gitignore` file.

## Changesets & Releases

We use [Changesets](https://github.com/changesets/changesets) to track changes and manage version bumps and the `CHANGELOG.md`. Since that is a JS tool, you'll see `package.json` files in places you wouldn't normally expect, like Rust crates and Go modules. Rest assured, it's just for versioning.

### Adding a changeset

Whenever you make a change that should show up in the changelog (a feature, fix, or other user-facing change), add a changeset as part of your pull request:

```bash
make changeset
```

This interactive prompt asks you to:

1. Pick the bump type (`major`, `minor`, or `patch`).
2. Write a short summary. This text becomes the changelog line, e.g. `fix: reroute the hyperdrive coolant`.

A new markdown file is created under `.changeset/` and commited in a new commit (automatically).

### Releasing

> [!WARNING]
> Releases are done by a maintainer.

1. **Set up the GitHub token (once).** The changelog links PR numbers and authors, which requires a token:

  ```bash
  cp .changeset/.env.example .changeset/.env
  # then edit .changeset/.env and set GITHUB_TOKEN to a token with repo read access
  ```

  This file is git-ignored and only used locally.

2. **Consume the changesets.** This deletes the pending changeset files, bumps the version in `package.json`, and updates `CHANGELOG.md`:

  ```bash
  make version
  ```

3. **Tag** the release once merged (or pushed):

  ```bash
  make tag
  git push --follow-tags
  ```

Tags follow the `{pkg}/v{version}` format.

#### Pre-release mode

To release beta or rc releases, you need to enter *prerelease mode*:

```bash
# to enter beta mode
make prerelease-mode enter beta

# to exit beta mode
make prerelease-mode exit
```

Instead of beta, it can be `rc`, or `alpha` or anything else.

