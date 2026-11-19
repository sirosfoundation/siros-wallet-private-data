# SIROS Wallet Private Data

A new architecture for wallet private data management, with the goal
of replacing the current monolith blob and privatedata-spec.

For now though, it's very, very WIP.

## `.gitignore` strategy

This repo uses a **allowlist (opt-in) `.gitignore`**: by default nothing at the
project root is tracked, and we explicitly re-include the files and directories
we care about.

### What this means day to day

- New top level directories will be ignored by default. Add them to the allowlist
  in `.gitignore` as required.
- Any files or sub-directories in top level directories that need to be ignored
  should be added to the ignorelist at the end of the `.gitignore` file.

