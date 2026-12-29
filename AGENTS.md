# DOWN Project Agent Rules

## Repository
- **GitHub Remote:** `https://github.com/nomanaqil56/DOWN` (`nomanaqil56/DOWN`)
- **Default Branch:** `main`

## Mandatory Git Check & Push Policy
- Before finishing **every** task or turn in this repository, **always** check for uncommitted changes and unpushed commits:
  - Run `git status --short`
  - Check ahead count with `git rev-list --count @{u}..HEAD`
- If anything is modified, added, deleted, or ahead of `origin`:
  1. Verify `.gitignore` is respected and no secrets, tokens, or ignored build artifacts (`buildroot/source/`, `**/target/`) are staged.
  2. Stage, commit with a descriptive message, and push to `origin`.
  3. Re-verify `git status --short` is empty and `git rev-list --count @{u}..HEAD` is `0`.
- Never leave changes unpushed—never miss once.

## Workspace Conventions
- `buildroot/source/` contains the upstream Buildroot checkout and is intentionally excluded by `.gitignore`.
- `down_test/` is tracked in this repository with its Cargo `target/` directory ignored.
