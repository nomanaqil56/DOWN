# DOWN Project Agent Rules

## Repository
- **GitHub Remote:** `https://github.com/nomanaqil56/DOWN` (`nomanaqil56/DOWN`)
- **Default Branch:** `main`

## Mandatory Git Check & Push Policy
- Before finishing **every** task or turn in this repository, inspect the working tree and unpushed commits:
  - Run `git status --short`
  - Check ahead count with `git rev-list --count @{u}..HEAD`
- If changes are present or commits are ahead of `origin`:
  1. Inspect `git status --short` carefully and identify **only** modified/added files belonging to the authorized current task. **Never** blindly `git add -A`, stage, commit, or push unrelated pre-existing user changes or untracked scratch/env files.
  2. Verify `.gitignore` is respected (`buildroot/source/`, `artifacts/`, `**/target/`) and inspect exact staged diffs (`git diff --cached` / `git diff --cached --stat`) to confirm zero secrets, credentials, tokens, or unintended files are included.
  3. Stage, commit with a descriptive commit message covering only authorized task files, and push to `origin`.
  4. Re-verify `git status --short` (no uncommitted changes from the current task remain) and `git rev-list --count @{u}..HEAD` is `0`.
- Never leave completed authorized work uncommitted or unpushed.

## Stop Hook Failure Behavior (`.agents/hooks/check-git-push.ps1`)
- Runs at Stop (`NO_TOOL_CALL`) to detect uncommitted changes or unpushed commits ahead of `@{u}`.
- Fails explicitly (non-zero exit with diagnostic stderr) if `git` errors, repository resolution fails, or hook input JSON is malformed (never masking git failures silently), while allowing cleanly when no authorized git action is pending.

## Cross-Compilation Toolchain Configuration
- Cargo cross-compilation uses wrapper [`scripts/down-aarch64-cc.sh`](scripts/down-aarch64-cc.sh) (configured via relative `linker` paths in `.cargo/config.toml` and `down-system/.cargo/config.toml`), resolving Buildroot output via `DOWN_BUILDROOT_OUT`, then `BUILDROOT_OUT`, then `${HOME}/DOWN-BUILDS/qemu-aarch64`, and failing cleanly with an explicit message when toolchain/sysroot are missing. Use [`scripts/setup-cross-env.sh`](scripts/setup-cross-env.sh) to validate or export toolchain environment variables explicitly.

## Workspace Conventions
- `buildroot/source/` contains the upstream Buildroot checkout and is intentionally excluded by `.gitignore`.
- `down_test/` is tracked in this repository with its Cargo `target/` directory ignored.
