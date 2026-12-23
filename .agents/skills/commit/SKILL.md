---
name: commit
description: Prepare and verify one signed local Proxywatch commit.
---

1. Check `git status -sb`, `git worktree list`, the current branch and its base.
   Review both unstaged and staged diffs. Keep unrelated edits intact.
2. Check the changed behavior and report the actual coverage. For Rust changes,
   follow `.github/workflows/ci.yml` for the affected manifests, including
   formatting, locked Clippy with warnings denied and locked tests. Cover the
   lite build when shared or feature-gated code changes. For documentation only,
   verify links, examples and relevant language pairs.
3. Stage only the intended paths or hunks. Inspect `git diff --cached` and
   `git diff --cached --check`. Exclude secrets, private inputs, dependencies,
   measurements and build output. Do not commit someone else's staged changes.
4. Sign with the configured key. Use `type(scope): imperative summary` in
   English, lowercase type and mandatory lowercase scope, at most 72 characters,
   no trailing period. Use `!` and a `BREAKING CHANGE:` explanation for breaking
   changes. Add a body only for non-obvious decisions.
5. Verify the signature with `git verify-commit HEAD`, inspect the committed
   paths and check status. A signing failure must not trigger an unsigned retry.
