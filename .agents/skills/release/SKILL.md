---
name: release
description: Prepare, validate and publish an explicitly authorized Proxywatch release.
---

1. Confirm scope, SemVer, intended commit and publication authorization. Update
   package and lockfile versions, both changelogs and affected English and
   Russian guides. Check the release target matrix against the license collector.
2. Reuse the local build directory and verified Xray download cache. On the
   shared Mac, source `target/shared/env.sh` if present. Keep temporary staging
   separate from evidence. Before offline license collection run
   `cargo fetch --locked` and `cargo fetch --locked --manifest-path tools/Cargo.toml`.
3. Follow `.github/workflows/ci.yml` for both manifests, supported Xray versions,
   lite checks and applicable isolated system tests. Record failures and skipped
   checks. Require green CI on the exact release commit before tagging.
4. With explicit authorization, create and verify the signed version tag and
   push that tag. Check `.github/workflows/release.yml` for the authoritative
   matrix, packaging, handoff and container checks. Verify the draft's target,
   assets, checksums, license notices and installation path before publication.
5. Once authorized and published, verify the public release, documentation in
   both languages and published image manifests. Record evidence in the dated
   handoff. Remove disposable staging after verification, preserving shared
   caches, logs and active observations. Deployment requires its own scope.
