# Repository rules

## CHANGELOG

Every change to wtr must be reflected in `CHANGELOG.md`.

- Record user-visible changes only: new behavior, changed behavior, bug fixes,
  performance improvements, removals and security fixes. Pure refactors, test-only
  changes and internal cleanup do not need an entry unless they affect users.
- Put work in progress under `## [Unreleased]`, using the Keep a Changelog categories:
  `Added`, `Changed`, `Deprecated`, `Removed`, `Fixed`, `Security`. Create only the
  categories you need.
- Write entries in English, in the past tense, from the user's point of view. Say what
  changed and, where useful, how it affects the user or the result. Do not use commit
  hashes or file names as the entry text.
- Add a new bullet for each independent change; do not hide unrelated changes in one
  bullet. Link an issue or discussion when one exists.
- Update `CHANGELOG.md` in the same change/commit that introduces the behavior, not in a
  separate "update changelog" commit at release time.
- Never edit, reorder or delete entries of an already released version. If a released
  entry was wrong, correct it by adding a new entry under `[Unreleased]`.

## Releasing

When preparing a release:

1. Bump `Version` in `internal/cli/cli.go` and, if needed, the module/toolchain
   requirement in `go.mod`.
2. Rename `## [Unreleased]` to `## [X.Y.Z] - YYYY-MM-DD` (ISO date, usually the release
   date). Leave a fresh empty `## [Unreleased]` section above it.
3. Update the comparison links at the bottom of `CHANGELOG.md` for the new version and
   for `[Unreleased]`.
4. Keep `release-notes.md` (the human-readable announcement for the latest release)
   consistent with the corresponding changelog entry.
5. Commit the version bump and changelog together, then tag the release `vX.Y.Z`.
