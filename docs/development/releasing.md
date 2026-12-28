# Releasing

Development happens on `main`. A release is a tag on it, with release notes. There are no published images, and a release branch exists only for an [urgent fix](#urgent-fixes) that `main` cannot carry: operators check out the tag and Compose builds it (`docs/deployment/upgrading.md`).

## Versions

`vMAJOR.MINOR.PATCH`. While MAJOR is 0, raise MINOR for a release with features, or with changes an operator has to act on, and PATCH for one with fixes only.

## Steps

1. Choose a commit on `main` whose CI run is green:
   ```bash
   git fetch origin main
   gh run list --branch main --event push --limit 5
   ```
2. Test the upgrade from the previous release. Start that release's production stack with some data in it, then follow `docs/deployment/upgrading.md` to the chosen commit. Check that the app starts, `/readyz` answers `ready` and `cvert-ops doctor` reports no failure. The first release has nothing to upgrade from.
3. Write the notes: what is new, breaking changes, new or changed settings, and the highest migration number. Everything since the previous release:
   ```bash
   git log --first-parent --oneline <previous tag>..<commit>
   ```
4. Tag the commit and publish the notes:
   ```bash
   git tag -a v0.2.0 <commit> -m "v0.2.0"
   git push origin v0.2.0
   gh release create v0.2.0 --title v0.2.0 --notes-file notes.md
   ```

A published tag is never moved. A mistake in a release is fixed by the next one.

## Urgent Fixes

Fix it on `main` and tag a new release. If `main` cannot be released at that moment, create `release/vX.Y` from the last tag, cherry-pick the fix from `main`, push the branch, and tag it when its CI run is green. Delete the branch after the next release from `main`.

Such a branch never gets a migration. `main` already has other migrations with the next numbers, and golang-migrate skips a number below the one a database has reached, so an installation that ran the branch's migration would miss one of main's.
