# Trunk-based main and release tags

> **Date:** 2026-12-28
> **Branch:** `claude/trunk-based-main`

Work goes to `main` through pull requests, and a release is a tag on it. `dev` is retired. Rules: CLAUDE.md, "Trunk-based development on `main`", and `docs/development/releasing.md`.

- **Why:** Dependabot's security updates always target the default branch, `dev` had no CI run after a merge, and a default branch that is updated in batches falls far behind.
- **Migration numbers:** collisions came from parallel topic branches, which this flow has too. `scripts/check-migration-numbers.sh` compares a change with the branch before it, on pull requests and after each merge. Two pull requests that were both green can still take one number; the run on `main` after the second merge then fails, and the later migration is renumbered. That is allowed until a release holds it: a released migration cannot change at all.
- **Up-to-date branches are not required.** A CI run takes about 7 minutes, and 197 pull requests merged on the busiest day.
- **Version:** Compose passes `CVERT_OPS_VERSION` to the image build, so an installation reports its tag. Without it the version is `dev`.
