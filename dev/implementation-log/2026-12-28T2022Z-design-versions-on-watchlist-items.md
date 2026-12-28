# Design: versions on watchlist items

## What was done

`dev/plans/2026-12-28-watchlist-item-versions-design.md` proposes the first slice of section 20 of `dev/deferred-features.md`. No code or schema changed.

## Findings

- `POST /check` looks a package up by the CNA's package URL too, and watchlist matching does not. In the test corpus CVE-2026-107832 names `npm/fastify` only that way: the check lists it, and a `fastify` watchlist item misses it.
- CNA data never clears a version, so an alert known only from a CNA record does not close after an upgrade.
- For the lockfiles of Mastodon 4.0.2 and OSV's npm and RubyGems archives, 463 of 999 advisories that name a listed package affect the locked version. None was "cannot evaluate" only. NVD, GHSA and CNA data were not part of this.

## Quality checks

The figures come from throwaway tests, run and then removed. The Go suite and the linter were not run, because only documents changed.
