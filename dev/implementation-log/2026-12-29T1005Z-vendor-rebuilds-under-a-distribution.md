# The version check never clears Root.io's rebuild of a distribution's package

## What was wrong

Root.io, part of Aikido, rebuilds packages of Debian, Ubuntu and Alpine and numbers its own fixes after the distribution's version. A scanner gives such a build the distribution's package URL. The check compared it with the distribution's fixes and could answer `not_affected`.

## What was built

`ecosystem.IsSeparateBuild` holds the one rule for builds that a release's advisories do not number: Ubuntu's sub-streams, Ubuntu's FIPS builds and Root.io's rebuilds. The evaluator answers `cannot_evaluate`, `distro_stream_incomplete`, where it would have cleared one. The API client's check of the server's answers and `cvert check --input trivy` use the same function.

## Decisions

- **The marks come from Root.io's records at osv.dev** (15 packages in 13 `Root:` releases, read on 2026-12-29): `.root.io.N` and `.aikido.N` on Debian and Ubuntu, and on Alpine the distribution's revision, `007` and Root.io's number, such as `-r00073` and `-r310071`. Trivy's detector does not know `.aikido.N`. `cvert` had copied Trivy's list and so missed it too.
- **`cvert` also reads the version in the package URL**, because it sends the source package's version, which could lack the mark. A package URL the server refuses (no release, or two epochs) is sent as it is and answers `invalid`. `cvert` used to rewrite it with the source package's version, which could make it valid and clear it.
- **The API client still accepts a clearance that names no component**, which it cannot check against this rule. The server names the component of every valid item, so only a faulty server could send one.
- **Seal Security needs no rule on the server.** It renames its packages (`seal-wget`), so they answer `distro_package_not_found`. A test holds this.
- **The reason is `distro_stream_incomplete`**, not a new one: the release's advisories do not cover the build. The API description names the case.
- **`affected` stays**, as for FIPS builds.
- **Language packages are not changed.** `1.26.20+aikido.5` on PyPI is reported affected like `1.26.20`, which is the safe answer (`dev/deferred-features.md`, "Recognize Patched Builds from Backport Vendors").

## Quality checks

The tests were written first and failed, except the one for Seal Security, which describes what already held. `internal/ecosystem`, `internal/check`, `internal/apiclient`, `internal/mcpserver` and `cmd/cvert` pass whole, `internal/api` for its check, API description and MCP tests, and `golangci-lint` reports nothing. The full suite runs in CI.
