# The version check never clears a FIPS build sent under plain Ubuntu

## What was wrong

A scanner such as Trivy gives a FIPS build of Ubuntu Pro the package URL of the plain release. The check read the plain streams for it, and the build's version can look newer than their fix. `openssl` `1.1.1-1ubuntu2.fips.2.1~18.04.23.3` on 18.04 answered `not_affected` for `UBUNTU-CVE-2023-5678`, whose FIPS fix is `1.1.1-1ubuntu2.fips.2.1~18.04.23.4`.

## What was built

`ecosystem.IsSubStreamBuild` adds the version to the rule for Ubuntu sub-streams: a version that names a FIPS build under a plain stream answers `cannot_evaluate`, `distro_stream_incomplete`, wherever it would have been cleared, unresolved or not found (`dev/plans/2026-11-08-version-check-endpoint-design.md`, "Ubuntu sub-streams"). The evaluator and the API client's check of the server's answers use the one function.

## Decisions

- **`affected` stays.** A plain advisory that reports the build affected is still reported, although the FIPS stream may have fixed it. Withholding it could hide a real one.
- **The API client still does not compare an answer's version with the one it sent.** It matches answers by index for every kind of package, and the server copies the version from the request.
- **The FIPS streams are not read.** Neither the package URL nor the version says whether the package is from `FIPS`, `FIPS-updates` or `FIPS-preview`.
- **`cvert check --input trivy` still leaves these packages out** and names them, so that a plain advisory's version does not fail a gate for a build it does not describe. It now uses the server's rule: its own pattern wanted `ubuntu` before `fips` and missed the FIPS kernel (`5.15.0-143.153+fips1`). Older FIPS kernels have no mark in the version, so a source package named `*-fips` is left out too.

## Quality checks

The tests were written first and failed. `internal/ecosystem`, `internal/check`, `internal/apiclient`, `internal/mcpserver` and `cmd/cvert` pass whole, `internal/api` for its check, API description and MCP tests, and `golangci-lint` reports nothing. The full suite runs in CI.
