# Fill a watchlist from a Trivy report or a CycloneDX document

## What was built

`cvert watchlists items replace` takes `--trivy FILE` and `--cyclonedx FILE` beside `--file` and `--cves`. Each replaces the whole list with the packages of the input at their versions (`cmd/cvert/softwarelist.go`; behaviour in `docs/client.md`, "Changing a watchlist's items"). The server did not change.

## Decisions

- **Both formats in one slice.** Each gives a list of package URLs, so CycloneDX added only its own decoding.
- **`ecosystem.FromRequestPurl` decides what an item is**, as on the server. The resolved ecosystem, name and version are sent, so two package URLs of one package give one item.
- **An incomplete Trivy report is refused, not warned about.** The design of `check --input trivy` (`dev/plans/2026-11-13-api-client-cli-and-mcp-server-design.md` section 6.1, Trivy input) accepts a report without `--list-all-pkgs` with a warning. A check of a subset only answers less. A replacement with a subset removes watched packages.
- **`--allow-empty` does not excuse an incomplete report.** It says that a complete input is empty.
- **Whole-list replacement.** Keeping the CVE and CPE items would need a read, a comparison and a write, which the client never does because another writer can come between.
- **Notes cut a package URL at its qualifiers.** A `repository_url` or `download_url` can hold credentials, and stderr often goes to a CI log.

## Fixtures

The reports in `cmd/cvert/testdata` are Trivy's own expected outputs (`cmd/cvert/testdata/README.md` has the source commit). Trivy itself was not run: images of some versions were compromised in March 2026 (GHSA-69fq-xp46-6x23), and these files need no scanner.

## Quality checks

- The tests were written first and failed. The whole packages `cmd/cvert` and `internal/ecosystem` pass, and `golangci-lint` reports nothing.
- Against a running server: the same project as a Trivy report and then as CycloneDX gave 12 added, then 12 unchanged. Of thirteen sample reports, eleven filled the list (npm, Python, Rust, PHP, .NET, Go, Maven, and a Debian image with Ruby gems) and the two Trivy reports without a package list were refused.
- The full suite runs in CI.
