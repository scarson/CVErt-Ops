# `cvert check --input trivy`

## What was built

`cvert check` reads a Trivy JSON report, so a pipeline can stop on CVErt's priorities (`--fail-on`) for a container image, distribution packages included. The reader is the one `watchlists items replace --trivy` uses (`cmd/cvert/softwarelist.go`); `docs/client.md`, section `check`, has the behaviour. The server did not change.

## Decisions

- **A distribution package is checked as its source package**, with name and version from `SrcName`, `SrcEpoch`, `SrcVersion` and `SrcRelease`. The purl's `epoch` belongs to the installed package and is dropped: Debian's `bsdutils` has epoch 1 and its source `util-linux` none, and with the epoch every version would look newer than every fix. `arch` is dropped too, so that the installed packages of one source become one item.
- **A report without its package lists is refused.** The design (`dev/plans/2026-11-13-api-client-cli-and-mcp-server-design.md` section 6.1, Trivy input) accepted one with a warning. A gate on the vulnerable packages alone can pass falsely, a vulnerability entry has no source package, and Trivy lists all packages by default now.
- **Packages Trivy marks as third-party are left out.** An nginx from nginx.org carries the distribution in its purl, and Debian's fixes do not apply to its versions. Trivy leaves them out of its own matching for the same reason (`pkg/detector/ospkg/driver/driver.go`).
- **All system packages are left out when Trivy names a supplier** (`Metadata.OS.Supplier`, such as RapidFort). The vendor's fixes carry its own version numbers, so the distribution's advisories could wrongly clear them.
- **Packages Root.io or Seal Security rebuilt are left out one by one**, by the marks Trivy uses, because the rest of such an image is the distribution's.
- **Ubuntu Pro's FIPS builds are left out.** Trivy gives them the package URL of the plain release, whose fixes have other numbers, and OSV has two FIPS streams the report does not tell apart. The check endpoint itself still answers such a package URL from the plain release.
- **An npm alias is resolved, and an address in place of a version is never sent.** Trivy copies both from an npm lock file of version 1. The alias would be checked, or watched, under a name that has no advisories. This also applies to `watchlists items replace`.
- **IDs that hold an address are not sent**, and the table cuts a package URL's qualifiers: both can hold download credentials.
- **Unknown purl types are sent**, so that the server stays the one authority on what it supports.

## Not verified

Trivy was not run. The package entries in the tests are taken from Trivy's expected outputs for `debian:buster` and `alpine:3.10`, and the form of the purls from its source (`pkg/purl/purl.go`) and its CycloneDX output of a Debian image, at the commit named in `cmd/cvert/testdata/README.md`.

## Quality checks

- The tests were written first and failed. The whole package `cmd/cvert` passes, and `golangci-lint` reports nothing.
- `TestCommandsAgainstARealServer` checks a report of an Ubuntu image with `php8.5-cli` against the real server and a real advisory for the source `php8.5`: affected below the fix, the advisory not affecting the fixed version, and nothing found for the installed package's own purl.
- The full suite runs in CI.
