# Versions on watchlist items: matched packages in messages

## What was built

Third slice of versions on watchlist items (`dev/deferred-features.md` section 20). PLAN.md §11.4 has the payload and the wording.

- **Payload:** an alert, and each CVE of a digest, names the packages with a version that match, with the check's verdict and fix (`store.MatchedPackages`).
- **Messages:** Slack, Teams and email have a line `Matched items` with the first three, for example `npm/lodash 4.17.20 (fixed in 4.17.21), npm/fastify 5.0.0 (not confirmed) and 4 more`. A generic webhook gets the fields.

## Decisions

- **When:** the packages are read after the event is written, in the same transaction, and only for a new or reopened event that is delivered. The transaction holds the watchlists and the CVE locked, so they are the packages that the event is about. Most evaluations find an event that is open already, and they pay nothing.
- **How many:** a payload holds at most 10 per CVE, because a digest can list 500 CVEs. `check.ItemsByAdvisory` keeps no more than that in memory and computes the fix for those alone.
- **Items without a version are not named.** Their match says nothing about a version, and there is no fix to give.
- **Resolutions name none:** when one is sent, no item matches any more.
- **Limits of a message:** in Slack the line can take what a resolution's reason can. In Teams it is taken partly from the description, so the largest card does not grow. No CVE has both a reason and this line.
- **Text from outside:** each name and version is made safe for the format before the line is put together, so nothing in it can push out a mark or imitate one.

## Cost

With 10,000 versions of one package on a list and 500 CVEs that affect all of them, the packages of a digest take about 13 s. The digest runs in the background and nothing waits for it. Usual lists hold a few versions of a package.

## Quality checks

Targeted tests of `internal/check`, `internal/store`, `internal/notify` and `internal/alert` pass, and so does `golangci-lint`. An alert and a digest sent by a running server to Mailpit had the expected lines. The full suite runs in CI.
