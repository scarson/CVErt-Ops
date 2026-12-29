# feed: retain advisory summaries alongside details

## What was done

OSV and GHSA store summary text separately when details supply the primary description.

## Decisions

Keep descriptions and search text unchanged. Stored sources without a separate summary can only contribute the description they kept until the feed refreshes them.

## Quality checks

Both adapter tests failed on the missing summary field. Both adapter packages passed uncached including golden fixtures.
