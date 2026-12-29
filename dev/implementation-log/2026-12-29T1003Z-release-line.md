# version: identify the release line of a package version

## What was done

ReleaseLine gives an equality key across spelling variants for a numeric version.

## Decisions

Keep the epoch and two numeric components as strings to avoid integer overflow. Range checks remain responsible for order.

## Quality checks

TestReleaseLine first failed on the missing operation. The full internal/version package passed uncached.
