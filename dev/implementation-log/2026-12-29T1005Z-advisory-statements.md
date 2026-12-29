# merge: recognize statements about unassessed releases

## What was done

Bounded sentence matching distinguishes other and unsupported versions and excludes negated statements.

## Decisions

Inspect up to 64 KiB per field and split only at sentence boundaries or newlines. Keep dotted release numbers together.

## Quality checks

TestVersionStatement failed before the matcher existed and passed uncached with the example sentences and input limits.
