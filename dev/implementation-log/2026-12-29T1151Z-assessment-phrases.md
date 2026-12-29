# fix(merge): preserve support phrases and examples in assessment warnings

## What was done

Reproduced the second Astra review findings on wrapped support phrases, the standalone runtime exclusion and examples with abbreviations.

## Decisions

Separate paragraphs first, then collapse whitespace in each sentence before interpreting it. The abbreviations e.g. and i.e. can introduce a version inside the warning.

## Quality checks

TestVersionStatement failed for four whitespace cases and two abbreviated examples. All passed after the changes, along with the resolver tests for advisory coverage.
