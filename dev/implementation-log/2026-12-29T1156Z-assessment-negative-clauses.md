# fix(merge): separate excluded versions from later impact clauses

## What was done

Verified the third Astra review finding that an affected version in a second clause could be mistaken for a warning about explicitly excluded earlier versions.

## Decisions

Check each side of a negative predicate separately for possible impact. An independent warning in the second clause still counts.

## Quality checks

TestVersionStatement reproduced the false warning and passed after the fix. The opposite case still detects a warning following an exclusion.
