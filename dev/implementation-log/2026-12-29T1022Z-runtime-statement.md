# merge: distinguish the TruffleRuby test note from package warnings

## What was done

The replay found one extra Mastodon match from an addressable advisory about testing the runtime.

## Decisions

Ignore only the standalone sentence shared by those six advisories. A separate statement about other releases still counts.

## Quality checks

TestVersionStatement reproduced the false match before the exclusion and passed afterward, including a genuine warning next to the runtime note.
