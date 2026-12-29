# fix(merge): preserve version numbers and wrapped advisory sentences

## What was done

Confirmed the Astra review examples. Dotted versions in warnings could block a match, and splitting on every newline could reverse a negated statement.

## Decisions

Match across soft line breaks and version punctuation within each bounded sentence. Blank lines still separate paragraphs. No release has shipped migration 84, so the initial assessment pass uses these patterns.

## Quality checks

TestVersionStatement failed on five real sentence forms before the fix and passed after it. The controls keep unrelated sentences and paragraphs apart.
