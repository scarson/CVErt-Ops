# merge: scope assessment statements to live advisory packages

## What was done

Migration 84 adds a nullable checked value to global package rows. Merge reads every live source row, matches folded language identities across ranges and includes the marks in the match input hash.

## Decisions

A single upstream advisory must cover the union before CVE text can apply. Drupal and Packagist use the same package key. No marks means no extra hash field. Existing table grants cover updates and reads.

## Quality checks

Observed SQLSTATE 42703 before migration and missing resolver marks in unit tests. All internal/merge tests passed uncached with PostgreSQL 18, including alias changes and removal. Regenerated queries with sqlc.
