# fix(merge): count languages without version ordering in advisory coverage

## What was done

Confirmed the separate SwiftURL and PyPI case from the second Astra review. A package can belong to a different project even if its version cannot be compared.

## Decisions

Count the language package keys for coverage and keep mark eligibility limited to the ecosystems with version ordering. Distribution rows stay outside both sets.

## Quality checks

TestResolvePackageStatements reproduced an unrelated PyPI mark and passed after the fix, including direct statements and one advisory covering both languages.
