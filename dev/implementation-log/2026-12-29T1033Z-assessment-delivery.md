# test: verify the verdict and fix in stored alerts and digests

## What was done

Checked the delivered versions for the shared Django cases, including an assessed fix and unassessed versions with no fix. Completed the reason enumeration test and clarified when an item is unresolved.

## Decisions

Assert the stored fan-out payload and the digest against the same version cases exercised by the API. The fixture combines six bounds from the two public advisory records.

## Quality checks

The internal/alert, internal/check and internal/api packages passed uncached. Go lint reported zero issues.
