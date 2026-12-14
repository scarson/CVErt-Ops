# Record the API-U3 PR review

## What was built

| Item | Description |
|---|---|
| `dev/plans/2026-12-14-test-audit-api-u3-shared-smtp-plan.md` | Records the Astra PR review (turn 17) and its fix `c349e0a4`. Corrected: the before-run's port 1025 failures were 15 deliveries (10 verification, 5 reset), which produced 25 warning records, not 25 sends; the timing difference is stated as observed, not attributed. |
| `2026-12-14T1016Z-password-reset-tests-on-the-shared-smtp-sink.md` | The same correction to the delivery count. |

## Quality checks

- Docs only. The review confirmed the conversion, the ordering, every log row and both SAME comparisons.
