# exploit_data.stale doc, and two feed-adapter freshness gaps left for follow-up

## What was built

The served doc of `exploit_data.stale` says what it compares: the KEV and EPSS success times, and `epss_score_date` (the model run of the last completed EPSS run). `openapi.json` and `web/src/lib/api/schema.d.ts` regenerated.

## Gotchas (not fixed here: feed adapter behaviour, outside the plan)

Codex review round 2 of PR 289 found two cases where a feed records a success that `exploit_data` then reports as fresh. Both were confirmed in the code. The plan says to report such KEV-adapter findings rather than change the adapter, so neither is changed on this branch:

- **KEV, incomplete catalogue.** When the body has no complete `vulnerabilities` array, or a JSON syntax error stops the stream partway, `parseKEV` (`internal/feed/kev/adapter.go`) returns the records read so far with the stored cursor and no error. The ingest handler's success path then sets `last_success_at = now`. An unchanged catalogue also counts as fresh, as the plan requires, but so does one that was not fully read.
- **EPSS, file with no valid rows.** A score file whose first line carries a current `score_date` but whose rows all fail to parse advances the EPSS cursor and `last_success_at` (`internal/feed/epss/adapter.go` `Apply`, `internal/ingest/epss.go`). `exploit_data` then reports current EPSS data while the stored scores are from an earlier run.

The check cannot tell these runs from complete ones, because the adapters record them as ordinary successes. The fix belongs in the adapters: return an error, or leave `last_success_at` alone, for an incomplete KEV read and for an EPSS file with zero valid rows.

## Quality checks

`TestOpenAPISpec` and `TestCheckResponseTypesMatchResults` pass after regeneration.
