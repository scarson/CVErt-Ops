# KEV patch version comments describe the runtime rule

Code-review fix for the KEV fields (CISA KEV ransomware use, date added and due date as `cves`
columns, `dev/plans/2026-12-10-kev-first-class-fields-plan.md`), third review round. The reviewer
noted that comments added for the KEV cursor's patch version broke the project's comment rules
(CLAUDE.md, Code Comments): they described history ("Version 1 is the first to carry ...", "a
binary whose patches carried no KEV fields") and gave instructions ("Raise it whenever ...").

## What changed

- `internal/feed/kev/adapter.go`: the `patchVersion` comment says the cursor records the patch
  version the stored KEV source rows were written with, and that a stored cursor whose patch version
  differs makes the adapter emit the whole catalogue so every stored row is rewritten. The `Cursor`
  comment says `PatchVersion` is that version, 0 when the cursor records none. The package comment
  and the short-circuit comment state the condition (patch version equals `patchVersion`) without
  "patch shape".
- `migrations/000066_cve_kev_fields.up.sql`: the backfill comment's last sentence says the adapter
  skips the records only when the stored `patch_version` also equals its own, so a cursor without
  one that a KEV job stores during the upgrade also leads to a full emit. It no longer speaks of
  "the previous binary". No semicolons.

## Quality checks

Comments only. `go test ./internal/feed/kev/ -count=1` and
`go test ./migrations/ -count=1 -run TestCveKevFields` pass (the second applies the edited SQL),
`go build ./...` and `golangci-lint run --allow-parallel-runners ./internal/feed/kev/...` are clean.
