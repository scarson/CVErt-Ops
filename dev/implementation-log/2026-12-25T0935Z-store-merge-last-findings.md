# 2026-12-25 09:35Z — last open findings of the store, merge and feeds area; what waits on Sam

**Plan:** `dev/plans/2026-12-25-store-merge-last-findings-plan.md`.

**What was built.**
- `TestExecuteDSLQuery_StatusFilter` (`internal/store/dsl_executor_test.go`) puts its two CVEs in through `TestDB.IngestCVEs`: one from CISA KEV, which sends no status, and one from NVD with `Rejected`. It used a raw `INSERT INTO cves`, the last one written in this package's tests (finding SD-13). `testutil.SeedTestCVE`, which is raw SQL inside, is a separate question (below).
- In `internal/merge`'s tests, `new(value)` replaces the 23 calls of the local `f64Ptr`, which is deleted (finding SD-35).

**Evidence.**
- Case sets SAME under `-race -count 3`: the 70 tests (143 cases) of the three edited `internal/merge` files, and the DSL test.
- Three breaks of the status filter in `internal/store/dsl_executor.go`, each red: the filter removed, `lower` removed, `COALESCE` removed.
- `golangci-lint` on both packages is clean.
- Astra turn 033: no problem with either change. Its three corrections to the list below, one qualification and one nit are applied.

**What waits on Sam**, checked against dev `13fa6020`. Nothing else waits on these.

1. **Three EPSS tests that always skip** (SD-55), in `internal/feed/epss/apply_integration_test.go`. The comment there lists five cases. Writing scores, the same-day short circuit and unparseable scores have real tests today. Two have none: the error for a file that is not valid gzip, and the warning when the model version changes.
   Choice: write those two tests and delete the stubs, or only delete the stubs. Recommended: write the two tests.
2. **Five public store methods that nothing calls** (SD-8): `AdminUpdateOrgTier`, `AdminSuspendOrg`, `AdminUnsuspendOrg`, `GetSCIMGroupByDisplayName`, `ListCVEs`.
   Choice: delete or keep. Recommended: delete.
3. **33 public store methods that only tests or test helpers call** (new). Production reaches most of the same SQL another way: for example, it calls `CreateWatchlistWithinLimit`, never `CreateWatchlist`. Tests of these methods can cover the shared SQL, but not the transaction production runs it in.
   Choice: for each, point its tests at the method production uses and delete it, or keep it as a test entry point. No recommendation without reading each one.
   `AddSCIMGroupMember`, `AdminForcePasswordReset`, `ChannelRuleBindingExists`, `CleanupOrphanedPrivateSavedSearches`, `CountMemberSlotsUsedByOrg`, `CountWatchlistItems`, `CreateOrg`, `CreateOrgInvitation`, `CreateWatchlist`, `DeleteAllMFACredentials`, `DeleteAllRecoveryCodes`, `DeleteAllUserChallenges`, `DeleteExpiredRefreshTokens`, `DeleteMFACredential`, `DeleteRememberDeviceTokens`, `DigestCVEs`, `GetMFARequirementsByOrg`, `GetSCIMGroupByExternalID`, `HasPendingOrRunningJob`, `IncrementTokenVersion`, `InsertDigestDelivery`, `ListActiveChannelsForDigest`, `ListUserSCIMGroups`, `MarkPasswordResetTokenUsed`, `OrgTx`, `RecomputeSCIMRole`, `RemoveSCIMGroupMember`, `ReportChannelBindingExists`, `UpdateMFACredentialLastUsed`, `UpdateOrgTier`, `UpdateSCIMGroupMapping`, `UpsertDelivery`, `WorkerTx`.
4. **24 more public store methods with no direct test in `internal/store`** (SD-8). No test anywhere calls 19 of them directly. `dev/testing-pitfalls.md` section 7 requires a direct test for every public store method.
   Choice: write the tests, or relax that rule. Recommended: write them, starting with methods whose SQL enforces a rule, such as `SetAlertRuleStatusIf`, which changes a status only from an expected one.
5. **`testutil.SeedTestCVE`** inserts CVEs with raw SQL, which the rule in `CLAUDE.md` forbids. Tests under `internal` call it 125 times.
   Choice: allow it in the rule for tests that need only a minimal row, or migrate every caller. Recorded in `dev/test-suite-audits/2026-12-14/DECISIONS.md` ("A documented rule and 175 call sites disagree"). Recommended: allow it. Some callers would still have to move, because that exception does not cover tests that read the search index, such as the full-text search tests in `internal/store/cve_test.go`.

Items 2 and 3 come from the compiler: in a scratch copy of dev, every public `*Store` method was renamed and only those needed to build `cmd/cvert-ops` and `cmd/cvert` were restored. A use through reflection would not show; Astra found none for item 2 or for the five methods of item 3 it checked. Item 4 comes from a search by name, checked by Astra.

**Also in this PR.** The plan of PR #592 (`dev/plans/2026-12-25-store-loop-only-assertions-plan.md`) records its merge commit, `13fa6020`.
