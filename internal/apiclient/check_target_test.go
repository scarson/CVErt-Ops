// ABOUTME: Tests of check-components with a target_id: the encoded body of every batch and split, and the acceptance
// ABOUTME: of each result's target block, one refusal per rule with a valid sibling kept, plus runs that asked for none.
package apiclient_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/apiclient"
	"github.com/scarson/cvert-ops/internal/apiclient/gen"
)

const (
	targetCVE     = "CVE-2026-109618"
	targetTracker = "UBUNTU-CVE-2026-109618"
	targetFix     = "8.5.4-0ubuntu1.5"
)

// targetBlock is a target block for targetCVE.
func targetBlock(evaluated bool, records ...any) map[string]any {
	if records == nil {
		records = []any{}
	}
	return map[string]any{"id": targetCVE, "evaluated": evaluated, "records": records}
}

// withTargets answers every item of req with okBody's result and an evaluated
// target block with no record.
func withTargets(req gen.CheckRequest) batchOpts {
	return batchOpts{results: func(rs []map[string]any) {
		for _, r := range rs {
			r["target"] = map[string]any{"id": *req.TargetId, "evaluated": true, "records": []any{}}
		}
	}}
}

// wantBodyAsAsked decodes one request body and requires that it holds exactly
// the request-level options asked for and the items at idx, in order.
func wantBodyAsAsked(t *testing.T, name string, body []byte, asked gen.CheckRequest, idx []int) {
	t.Helper()
	var members map[string]json.RawMessage
	if err := json.Unmarshal(body, &members); err != nil {
		t.Fatalf("%s: body does not decode: %v\n%s", name, err, body)
	}
	var got gen.CheckRequest
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("%s: body does not decode as a check request: %v", name, err)
	}
	if len(members) != 3 || got.TargetId == nil || *got.TargetId != *asked.TargetId ||
		got.EpssThreshold == nil || *got.EpssThreshold != *asked.EpssThreshold {
		t.Errorf("%s: members %d, target_id %v, epss_threshold %v; want items and the two options as asked",
			name, len(members), got.TargetId, got.EpssThreshold)
	}
	want := make([]gen.CheckItem, len(idx))
	for k, i := range idx {
		want[k] = asked.Items[i]
	}
	gotItems, _ := json.Marshal(got.Items)
	wantItems, _ := json.Marshal(want)
	if !bytes.Equal(gotItems, wantItems) {
		t.Errorf("%s: items = %s, want %s", name, gotItems, wantItems)
	}
}

func callBodies(s *checkServer) [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([][]byte, len(s.calls))
	for i, c := range s.calls {
		out[i] = c.body
	}
	return out
}

func TestCheckTargetRequest(t *testing.T) {
	t.Run("one batch, exact body", func(t *testing.T) {
		s := &checkServer{respond: func(_ int, req gen.CheckRequest, r *http.Request) (*http.Response, error) {
			return okResponse(r, req, withTargets(req)), nil
		}}
		req := gen.CheckRequest{Items: purlItems(1), EpssThreshold: ptr(0.25), TargetId: ptr(targetCVE)}
		if _, err := runCheck(t, s, apiclient.MCPPolicy(), req); err != nil {
			t.Fatal(err)
		}
		want := `{"items":[{"id":"id-0","purl":"pkg:npm/p0@1.0.0"}],"epss_threshold":0.25,"target_id":"CVE-2026-109618"}`
		if bodies := callBodies(s); len(bodies) != 1 || string(bodies[0]) != want {
			t.Fatalf("bodies = %q, want one: %s", bodies, want)
		}
	})

	t.Run("a run without a target sends no target_id", func(t *testing.T) {
		// The generated TargetId has no omitempty, as target_id is nullable; a
		// null option is not sent.
		s := allAnswered()
		if _, err := runCheck(t, s, apiclient.MCPPolicy(), gen.CheckRequest{Items: purlItems(1)}); err != nil {
			t.Fatal(err)
		}
		want := `{"items":[{"id":"id-0","purl":"pkg:npm/p0@1.0.0"}]}`
		if bodies := callBodies(s); len(bodies) != 1 || string(bodies[0]) != want {
			t.Fatalf("bodies = %q, want one: %s", bodies, want)
		}
	})

	t.Run("one batch, a target with a quote and a backslash", func(t *testing.T) {
		// The handler refuses neither character, so the wrapper must encode both.
		const quoted = `CVE-"2026"\109618`
		s := &checkServer{respond: func(_ int, req gen.CheckRequest, r *http.Request) (*http.Response, error) {
			return okResponse(r, req, withTargets(req)), nil
		}}
		req := gen.CheckRequest{Items: purlItems(1), TargetId: ptr(quoted)}
		if _, err := runCheck(t, s, apiclient.MCPPolicy(), req); err != nil {
			t.Fatal(err)
		}
		want := `{"items":[{"id":"id-0","purl":"pkg:npm/p0@1.0.0"}],"target_id":"CVE-\"2026\"\\109618"}`
		bodies := callBodies(s)
		if len(bodies) != 1 || string(bodies[0]) != want {
			t.Fatalf("bodies = %q, want one: %s", bodies, want)
		}
		var got gen.CheckRequest
		if err := json.Unmarshal(bodies[0], &got); err != nil || got.TargetId == nil || *got.TargetId != quoted {
			t.Errorf("body decodes to target_id %v (err %v), want %q", got.TargetId, err, quoted)
		}
	})

	t.Run("first batches, cut by count and by size with escaped options", func(t *testing.T) {
		// A target that encodes escaped, and items of about 2 KiB: the size bound
		// cuts, and each body must be measured with the options as encoded.
		target := `X-<&>-"\-` + strings.Repeat("é", 50)
		items := make([]gen.CheckItem, 1001)
		for i := range items {
			items[i] = gen.CheckItem{Purl: ptr(fmt.Sprintf("pkg:npm/%s@%d", strings.Repeat("a", 2000+i%7), i)), Id: ptr(fmt.Sprintf("<%d>", i))}
		}
		items[0].Purl = ptr("pkg:npm/small@1")
		s := &checkServer{respond: func(_ int, req gen.CheckRequest, r *http.Request) (*http.Response, error) {
			return okResponse(r, req, withTargets(req)), nil
		}}
		req := gen.CheckRequest{Items: items, EpssThreshold: ptr(0.25), TargetId: ptr(target)}
		run, err := runCheck(t, s, apiclient.CLIPolicy(time.Minute), req)
		if err != nil || len(run.Results) != len(items) {
			t.Fatalf("err %v, %d results; want every item answered", err, len(run.Results))
		}
		bodies := callBodies(s)
		if len(bodies) < 3 {
			t.Fatalf("%d requests, want the size bound to cut several", len(bodies))
		}
		next := 0
		for i, body := range bodies {
			if len(body) > apiclient.MaxCheckBatchBytes {
				t.Errorf("request %d has %d bytes, over the %d bound", i, len(body), apiclient.MaxCheckBatchBytes)
			}
			var got gen.CheckRequest
			_ = json.Unmarshal(body, &got)
			idx := make([]int, len(got.Items))
			for k := range idx {
				idx[k] = next + k
			}
			wantBodyAsAsked(t, fmt.Sprintf("request %d", i), body, req, idx)
			next += len(got.Items)
			if i < len(bodies)-1 {
				one, _ := json.Marshal(items[next])
				if len(body)+1+len(one) <= apiclient.MaxCheckBatchBytes {
					t.Errorf("request %d (%d bytes) had room for the next item (%d bytes)", i, len(body), len(one))
				}
			}
		}
		if next != len(items) {
			t.Errorf("the requests held %d items, want %d", next, len(items))
		}
	})

	for name, respond := range map[string]func(req gen.CheckRequest, r *http.Request) *http.Response{
		"candidate-limit split": func(req gen.CheckRequest, r *http.Request) *http.Response {
			if len(req.Items) > 1 {
				return problemResponse(r, 422, apiclient.ProblemTypeCandidateLimit, "")
			}
			return okResponse(r, req, withTargets(req))
		},
		"time-limit split": func(req gen.CheckRequest, r *http.Request) *http.Response {
			if len(req.Items) > 2 {
				return problemResponse(r, 503, apiclient.ProblemTypeCheckTimeLimit, "")
			}
			return okResponse(r, req, withTargets(req))
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := &checkServer{respond: func(_ int, req gen.CheckRequest, r *http.Request) (*http.Response, error) {
				return respond(req, r), nil
			}}
			req := gen.CheckRequest{Items: purlItems(4), EpssThreshold: ptr(0.5), TargetId: ptr(targetTracker)}
			run, err := runCheck(t, s, apiclient.CLIPolicy(time.Minute), req)
			if err != nil || len(run.Results) != 4 {
				t.Fatalf("err %v, %d results; want every item answered after the split", err, len(run.Results))
			}
			bodies := callBodies(s)
			if len(bodies) < 3 {
				t.Fatalf("%d requests, want the batch and its halves", len(bodies))
			}
			// Each request is the whole batch or a run of it; every one carries
			// the options.
			for i, body := range bodies {
				var got gen.CheckRequest
				_ = json.Unmarshal(body, &got)
				first := slices.IndexFunc(req.Items, func(it gen.CheckItem) bool { return *it.Id == *got.Items[0].Id })
				idx := make([]int, len(got.Items))
				for k := range idx {
					idx[k] = first + k
				}
				wantBodyAsAsked(t, fmt.Sprintf("request %d", i), body, req, idx)
			}
		})
	}
}

// listedTracker is the listed form of the affected tracker record.
func listedTracker() map[string]any {
	return map[string]any{"advisory_id": targetTracker, "cve_ids": []any{targetCVE}, "verdict": "affected", "reason": nil,
		"fixed_version": targetFix, "fix_major": "same", "fix_ecosystem": "Ubuntu:26.04:LTS", "matched_ranges": []any{},
		"matched_ranges_total": 0, "severity": nil, "cvss_v3_score": nil, "epss_score": nil, "in_cisa_kev": nil, "priority": "other"}
}

// listedCVE is the listed form of an affected CVE record of the given tier.
func listedCVE(id string, priority any) map[string]any {
	a := listedTracker()
	a["advisory_id"], a["cve_ids"], a["priority"] = id, []any{id}, priority
	return a
}

// listedCannot is the listed form of a CVE record that cannot be evaluated for
// reason.
func listedCannot(id string, reason any) map[string]any {
	a := listedCVE(id, nil)
	a["verdict"], a["reason"], a["fixed_version"], a["fix_major"], a["fix_ecosystem"] = "cannot_evaluate", reason, nil, nil, nil
	return a
}

// trackerRecord is the target record of the affected tracker record.
func trackerRecord() map[string]any {
	return map[string]any{"advisory_id": targetTracker, "cve_ids": []any{targetCVE}, "disposition": "affected", "reason": nil,
		"fixed_version": targetFix, "fix_major": "same", "fix_ecosystem": "Ubuntu:26.04:LTS", "priority": "other"}
}

// unlistedRecord is a target record with no listed form.
func unlistedRecord(id, disposition string, cveIDs ...any) map[string]any {
	if cveIDs == nil {
		cveIDs = []any{}
	}
	return map[string]any{"advisory_id": id, "cve_ids": cveIDs, "disposition": disposition, "reason": nil,
		"fixed_version": nil, "fix_major": nil, "fix_ecosystem": nil, "priority": nil}
}

func counts(r map[string]any) map[string]any { return r["counts"].(map[string]any) }

func target(r map[string]any) map[string]any { return r["target"].(map[string]any) }

// cannotEvaluate turns checkTargeted's affected item into an unresolved one
// whose tracker record, listed and in the block, cannot be evaluated for
// reason. The caller sets counts.cannot_evaluate_by_reason.
func cannotEvaluate(r map[string]any, reason any) {
	adv, rec := r["advisories"].([]any)[0].(map[string]any), target(r)["records"].([]any)[0].(map[string]any)
	for _, m := range []map[string]any{adv, rec} {
		m["reason"], m["fixed_version"], m["fix_major"], m["fix_ecosystem"], m["priority"] = reason, nil, nil, nil, nil
	}
	adv["verdict"], rec["disposition"] = "cannot_evaluate", "cannot_evaluate"
	r["status"], r["priority"] = "unresolved", nil
	counts(r)["affected"], counts(r)["cannot_evaluate"] = 0, 1
}

// checkTargeted runs two items with targetCVE. Item 0 has no matching record;
// item 1 is affected through the tracker record, listed and in its target
// block, and then changed by change.
func checkTargeted(t *testing.T, change func(r map[string]any)) (*apiclient.CheckRun, error) {
	t.Helper()
	s := &checkServer{respond: func(_ int, req gen.CheckRequest, r *http.Request) (*http.Response, error) {
		return okResponse(r, req, batchOpts{results: func(rs []map[string]any) {
			rs[0]["target"] = targetBlock(true)
			rs[1]["status"], rs[1]["priority"] = "affected", "other"
			counts(rs[1])["affected"] = 1
			rs[1]["advisories"] = []any{listedTracker()}
			rs[1]["target"] = targetBlock(true, trackerRecord())
			change(rs[1])
		}}), nil
	}}
	return runCheck(t, s, apiclient.CLIPolicy(time.Minute), gen.CheckRequest{Items: purlItems(2), TargetId: ptr(targetCVE)})
}

func TestCheckTargetResponse(t *testing.T) {
	notEvaluable := func(r map[string]any) {
		r["priority"], r["advisories"], r["target"] = nil, []any{}, targetBlock(true)
		counts(r)["affected"] = 0
	}
	cases := map[string]struct {
		change func(r map[string]any)
		want   string
	}{
		"target absent":   {func(r map[string]any) { delete(r, "target") }, "target is missing or null"},
		"target null":     {func(r map[string]any) { r["target"] = nil }, "target is missing or null"},
		"another id":      {func(r map[string]any) { target(r)["id"] = "CVE-2026-109619" }, "target.id"},
		"records null":    {func(r map[string]any) { target(r)["records"] = nil }, "records is null"},
		"records missing": {func(r map[string]any) { delete(target(r), "records") }, "records is missing"},
		"not evaluated, with records": {func(r map[string]any) { target(r)["evaluated"] = false },
			"not evaluated but holds records"},
		"evaluated on an invalid item": {func(r map[string]any) {
			notEvaluable(r)
			r["status"], r["data_complete"], r["error"] = "invalid", false, map[string]any{"code": "invalid_purl", "message": "m"}
		}, "evaluated on an item"},
		"evaluated on an item over its candidate limit": {func(r map[string]any) {
			notEvaluable(r)
			r["status"], r["reason"] = "cannot_evaluate", "too_many_candidates"
		}, "evaluated on an item"},
		"repeated record": {func(r map[string]any) {
			counts(r)["affected"] = 2
			target(r)["records"] = []any{trackerRecord(), trackerRecord()}
		}, "is repeated"},
		"record that names neither the target nor its CVE": {func(r map[string]any) {
			counts(r)["not_affected"] = 1
			target(r)["records"] = []any{trackerRecord(), unlistedRecord("USN-8948-1", "not_affected")}
		}, "names neither"},
		"more records of a disposition than its count": {func(r map[string]any) {
			target(r)["records"] = []any{unlistedRecord(targetCVE, "not_affected", targetCVE), trackerRecord()}
		}, "not_affected records"},
		"affected record on an item that is not affected": {func(r map[string]any) {
			// No count and no listed form, so the record, not the all-run rule
			// on an affected count, is what refuses.
			r["status"], r["reason"], r["data_complete"] = "cannot_evaluate", "data_incomplete", false
			r["advisories"], r["advisories_truncated"] = []any{}, true
			counts(r)["affected"] = 0
		}, "affected record on an item with status cannot_evaluate"},
		"distro_package_not_found with a count on a status the client does not know": {func(r map[string]any) {
			r["status"], r["reason"], r["priority"], r["advisories"] = "future_status", "distro_package_not_found", nil, []any{}
			counts(r)["affected"], counts(r)["retracted"] = 0, 1
			r["target"] = targetBlock(true)
		}, "item reason distro_package_not_found with an advisory record counted"},
		"tracker advisory listed with empty cve_ids beside an empty target": {func(r map[string]any) {
			r["advisories"].([]any)[0].(map[string]any)["cve_ids"] = []any{}
			r["target"] = targetBlock(true)
		}, "cve_ids"},
		"fabricated CVE association": {func(r map[string]any) {
			const other = "UBUNTU-CVE-2026-000001"
			r["advisories"].([]any)[0].(map[string]any)["advisory_id"] = other
			target(r)["records"].([]any)[0].(map[string]any)["advisory_id"] = other
		}, "its ID names [CVE-2026-000001]"},
		"listed advisory matching the target missing from the records": {func(r map[string]any) {
			r["target"] = targetBlock(true)
		}, "is not among the target records"},
		"record whose fix differs from its listed advisory": {func(r map[string]any) {
			target(r)["records"].([]any)[0].(map[string]any)["fixed_version"] = "8.5.4-0ubuntu1.6"
		}, "fixed_version"},
		"record whose disposition differs from its listed advisory's verdict": {func(r map[string]any) {
			adv := r["advisories"].([]any)[0].(map[string]any)
			adv["verdict"], adv["reason"], adv["priority"] = "cannot_evaluate", "invalid_range", nil
			adv["fixed_version"], adv["fix_major"], adv["fix_ecosystem"] = nil, nil, nil
			counts(r)["cannot_evaluate"] = 1
			counts(r)["cannot_evaluate_by_reason"] = map[string]any{"invalid_range": 1}
		}, "disposition"},
		"affected record not listed while the listing is complete": {func(r map[string]any) {
			r["advisories"] = []any{}
		}, "is not listed"},
		"not-affected record with a priority": {func(r map[string]any) {
			counts(r)["not_affected"] = 1
			rec := unlistedRecord(targetCVE, "not_affected", targetCVE)
			rec["priority"] = "other"
			target(r)["records"] = []any{rec, trackerRecord()}
		}, "carries priority"},
		"record with an unrelated tracker ID and fabricated cve_ids": {func(r map[string]any) {
			counts(r)["not_affected"] = 1
			target(r)["records"] = []any{unlistedRecord("DEBIAN-CVE-2026-000001", "not_affected", targetCVE), trackerRecord()}
		}, "target.records[0] DEBIAN-CVE-2026-000001 has cve_ids [CVE-2026-109618]; its ID names [CVE-2026-000001]"},
		"listed advisory of another form naming the target missing from the records": {func(r map[string]any) {
			future := listedTracker()
			future["advisory_id"] = "FUTURE-1"
			r["advisories"], r["target"] = []any{future}, targetBlock(true)
		}, "listed advisory FUTURE-1 names the target and is not among the target records"},
		"listed verdict the client does not know against a known disposition": {func(r map[string]any) {
			adv := r["advisories"].([]any)[0].(map[string]any)
			adv["verdict"], adv["fixed_version"], adv["fix_major"], adv["fix_ecosystem"], adv["priority"] = "future_verdict", nil, nil, nil, nil
			r["status"], r["priority"] = "unresolved", nil
			counts(r)["affected"], counts(r)["not_affected"] = 0, 1
			target(r)["records"] = []any{unlistedRecord(targetTracker, "not_affected", targetCVE)}
		}, "disposition not_affected against verdict future_verdict"},
		"known verdict against a disposition the client does not know": {func(r map[string]any) {
			target(r)["records"].([]any)[0].(map[string]any)["disposition"] = "future_disposition"
		}, "disposition future_disposition against verdict affected"},
		"not-affected record that is also listed": {func(r map[string]any) {
			adv := r["advisories"].([]any)[0].(map[string]any)
			adv["verdict"], adv["fixed_version"], adv["fix_major"], adv["fix_ecosystem"], adv["priority"] = "not_affected", nil, nil, nil, nil
			r["status"], r["priority"] = "unresolved", nil
			counts(r)["affected"], counts(r)["not_affected"] = 0, 1
			target(r)["records"] = []any{unlistedRecord(targetTracker, "not_affected", targetCVE)}
		}, "is not_affected but is listed"},
		"listing that repeats an advisory ID": {func(r map[string]any) {
			second := listedTracker()
			second["fixed_version"] = "8.5.4-0ubuntu1.6"
			r["advisories"] = []any{listedTracker(), second}
		}, "advisories[1] UBUNTU-CVE-2026-109618 is listed twice"},
		"not evaluated on an item the evaluator groups": {func(r map[string]any) {
			notEvaluable(r)
			r["status"], r["reason"], r["target"] = "not_affected", nil, targetBlock(false)
			counts(r)["not_affected"] = 1
		}, "target is not evaluated on an item with status not_affected"},
		"evaluated on an item with an error": {func(r map[string]any) {
			notEvaluable(r)
			r["status"], r["error"] = "cannot_evaluate", map[string]any{"code": "invalid_purl", "message": "m"}
		}, "target is evaluated on an item with an error"},
		"evaluated on an item over its candidate limit with another status": {func(r map[string]any) {
			notEvaluable(r)
			r["status"], r["reason"] = "unresolved", "too_many_candidates"
		}, "evaluated on an item"},
		"cannot_evaluate record cut from the listing with a fix and a priority": {func(r map[string]any) {
			cannotEvaluate(r, "invalid_range")
			counts(r)["cannot_evaluate_by_reason"] = map[string]any{"invalid_range": 1}
			rec := target(r)["records"].([]any)[0].(map[string]any)
			rec["fixed_version"], rec["fix_major"], rec["priority"] = "2.0.0", "different", "kev"
			r["advisories"], r["advisories_truncated"] = []any{}, true
		}, "is cannot_evaluate and carries fixed_version"},
		"unrelated listed cannot_evaluate advisory with a fix": {func(r map[string]any) {
			unrelated := listedCannot("CVE-2026-000002", "invalid_range")
			unrelated["fixed_version"], unrelated["fix_major"] = "2.0", "different"
			r["advisories"] = append(r["advisories"].([]any), unrelated)
			counts(r)["cannot_evaluate"] = 1
			counts(r)["cannot_evaluate_by_reason"] = map[string]any{"invalid_range": 1}
		}, "advisories[1] CVE-2026-000002 is cannot_evaluate and carries fixed_version"},
		"not_affected item with reason distro_lists_fixes_only": {func(r map[string]any) {
			r["status"], r["reason"], r["priority"], r["advisories"] = "not_affected", "distro_lists_fixes_only", nil, []any{}
			counts(r)["affected"], counts(r)["not_affected"] = 0, 1
			target(r)["records"] = []any{unlistedRecord(targetTracker, "not_affected", targetCVE)}
		}, "reason distro_lists_fixes_only with status not_affected"},
		"affected record with a reason, matching its listed advisory": {func(r map[string]any) {
			r["advisories"].([]any)[0].(map[string]any)["reason"] = "invalid_range"
			target(r)["records"].([]any)[0].(map[string]any)["reason"] = "invalid_range"
		}, "is affected and carries reason"},
		"affected record with no priority, cut from the listing": {func(r map[string]any) {
			r["advisories"], r["advisories_truncated"] = []any{}, true
			target(r)["records"].([]any)[0].(map[string]any)["priority"] = nil
		}, "is affected and has no priority"},
		"cannot_evaluate record whose reason has no count": {func(r map[string]any) {
			adv, rec := r["advisories"].([]any)[0].(map[string]any), target(r)["records"].([]any)[0].(map[string]any)
			for _, m := range []map[string]any{adv, rec} {
				m["reason"], m["fixed_version"], m["fix_major"], m["fix_ecosystem"], m["priority"] = "too_many_ranges", nil, nil, nil, nil
			}
			adv["verdict"], rec["disposition"] = "cannot_evaluate", "cannot_evaluate"
			r["status"], r["priority"] = "unresolved", nil
			counts(r)["affected"], counts(r)["cannot_evaluate"] = 0, 1
			counts(r)["cannot_evaluate_by_reason"] = map[string]any{"invalid_range": 1}
			// Cut from the listing, so the record's count, not the listed
			// advisory's, is what refuses.
			r["advisories"], r["advisories_truncated"] = []any{}, true
		}, "1 cannot_evaluate records with reason too_many_ranges"},
		// An ID of a form the client does not derive CVEs for, so only the
		// shape pass can see the null.
		"null entry in a listed advisory's cve_ids": {func(r map[string]any) {
			adv, rec := r["advisories"].([]any)[0].(map[string]any), target(r)["records"].([]any)[0].(map[string]any)
			adv["advisory_id"], adv["cve_ids"] = "FUTURE-1", []any{targetCVE, nil}
			rec["advisory_id"], rec["cve_ids"] = "FUTURE-1", []any{targetCVE, ""}
		}, "results[1].advisories[0].cve_ids[1] is null"},
		"null entry in a target record's cve_ids": {func(r map[string]any) {
			adv, rec := r["advisories"].([]any)[0].(map[string]any), target(r)["records"].([]any)[0].(map[string]any)
			adv["advisory_id"], adv["cve_ids"] = "FUTURE-1", []any{targetCVE, ""}
			rec["advisory_id"], rec["cve_ids"] = "FUTURE-1", []any{targetCVE, nil}
		}, "results[1].target.records[0].cve_ids[1] is null"},
		// The record-side cases below are cut from the listing, so the listed
		// advisory's own rules, which apply to every run, are not what refuses.
		"cannot_evaluate record with a null reason": {func(r map[string]any) {
			cannotEvaluate(r, nil)
			counts(r)["cannot_evaluate_by_reason"] = map[string]any{"invalid_range": 1}
			r["advisories"], r["advisories_truncated"] = []any{}, true
		}, "target.records[0] UBUNTU-CVE-2026-109618 is cannot_evaluate and has no reason"},
		"cannot_evaluate record with an empty reason": {func(r map[string]any) {
			cannotEvaluate(r, "")
			counts(r)["cannot_evaluate_by_reason"] = map[string]any{"": 1}
			r["advisories"], r["advisories_truncated"] = []any{}, true
		}, "target.records[0] UBUNTU-CVE-2026-109618 is cannot_evaluate and has no reason"},
		"affected record of a higher tier than the item's": {func(r map[string]any) {
			target(r)["records"].([]any)[0].(map[string]any)["priority"] = "kev_ransomware"
			r["advisories"], r["advisories_truncated"] = []any{}, true
		}, "target.records[0] UBUNTU-CVE-2026-109618 priority kev_ransomware is above the item's priority other"},
		"affected record on an item with no priority": {func(r map[string]any) {
			r["priority"] = nil
			r["advisories"], r["advisories_truncated"] = []any{}, true
		}, "target.records[0] UBUNTU-CVE-2026-109618 is affected and the item has no priority"},
		"retracted record beside distro_package_not_found": {func(r map[string]any) {
			// No count, so the record, not the counts, is what refuses.
			r["status"], r["reason"], r["priority"], r["advisories"] = "cannot_evaluate", "distro_package_not_found", nil, []any{}
			counts(r)["affected"] = 0
			target(r)["records"] = []any{unlistedRecord("DEBIAN-"+targetCVE, "retracted", targetCVE)}
		}, "distro_package_not_found with a record"},
		"advisory count beside distro_package_not_found": {func(r map[string]any) {
			r["status"], r["reason"], r["priority"], r["advisories"] = "cannot_evaluate", "distro_package_not_found", nil, []any{}
			counts(r)["affected"], counts(r)["not_affected"] = 0, 1
			r["target"] = targetBlock(true)
		}, "distro_package_not_found with an advisory record counted"},
		"affected record cut from the listing with fix_major and no fixed_version": {func(r map[string]any) {
			r["advisories"], r["advisories_truncated"] = []any{}, true
			target(r)["records"].([]any)[0].(map[string]any)["fixed_version"] = nil
		}, "target.records[0] UBUNTU-CVE-2026-109618 has fix_major without fixed_version"},
		"affected record cut from the listing with an empty fixed_version": {func(r map[string]any) {
			r["advisories"], r["advisories_truncated"] = []any{}, true
			target(r)["records"].([]any)[0].(map[string]any)["fixed_version"] = ""
		}, "target.records[0] UBUNTU-CVE-2026-109618 has an empty fixed_version"},
		"affected record cut from the listing with fix_ecosystem and no fix": {func(r map[string]any) {
			r["advisories"], r["advisories_truncated"] = []any{}, true
			rec := target(r)["records"].([]any)[0].(map[string]any)
			rec["fixed_version"], rec["fix_major"] = nil, nil
		}, "target.records[0] UBUNTU-CVE-2026-109618 has fix_ecosystem without fixed_version"},
		"affected record and listed advisory agreeing on fix members with no fix": {func(r map[string]any) {
			r["advisories"].([]any)[0].(map[string]any)["fixed_version"] = nil
			target(r)["records"].([]any)[0].(map[string]any)["fixed_version"] = nil
		}, "advisories[0] UBUNTU-CVE-2026-109618 has fix_major without fixed_version"},
		"retracted record with a reason": {func(r map[string]any) {
			counts(r)["retracted"] = 1
			rec := unlistedRecord("DEBIAN-"+targetCVE, "retracted", targetCVE)
			rec["reason"] = "invalid_range"
			target(r)["records"] = []any{rec, trackerRecord()}
		}, "carries reason"},
	}
	for name, tc := range cases {
		run, err := checkTargeted(t, tc.change)
		wantItemOneUnanswered(t, name, run, err)
		if len(run.Unanswered) == 1 && !strings.Contains(run.Unanswered[0].Cause.Error(), tc.want) {
			t.Errorf("%s: cause %q, want it to say %q", name, run.Unanswered[0].Cause, tc.want)
		}
	}

	t.Run("valid answers are kept", func(t *testing.T) {
		for name, change := range map[string]func(r map[string]any){
			"as built": func(map[string]any) {},
			"affected record cut from a truncated listing": func(r map[string]any) {
				r["advisories"], r["advisories_truncated"] = []any{}, true
			},
			"each disposition": func(r map[string]any) {
				counts(r)["not_affected"], counts(r)["retracted"] = 1, 1
				target(r)["records"] = []any{unlistedRecord("ALPINE-"+targetCVE, "retracted", targetCVE),
					unlistedRecord(targetCVE, "not_affected", targetCVE), trackerRecord()}
			},
			"a record of another form that names the target": func(r map[string]any) {
				counts(r)["not_affected"] = 1
				target(r)["records"] = []any{unlistedRecord("GHSA-xxxx-yyyy-zzzz", "not_affected", targetCVE), trackerRecord()}
			},
			"an invalid item, not evaluated": func(r map[string]any) {
				r["status"], r["priority"], r["data_complete"], r["advisories"] = "invalid", nil, false, []any{}
				r["error"], r["target"] = map[string]any{"code": "invalid_purl", "message": "m"}, targetBlock(false)
				counts(r)["affected"] = 0
			},
			"an item over its candidate limit, not evaluated": func(r map[string]any) {
				r["status"], r["reason"], r["priority"], r["advisories"] = "cannot_evaluate", "too_many_candidates", nil, []any{}
				r["target"] = targetBlock(false)
				counts(r)["affected"] = 0
			},
			"an affected record of a lower tier than the item's": func(r map[string]any) {
				// Another affected advisory, which does not match the target, sets
				// the item's tier.
				// It is listed first, as the server orders by tier.
				r["priority"] = "kev"
				r["advisories"] = append([]any{listedCVE("CVE-2026-000002", "kev")}, r["advisories"].([]any)...)
				counts(r)["affected"] = 2
			},
			"an affected record with no fix": func(r map[string]any) {
				for _, m := range []map[string]any{r["advisories"].([]any)[0].(map[string]any), target(r)["records"].([]any)[0].(map[string]any)} {
					m["fixed_version"], m["fix_major"], m["fix_ecosystem"] = nil, nil, nil
				}
			},
			"a cannot_evaluate record whose unfamiliar reason its count agrees with": func(r map[string]any) {
				cannotEvaluate(r, "future_reason")
				counts(r)["cannot_evaluate_by_reason"] = map[string]any{"future_reason": 1}
			},
		} {
			run, err := checkTargeted(t, change)
			if err != nil || len(run.Results) != 2 {
				t.Errorf("%s: err %v, %d answered; want both answered", name, err, len(run.Results))
			}
		}
	})

	t.Run("the same unknown value as verdict and disposition is kept and reported", func(t *testing.T) {
		run, err := checkTargeted(t, func(r map[string]any) {
			r["advisories"].([]any)[0].(map[string]any)["verdict"] = "future_value"
			target(r)["records"].([]any)[0].(map[string]any)["disposition"] = "future_value"
		})
		if err != nil || len(run.Results) != 2 {
			t.Fatalf("err %v, %d answered; want both answered", err, len(run.Results))
		}
		want := []apiclient.UnsupportedValue{
			{Path: "results[1].advisories[0].verdict", Value: "future_value"},
			{Path: "results[1].target.records[0].disposition", Value: "future_value"},
		}
		if got := sortedUnsupported(run.Unsupported); !slices.Equal(got, want) {
			t.Errorf("Unsupported = %v, want %v", got, want)
		}
	})

	t.Run("unknown disposition is kept and reported", func(t *testing.T) {
		run, err := checkTargeted(t, func(r map[string]any) {
			target(r)["records"] = []any{unlistedRecord(targetCVE, "partly_affected", targetCVE), trackerRecord()}
		})
		if err != nil || len(run.Results) != 2 {
			t.Fatalf("err %v, %d answered; want both answered", err, len(run.Results))
		}
		want := []apiclient.UnsupportedValue{{Path: "results[1].target.records[0].disposition", Value: "partly_affected"}}
		if !slices.Equal(run.Unsupported, want) {
			t.Errorf("Unsupported = %v, want %v", run.Unsupported, want)
		}
		rec := run.Results[1].Target.Records[0]
		if rec.Disposition.Valid() || string(rec.Disposition) != "partly_affected" {
			t.Errorf("disposition = %q (valid %v), want it kept as received", rec.Disposition, rec.Disposition.Valid())
		}
	})

	t.Run("a run that asked for no target", func(t *testing.T) {
		for name, tc := range map[string]struct {
			target  any
			present bool
		}{
			"member absent": {nil, false},
			"member null":   {nil, true},
			"member set":    {targetBlock(true), true},
		} {
			s := &checkServer{respond: func(_ int, req gen.CheckRequest, r *http.Request) (*http.Response, error) {
				return okResponse(r, req, batchOpts{results: func(rs []map[string]any) {
					if tc.present {
						rs[1]["target"] = tc.target
					}
				}}), nil
			}}
			run, err := runCheck(t, s, apiclient.CLIPolicy(time.Minute), gen.CheckRequest{Items: purlItems(2)})
			if !tc.present {
				if err != nil || len(run.Results) != 2 {
					t.Errorf("%s: err %v, %d answered; want both answered", name, err, len(run.Results))
				}
				continue
			}
			wantItemOneUnanswered(t, name, run, err)
			var de *apiclient.DecodeError
			if len(run.Unanswered) == 1 && (!errors.As(run.Unanswered[0].Cause, &de) || !strings.Contains(de.Error(), "target")) {
				t.Errorf("%s: cause %v, want a DecodeError about target", name, run.Unanswered[0].Cause)
			}
		}
	})
}

// TestCheckListedFixMembers checks, in a run that asked for no target, that a
// listed advisory's fix members come together as the evaluator sets them:
// fixed_version and fix_major both or neither, fixed_version never empty, and
// fix_ecosystem only beside fixed_version.
func TestCheckListedFixMembers(t *testing.T) {
	affected := func(change func(adv map[string]any)) func(r map[string]any) {
		return func(r map[string]any) {
			adv := listedTracker()
			change(adv)
			r["status"], r["priority"], r["advisories"] = "affected", "other", []any{adv}
			counts(r)["affected"] = 1
		}
	}
	for name, tc := range map[string]struct {
		change func(adv map[string]any)
		want   string
	}{
		"fix_major without fixed_version": {func(adv map[string]any) { adv["fixed_version"] = nil },
			"has fix_major without fixed_version"},
		"fixed_version without fix_major": {func(adv map[string]any) { adv["fix_major"] = nil },
			"has fixed_version without fix_major"},
		"empty fixed_version": {func(adv map[string]any) { adv["fixed_version"] = "" }, "has an empty fixed_version"},
		"fix_ecosystem without a fix": {func(adv map[string]any) { adv["fixed_version"], adv["fix_major"] = nil, nil },
			"has fix_ecosystem without fixed_version"},
	} {
		run, err := checkWithResult(t, affected(tc.change))
		wantItemOneUnanswered(t, name, run, err)
		if len(run.Unanswered) == 1 && !strings.Contains(run.Unanswered[0].Cause.Error(), tc.want) {
			t.Errorf("%s: cause %q, want it to say %q", name, run.Unanswered[0].Cause, tc.want)
		}
	}
	for name, change := range map[string]func(adv map[string]any){
		"a fix":            func(map[string]any) {},
		"no fix":           func(adv map[string]any) { adv["fixed_version"], adv["fix_major"], adv["fix_ecosystem"] = nil, nil, nil },
		"no fix_ecosystem": func(adv map[string]any) { adv["fix_ecosystem"] = nil },
	} {
		if run, err := checkWithResult(t, affected(change)); err != nil || len(run.Results) != 2 {
			t.Errorf("%s: err %v, %d answered; want both answered", name, err, len(run.Results))
		}
	}
}
