// ABOUTME: Proves the generated client's behaviour that the API client wrapper relies on, against an httptest server.
// ABOUTME: Fixtures are small hand-written bodies that follow openapi.json; no test names a problem response accessor.
package gen_test

import (
	"bytes"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/apiclient/gen"
)

var (
	testOrgID       = uuid.MustParse("6f1c2b0e-3d4a-4e5f-8a9b-0c1d2e3f4a5b")
	testWatchlistID = uuid.MustParse("1a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d")
	testItemID      = uuid.MustParse("9e8d7c6b-5a4f-4e3d-9c2b-1a0f9e8d7c6b")
)

const fixStatusFixture = `{
  "cve_id": "CVE-2026-1000",
  "cve_status": null,
  "published": null,
  "releases": [
    {
      "distribution": "rhel",
      "release": "9",
      "ecosystem": "Red Hat",
      "status": "affected_no_fix",
      "lists_fixes_only": false,
      "days_unfixed": null,
      "packages": [
        {
          "name": "openssl",
          "package_kind": "source",
          "source": "redhat",
          "status": "affected_no_fix",
          "fixed_version": null,
          "fixed_at": null,
          "fixed_at_source": null,
          "advisory_ids": []
        }
      ]
    }
  ],
  "sources_unavailable": ["osv"]
}`

const checkFixture = `{
  "data_complete": true,
  "feeds": [{"name": "osv", "complete": true, "last_success_at": null}],
  "priority_epss_threshold": 0.1,
  "exploit_data": {
    "kev_last_success_at": null,
    "epss_last_success_at": null,
    "epss_score_date": null,
    "stale": false
  },
  "results": [
    {
      "index": 0,
      "id": null,
      "status": "no_advisory_found",
      "reason": null,
      "priority": null,
      "component": null,
      "data_complete": true,
      "counts": {
        "affected": 0,
        "cannot_evaluate": 0,
        "not_affected": 0,
        "retracted": 0,
        "cannot_evaluate_by_reason": {}
      },
      "advisories": [],
      "advisories_truncated": false,
      "warnings": [],
      "error": null
    }
  ]
}`

const (
	listFixture     = `{"items":[]}`
	replacedFixture = `{"added":1,"removed":0,"unchanged":0}`
	validFixture    = `{"valid":true,"errors":[],"warnings":[],"has_epss_condition":false,"is_epss_only":false}`
)

const whoamiFixture = `{
  "principal": "api_key",
  "user_id": "3c4d5e6f-7a8b-4c9d-8e0f-1a2b3c4d5e6f",
  "server": {"version": "1.4.2"}
}`

var oneCheckItem = []gen.CheckItem{{Purl: ptr("pkg:npm/left-pad@1.3.0")}}

// decodeJSON decodes a response body into v the way the wrapper does: from the
// raw body returned by the generated method that gives *http.Response.
func decodeJSON(t *testing.T, body []byte, v any) {
	t.Helper()
	if err := json.Unmarshal(body, v); err != nil {
		t.Fatalf("decode %T: %v\nbody: %s", v, err, body)
	}
}

// bodyMembers decodes a JSON object request body into its raw members.
func bodyMembers(t *testing.T, body []byte) map[string]json.RawMessage {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatalf("request body is not a JSON object: %v\nbody: %s", err, body)
	}
	return m
}

func TestNullableFieldsDecodeToNil(t *testing.T) {
	t.Run("fix status", func(t *testing.T) {
		srv := newRecordingServer(t, http.StatusOK, "application/json", fixStatusFixture)
		_, body := srv.send(t, "GetCveFixStatus", func(c *gen.Client) (*http.Response, error) {
			return c.GetCveFixStatus(t.Context(), "CVE-2026-1000")
		})
		var fs gen.CVEFixStatus
		decodeJSON(t, body, &fs)
		if fs.CveStatus != nil || fs.Published != nil {
			t.Errorf("cve_status = %v, published = %v, want both nil", fs.CveStatus, fs.Published)
		}
		if len(fs.Releases) != 1 || len(fs.Releases[0].Packages) != 1 {
			t.Fatalf("releases = %+v, want one release with one package", fs.Releases)
		}
		rel := fs.Releases[0]
		if rel.DaysUnfixed != nil {
			t.Errorf("days_unfixed = %v, want nil", *rel.DaysUnfixed)
		}
		pkg := rel.Packages[0]
		if pkg.FixedVersion != nil || pkg.FixedAt != nil || pkg.FixedAtSource != nil {
			t.Errorf("fixed_version = %v, fixed_at = %v, fixed_at_source = %v, want all nil",
				pkg.FixedVersion, pkg.FixedAt, pkg.FixedAtSource)
		}
	})

	t.Run("check", func(t *testing.T) {
		srv := newRecordingServer(t, http.StatusOK, "application/json", checkFixture)
		_, body := srv.send(t, "CheckComponents", func(c *gen.Client) (*http.Response, error) {
			return c.CheckComponents(t.Context(), testOrgID, gen.CheckRequest{Items: oneCheckItem})
		})
		var cr gen.CheckResults
		decodeJSON(t, body, &cr)
		if cr.ExploitData.KevLastSuccessAt != nil || cr.ExploitData.EpssLastSuccessAt != nil || cr.ExploitData.EpssScoreDate != nil {
			t.Errorf("exploit_data = %+v, want nil timestamps and date", cr.ExploitData)
		}
		if len(cr.Results) != 1 {
			t.Fatalf("results = %+v, want one", cr.Results)
		}
		r := cr.Results[0]
		if r.Id != nil || r.Reason != nil || r.Priority != nil || r.Component != nil || r.Error != nil {
			t.Errorf("id = %v, reason = %v, priority = %v, component = %v, error = %v, want all nil",
				r.Id, r.Reason, r.Priority, r.Component, r.Error)
		}
	})
}

// TestNullableEnumsRejectNilString checks every enum whose schema allows null.
// The overlay removes null from their value lists; without it the generator
// emits a constant "<nil>" that Valid accepts.
func TestNullableEnumsRejectNilString(t *testing.T) {
	cases := []struct {
		name         string
		nilValid     bool
		realValueOK  bool
		emptyIsValid bool
	}{
		{"CVEFixStatusPackageFixedAtSource",
			gen.CVEFixStatusPackageFixedAtSource("<nil>").Valid(),
			gen.CVEFixStatusPackageFixedAtSourceFirstSeen.Valid(),
			gen.CVEFixStatusPackageFixedAtSource("").Valid()},
		{"CheckAdvisoryFixMajor",
			gen.CheckAdvisoryFixMajor("<nil>").Valid(),
			gen.CheckAdvisoryFixMajorSame.Valid(),
			gen.CheckAdvisoryFixMajor("").Valid()},
		{"CheckAdvisoryPriority",
			gen.CheckAdvisoryPriority("<nil>").Valid(),
			gen.CheckAdvisoryPriorityKev.Valid(),
			gen.CheckAdvisoryPriority("").Valid()},
		{"CheckAdvisoryReason",
			gen.CheckAdvisoryReason("<nil>").Valid(),
			gen.CheckAdvisoryReasonInvalidVersion.Valid(),
			gen.CheckAdvisoryReason("").Valid()},
		{"CheckItemResultPriority",
			gen.CheckItemResultPriority("<nil>").Valid(),
			gen.CheckItemResultPriorityKev.Valid(),
			gen.CheckItemResultPriority("").Valid()},
		{"CheckItemResultReason",
			gen.CheckItemResultReason("<nil>").Valid(),
			gen.CheckItemResultReasonDistroListsFixesOnly.Valid(),
			gen.CheckItemResultReason("").Valid()},
		{"CheckTargetRecordFixMajor",
			gen.CheckTargetRecordFixMajor("<nil>").Valid(),
			gen.CheckTargetRecordFixMajorSame.Valid(),
			gen.CheckTargetRecordFixMajor("").Valid()},
		{"CheckTargetRecordPriority",
			gen.CheckTargetRecordPriority("<nil>").Valid(),
			gen.CheckTargetRecordPriorityKev.Valid(),
			gen.CheckTargetRecordPriority("").Valid()},
		{"CheckTargetRecordReason",
			gen.CheckTargetRecordReason("<nil>").Valid(),
			gen.CheckTargetRecordReasonInvalidVersion.Valid(),
			gen.CheckTargetRecordReason("").Valid()},
	}
	for _, c := range cases {
		if c.nilValid {
			t.Errorf(`%s("<nil>").Valid() = true, want false`, c.name)
		}
		if c.emptyIsValid {
			t.Errorf(`%s("").Valid() = true, want false`, c.name)
		}
		if !c.realValueOK {
			t.Errorf("%s: a value the spec lists is not Valid()", c.name)
		}
	}
}

func TestScoreBoundsAbsentSendNothingAndZeroSendsZero(t *testing.T) {
	scoreParams := []string{"cvss_min", "cvss_max", "epss_min", "epss_max"}

	t.Run("query bounds absent", func(t *testing.T) {
		srv := newRecordingServer(t, http.StatusOK, "application/json", listFixture)
		srv.send(t, "ListCves", func(c *gen.Client) (*http.Response, error) {
			return c.ListCves(t.Context(), &gen.ListCvesParams{})
		})
		q := srv.only(t).Query
		for _, p := range scoreParams {
			if v, ok := q[p]; ok {
				t.Errorf("query has %s=%v, want no parameter", p, v)
			}
		}
	})

	t.Run("query bounds zero", func(t *testing.T) {
		srv := newRecordingServer(t, http.StatusOK, "application/json", listFixture)
		srv.send(t, "ListCves", func(c *gen.Client) (*http.Response, error) {
			return c.ListCves(t.Context(), &gen.ListCvesParams{
				CvssMin: ptr("0"), CvssMax: ptr("0"), EpssMin: ptr("0"), EpssMax: ptr("0"),
			})
		})
		q := srv.only(t).Query
		for _, p := range scoreParams {
			if got := q[p]; !slices.Equal(got, []string{"0"}) {
				t.Errorf("query %s = %v, want [0]", p, got)
			}
		}
	})

	t.Run("check threshold absent", func(t *testing.T) {
		srv := newRecordingServer(t, http.StatusOK, "application/json", checkFixture)
		srv.send(t, "CheckComponents", func(c *gen.Client) (*http.Response, error) {
			return c.CheckComponents(t.Context(), testOrgID, gen.CheckRequest{Items: oneCheckItem})
		})
		body := bodyMembers(t, srv.only(t).Body)
		if v, ok := body["epss_threshold"]; ok {
			t.Errorf("body has epss_threshold = %s, want no member", v)
		}
	})

	t.Run("check threshold zero", func(t *testing.T) {
		srv := newRecordingServer(t, http.StatusOK, "application/json", checkFixture)
		srv.send(t, "CheckComponents", func(c *gen.Client) (*http.Response, error) {
			return c.CheckComponents(t.Context(), testOrgID, gen.CheckRequest{
				EpssThreshold: ptr(0.0),
				Items:         oneCheckItem,
			})
		})
		body := bodyMembers(t, srv.only(t).Body)
		if got := string(body["epss_threshold"]); got != "0" {
			t.Errorf("body epss_threshold = %q, want 0", got)
		}
	})
}

func TestSeverityIsSentCommaSeparated(t *testing.T) {
	srv := newRecordingServer(t, http.StatusOK, "application/json", listFixture)
	srv.send(t, "ListCves", func(c *gen.Client) (*http.Response, error) {
		return c.ListCves(t.Context(), &gen.ListCvesParams{Severity: &[]string{"critical", "high"}})
	})
	if got := srv.only(t).Query["severity"]; !slices.Equal(got, []string{"critical,high"}) {
		t.Errorf("query severity = %q, want one value \"critical,high\"", got)
	}
}

func TestExplicitFalseIsSent(t *testing.T) {
	t.Run("in_cisa_kev", func(t *testing.T) {
		srv := newRecordingServer(t, http.StatusOK, "application/json", listFixture)
		srv.send(t, "ListCves", func(c *gen.Client) (*http.Response, error) {
			return c.ListCves(t.Context(), &gen.ListCvesParams{InCisaKev: ptr("false")})
		})
		if got := srv.only(t).Query["in_cisa_kev"]; !slices.Equal(got, []string{"false"}) {
			t.Errorf("query in_cisa_kev = %v, want [false]", got)
		}
	})

	t.Run("last_match_state", func(t *testing.T) {
		srv := newRecordingServer(t, http.StatusOK, "application/json", listFixture)
		srv.send(t, "ListAlertEvents", func(c *gen.Client) (*http.Response, error) {
			return c.ListAlertEvents(t.Context(), testOrgID, &gen.ListAlertEventsParams{
				LastMatchState: ptr(gen.ListAlertEventsParamsLastMatchStateFalse),
			})
		})
		if got := srv.only(t).Query["last_match_state"]; !slices.Equal(got, []string{"false"}) {
			t.Errorf("query last_match_state = %v, want [false]", got)
		}
	})
}

func TestReplaceRequestsUseTheirOwnPathsAndBodies(t *testing.T) {
	base := "/api/v1/orgs/" + testOrgID.String() + "/watchlists/" + testWatchlistID.String()

	t.Run("whole list", func(t *testing.T) {
		srv := newRecordingServer(t, http.StatusOK, "application/json", replacedFixture)
		srv.send(t, "ReplaceWatchlistItems", func(c *gen.Client) (*http.Response, error) {
			return c.ReplaceWatchlistItems(t.Context(), testOrgID, testWatchlistID, gen.ReplaceWatchlistItemsBody{
				Items: []gen.CreateWatchlistItemBody{{
					ItemType: gen.CreateWatchlistItemBodyItemTypeCve,
					CveId:    ptr("CVE-2026-1000"),
				}},
			})
		})
		req := srv.only(t)
		if req.Method != http.MethodPut || req.Path != base+"/items" {
			t.Errorf("request = %s %s, want PUT %s/items", req.Method, req.Path, base)
		}
		body := bodyMembers(t, req.Body)
		if got := slices.Sorted(maps.Keys(body)); !slices.Equal(got, []string{"items"}) {
			t.Errorf("body members = %v, want [items]", got)
		}
		var items []map[string]any
		if err := json.Unmarshal(body["items"], &items); err != nil {
			t.Fatalf("decode items: %v", err)
		}
		if len(items) != 1 || items[0]["item_type"] != "cve" || items[0]["cve_id"] != "CVE-2026-1000" {
			t.Errorf("items = %v, want one cve item CVE-2026-1000", items)
		}
	})

	t.Run("cve only", func(t *testing.T) {
		srv := newRecordingServer(t, http.StatusOK, "application/json", replacedFixture)
		srv.send(t, "ReplaceWatchlistCveItems", func(c *gen.Client) (*http.Response, error) {
			return c.ReplaceWatchlistCveItems(t.Context(), testOrgID, testWatchlistID, gen.ReplaceWatchlistCVEItemsBody{
				CveIds: []string{"CVE-2026-1000", "CVE-2026-1001"},
			})
		})
		req := srv.only(t)
		if req.Method != http.MethodPut || req.Path != base+"/cve-items" {
			t.Errorf("request = %s %s, want PUT %s/cve-items", req.Method, req.Path, base)
		}
		body := bodyMembers(t, req.Body)
		if got := slices.Sorted(maps.Keys(body)); !slices.Equal(got, []string{"cve_ids"}) {
			t.Errorf("body members = %v, want [cve_ids]", got)
		}
		var ids []string
		if err := json.Unmarshal(body["cve_ids"], &ids); err != nil {
			t.Fatalf("decode cve_ids: %v", err)
		}
		if !slices.Equal(ids, []string{"CVE-2026-1000", "CVE-2026-1001"}) {
			t.Errorf("cve_ids = %v, want [CVE-2026-1000 CVE-2026-1001]", ids)
		}
	})
}

func TestWhoamiCarriesServerVersion(t *testing.T) {
	srv := newRecordingServer(t, http.StatusOK, "application/json", whoamiFixture)
	_, body := srv.send(t, "Whoami", func(c *gen.Client) (*http.Response, error) {
		return c.Whoami(t.Context())
	})
	var id gen.CallerIdentity
	decodeJSON(t, body, &id)
	if id.Server.Version != "1.4.2" {
		t.Errorf("server.version = %q, want 1.4.2", id.Server.Version)
	}
	if req := srv.only(t); req.Method != http.MethodGet || req.Path != "/api/v1/whoami" {
		t.Errorf("request = %s %s, want GET /api/v1/whoami", req.Method, req.Path)
	}
}

func TestFixStatusCarriesReleaseStreamPackageKindAndSourcesUnavailable(t *testing.T) {
	srv := newRecordingServer(t, http.StatusOK, "application/json", fixStatusFixture)
	_, body := srv.send(t, "GetCveFixStatus", func(c *gen.Client) (*http.Response, error) {
		return c.GetCveFixStatus(t.Context(), "CVE-2026-1000")
	})
	var fs gen.CVEFixStatus
	decodeJSON(t, body, &fs)
	if req := srv.only(t); req.Path != "/api/v1/cves/CVE-2026-1000/fix-status" {
		t.Errorf("request path = %s, want /api/v1/cves/CVE-2026-1000/fix-status", req.Path)
	}
	if len(fs.Releases) != 1 || len(fs.Releases[0].Packages) != 1 {
		t.Fatalf("releases = %+v, want one release with one package", fs.Releases)
	}
	if got := fs.Releases[0].Release; got != "9" {
		t.Errorf("release = %q, want 9", got)
	}
	if got := fs.Releases[0].Packages[0].PackageKind; got != gen.CVEFixStatusPackagePackageKindSource {
		t.Errorf("package_kind = %q, want source", got)
	}
	if !slices.Equal(fs.SourcesUnavailable, []gen.CVEFixStatusSourcesUnavailable{gen.CVEFixStatusSourcesUnavailableOsv}) {
		t.Errorf("sources_unavailable = %v, want [osv]", fs.SourcesUnavailable)
	}
}

// TestUndecodableSuccessBodyKeepsItsBytes shows why the wrapper calls the
// methods that return *http.Response: they hand back a 200 body that does not
// decode, unchanged, while the generated parser returns only an error and
// loses the bytes.
func TestUndecodableSuccessBodyKeepsItsBytes(t *testing.T) {
	const badBody = `{"principal":"api_key","user_id":"not-a-uuid","server":"not an object"}`
	srv := newRecordingServer(t, http.StatusOK, "application/json", badBody)
	status, raw := srv.send(t, "Whoami", func(c *gen.Client) (*http.Response, error) {
		return c.Whoami(t.Context())
	})
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	if string(raw) != badBody {
		t.Errorf("body = %q, want %q", raw, badBody)
	}
	var id gen.CallerIdentity
	if err := json.Unmarshal(raw, &id); err == nil {
		t.Fatalf("body decoded into CallerIdentity; the fixture must not decode")
	}

	parsed, err := gen.ParseWhoamiResponse(&http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(bytes.NewReader(raw)),
	})
	if err == nil || parsed != nil {
		t.Errorf("ParseWhoamiResponse = %v, %v; want nil and an error", parsed, err)
	}
}

func TestEmptyNoContentResponse(t *testing.T) {
	srv := newRecordingServer(t, http.StatusNoContent, "", "")
	status, raw := srv.send(t, "DeleteWatchlistItem", func(c *gen.Client) (*http.Response, error) {
		return c.DeleteWatchlistItem(t.Context(), testOrgID, testWatchlistID, testItemID)
	})
	if status != http.StatusNoContent {
		t.Errorf("status = %d, want 204", status)
	}
	if len(raw) != 0 {
		t.Errorf("body = %q, want empty", raw)
	}
	want := "/api/v1/orgs/" + testOrgID.String() + "/watchlists/" + testWatchlistID.String() + "/items/" + testItemID.String()
	if req := srv.only(t); req.Method != http.MethodDelete || req.Path != want {
		t.Errorf("request = %s %s, want DELETE %s", req.Method, req.Path, want)
	}
}

// TestRuleConditionsKeepLargeIntegersThroughRawBody sends a rule whose
// conditions hold an integer a float64 cannot represent exactly. The WithBody
// form sends the caller's bytes, so the digits arrive unchanged; the typed
// form holds conditions as any, and decoding into any turns the integer into a
// float64, so it arrives changed. This is why the wrapper sends rules through
// the WithBody form.
func TestRuleConditionsKeepLargeIntegersThroughRawBody(t *testing.T) {
	const (
		big     = "9007199254740993"
		rounded = "9007199254740992"
	)
	rule := `{"logic":"and","conditions":[{"field":"cvss_v3_score","operator":"gt","value":` + big + `}],"watchlist_ids":[]}`

	t.Run("raw body", func(t *testing.T) {
		srv := newRecordingServer(t, http.StatusOK, "application/json", validFixture)
		srv.send(t, "ValidateAlertRuleWithBody", func(c *gen.Client) (*http.Response, error) {
			return c.ValidateAlertRuleWithBody(t.Context(), testOrgID, "application/json", strings.NewReader(rule))
		})
		req := srv.only(t)
		if req.Method != http.MethodPost || req.Path != "/api/v1/orgs/"+testOrgID.String()+"/alert-rules/validate" {
			t.Errorf("request = %s %s, want POST .../alert-rules/validate", req.Method, req.Path)
		}
		if string(req.Body) != rule {
			t.Errorf("request body = %s, want the supplied bytes unchanged: %s", req.Body, rule)
		}
	})

	t.Run("typed body", func(t *testing.T) {
		var typed gen.ValidateRuleBody
		if err := json.Unmarshal([]byte(rule), &typed); err != nil {
			t.Fatalf("decode rule into ValidateRuleBody: %v", err)
		}
		srv := newRecordingServer(t, http.StatusOK, "application/json", validFixture)
		srv.send(t, "ValidateAlertRule", func(c *gen.Client) (*http.Response, error) {
			return c.ValidateAlertRule(t.Context(), testOrgID, typed)
		})
		body := srv.only(t).Body
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.UseNumber()
		var sent struct {
			Conditions []struct {
				Value json.Number `json:"value"`
			} `json:"conditions"`
		}
		if err := dec.Decode(&sent); err != nil {
			t.Fatalf("decode typed request body: %v\nbody: %s", err, body)
		}
		if len(sent.Conditions) != 1 || sent.Conditions[0].Value != rounded {
			t.Errorf("typed request body = %s, want one condition whose value is %s, the float64 rounding of %s", body, rounded, big)
		}
	})
}
