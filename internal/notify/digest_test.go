// ABOUTME: Unit tests for digest runner helpers: severity expansion, time parsing, sent versions, email data.
// ABOUTME: Pure function tests — no DB or network required.
package notify

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/store"
)

func TestExpandSeverityThreshold(t *testing.T) {
	t.Parallel()
	cases := []struct {
		threshold string
		want      []string
	}{
		{"", nil},
		{"critical", []string{"critical"}},
		{"high", []string{"critical", "high"}},
		{"medium", []string{"critical", "high", "medium"}},
		{"low", []string{"critical", "high", "low", "medium"}},
		{"unknown", nil}, // unknown threshold returns nil (not in severityRank map)
	}
	for _, tc := range cases {
		t.Run(tc.threshold, func(t *testing.T) {
			got := expandSeverityThreshold(tc.threshold)
			if tc.want == nil {
				if got != nil {
					t.Errorf("expandSeverityThreshold(%q) = %v, want nil", tc.threshold, got)
				}
				return
			}
			if len(got) != len(tc.want) {
				t.Fatalf("expandSeverityThreshold(%q) = %v, want %v", tc.threshold, got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Errorf("expandSeverityThreshold(%q)[%d] = %q, want %q", tc.threshold, i, got[i], tc.want[i])
				}
			}
		})
	}
}

func TestParseTimeOfDay(t *testing.T) {
	t.Parallel()
	cases := []struct {
		input   string
		h, m, s int
		wantErr bool
	}{
		{"09:00", 9, 0, 0, false},
		{"14:30:15", 14, 30, 15, false},
		{"00:00:00", 0, 0, 0, false},
		{"23:59:59", 23, 59, 59, false},
		{"bad", 0, 0, 0, true},
		{"25:00", 0, 0, 0, true},
		{"24:00:00", 0, 0, 0, true},
		{"09:00:30.5", 0, 0, 0, true},
		{"09:00:30,5", 0, 0, 0, true},
	}
	for _, tc := range cases {
		t.Run(tc.input, func(t *testing.T) {
			h, m, s, err := parseTimeOfDay(tc.input)
			if tc.wantErr {
				if err == nil {
					t.Errorf("parseTimeOfDay(%q) = (%d,%d,%d,nil), want error", tc.input, h, m, s)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseTimeOfDay(%q) error: %v", tc.input, err)
			}
			if h != tc.h || m != tc.m || s != tc.s {
				t.Errorf("parseTimeOfDay(%q) = (%d,%d,%d), want (%d,%d,%d)", tc.input, h, m, s, tc.h, tc.m, tc.s)
			}
		})
	}
}

func TestIsPermanentDeliveryError(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"nil error", nil, false},
		{"transient 421", fmt.Errorf("421 service not available"), false},
		{"transient timeout", fmt.Errorf("connection timed out"), false},
		{"550 no such user", fmt.Errorf("550 No such user"), true},
		{"551 user not local", fmt.Errorf("551 User not local"), true},
		{"552 exceeded storage", fmt.Errorf("552 Exceeded storage allocation"), true},
		{"553 mailbox name", fmt.Errorf("553 Mailbox name not allowed"), true},
		{"554 transaction failed", fmt.Errorf("554 Transaction failed"), true},
		{"555 syntax error", fmt.Errorf("555 MAIL FROM/RCPT TO parameters not recognized"), true},
		{"550 embedded in message", fmt.Errorf("email send: 550 mailbox unavailable"), true},
		{"random error", fmt.Errorf("something went wrong"), false},
		{"permanent config error", &permanentDeliveryError{err: fmt.Errorf("parse email config")}, true},
		{"wrapped permanent", fmt.Errorf("outer: %w", &permanentDeliveryError{err: fmt.Errorf("no recipients")}), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := isPermanentDeliveryError(tc.err, "email")
			if got != tc.want {
				t.Errorf("isPermanentDeliveryError(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

func TestExpandSeverityThreshold_CaseSensitive(t *testing.T) {
	t.Parallel()
	// expandSeverityThreshold uses lowercase keys. Uppercase input returns nil.
	got := expandSeverityThreshold("CRITICAL")
	if got != nil {
		t.Errorf("expandSeverityThreshold(\"CRITICAL\") = %v, want nil (case-sensitive)", got)
	}
	got2 := expandSeverityThreshold("High")
	if got2 != nil {
		t.Errorf("expandSeverityThreshold(\"High\") = %v, want nil (case-sensitive)", got2)
	}
}

func TestSentInRescanWindow(t *testing.T) {
	t.Parallel()
	cursor := time.Date(2026, 11, 3, 9, 0, 0, 0, time.UTC)
	floor := cursor.Add(-digestRescanWindow)

	previous := []store.DigestSentCVE{
		{CVEID: "CVE-PREV-IN", DateModifiedCanonical: floor.Add(time.Microsecond)},
		{CVEID: "CVE-PREV-AT-FLOOR", DateModifiedCanonical: floor},
	}
	cves := []store.DigestCVEsRow{
		{CveID: "CVE-RUN-IN", DateModifiedCanonical: cursor.Add(-time.Second)},
		{CveID: "CVE-RUN-AFTER-CURSOR", DateModifiedCanonical: cursor.Add(time.Second)},
		{CveID: "CVE-RUN-OLD", DateModifiedCanonical: floor.Add(-time.Hour)},
	}

	got := sentInRescanWindow(previous, cves, cursor)

	// The next scan selects date_modified_canonical > floor, so only versions
	// strictly after the floor are kept.
	want := []store.DigestSentCVE{
		{CVEID: "CVE-PREV-IN", DateModifiedCanonical: floor.Add(time.Microsecond)},
		{CVEID: "CVE-RUN-IN", DateModifiedCanonical: cursor.Add(-time.Second)},
		{CVEID: "CVE-RUN-AFTER-CURSOR", DateModifiedCanonical: cursor.Add(time.Second)},
	}
	if len(got) != len(want) {
		t.Fatalf("sentInRescanWindow = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i].CVEID != want[i].CVEID || !got[i].DateModifiedCanonical.Equal(want[i].DateModifiedCanonical) {
			t.Errorf("sentInRescanWindow[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestSentInRescanWindow_NothingSent(t *testing.T) {
	t.Parallel()
	if got := sentInRescanWindow(nil, nil, time.Now()); len(got) != 0 {
		t.Errorf("sentInRescanWindow(nil, nil) = %+v, want empty", got)
	}
}

func TestDigestTemplateData(t *testing.T) {
	t.Parallel()
	snaps := func(n int) []cveSnapshot {
		out := make([]cveSnapshot, n)
		for i := range out {
			out[i] = cveSnapshot{CVEID: fmt.Sprintf("CVE-2025-%04d", i)}
		}
		return out
	}
	cases := []struct {
		name          string
		payload       digestPayload
		wantShown     int
		wantTruncated bool
	}{
		{"all shown", digestPayload{TotalCount: 3, CVEs: snaps(3)}, 3, false},
		{"exactly the email cap", digestPayload{TotalCount: 25, CVEs: snaps(25)}, 25, false},
		{"more than the email cap", digestPayload{TotalCount: 30, CVEs: snaps(30)}, 25, true},
		// The query cap cut the payload short: the total exceeds the CVEs carried.
		{"query cap reached", digestPayload{TotalCount: 501, CVEs: snaps(500)}, 25, true},
		{"empty", digestPayload{TotalCount: 0, CVEs: snaps(0)}, 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := digestTemplateData(tc.payload, "Report", "Org", "https://cvert.example.com")
			if len(got.CVEs) != tc.wantShown {
				t.Errorf("shown CVEs = %d, want %d", len(got.CVEs), tc.wantShown)
			}
			if got.TotalCount != tc.payload.TotalCount {
				t.Errorf("TotalCount = %d, want %d", got.TotalCount, tc.payload.TotalCount)
			}
			if got.Truncated != tc.wantTruncated {
				t.Errorf("Truncated = %v, want %v", got.Truncated, tc.wantTruncated)
			}
		})
	}
}

// TestDigestPayload_JSON pins the payload that webhook consumers read.
func TestDigestPayload_JSON(t *testing.T) {
	t.Parallel()
	severity, score := "HIGH", 8.1
	got, err := json.Marshal(digestPayload{
		Frequency:  DigestWeekly,
		Scope:      digestScopeWatchlists,
		TotalCount: 2,
		CVEs:       []cveSnapshot{{CVEID: "CVE-2026-0001", Severity: &severity, CVSSV3Score: &score, InCISAKEV: true}},
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	const want = `{"frequency":"weekly","scope":"watchlists","total_count":2,"cves":[` +
		`{"cve_id":"CVE-2026-0001","severity":"HIGH","cvss_v3_score":8.1,"exploit_available":false,"in_cisa_kev":true}]}`
	if string(got) != want {
		t.Errorf("payload = %s, want %s", got, want)
	}
}
