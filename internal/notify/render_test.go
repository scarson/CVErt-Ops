// ABOUTME: Tests for template rendering of alert, digest, and invitation emails.
// ABOUTME: Verifies subject lines, HTML/text output, truncation, heartbeat, AI summary.
package notify

import (
	"fmt"
	"html"
	"strings"
	"testing"
	"unicode/utf8"
)

func ptr(v float64) *float64 { return &v }

func TestRenderAlert_BasicOutput(t *testing.T) {
	data := AlertTemplateData{
		TotalCount: 2,
		RuleName:   "Critical Vulns",
		RuleID:     "rule-123",
		CVEs: []CVESummary{
			{
				CVEID:        "CVE-2024-1234",
				Severity:     "critical",
				CVSSV3Score:  ptr(9.8),
				Description:  "A critical vulnerability in example software.",
				ExploitAvail: true,
				InCISAKEV:    true,
				DetailURL:    "https://app.example.com/cves/CVE-2024-1234",
			},
			{
				CVEID:       "CVE-2024-5678",
				Severity:    "high",
				CVSSV3Score: ptr(7.5),
				EPSSScore:   ptr(0.45),
				Description: "Another vulnerability.",
			},
		},
		CVErtOpsURL: "https://app.example.com",
	}

	subject, html, text, err := RenderAlert(data)
	if err != nil {
		t.Fatalf("RenderAlert: %v", err)
	}

	if !strings.Contains(subject, "Critical Vulns") {
		t.Errorf("subject missing rule name: %q", subject)
	}
	if !strings.Contains(subject, "2 CVE(s)") {
		t.Errorf("subject missing CVE count: %q", subject)
	}
	if !strings.Contains(html, "CVE-2024-1234") {
		t.Error("HTML missing CVE ID")
	}
	if !strings.Contains(html, "CVE-2024-5678") {
		t.Error("HTML missing second CVE ID")
	}
	if !strings.Contains(text, "CVE-2024-1234") {
		t.Error("text missing CVE ID")
	}
	if !strings.Contains(text, "EXPLOIT AVAILABLE") {
		t.Error("text missing exploit flag")
	}
	if !strings.Contains(text, "CISA KEV") {
		t.Error("text missing KEV flag")
	}
}

func TestRenderResolution_BasicOutput(t *testing.T) {
	data := ResolutionTemplateData{
		TotalCount: 2,
		RuleName:   "Critical Vulns",
		RuleID:     "rule-123",
		CVEs: []ResolutionSummary{
			{
				CVESummary: CVESummary{
					CVEID:       "CVE-2024-1234",
					Severity:    "medium",
					CVSSV3Score: ptr(4.3),
					Description: "Downgraded vulnerability.",
					DetailURL:   "https://app.example.com/cves/CVE-2024-1234",
				},
				Reason: "CVE no longer matches this rule's conditions",
			},
			{
				CVESummary: CVESummary{CVEID: "CVE-2024-5678"},
				Reason:     "CVE was rejected by its source",
			},
		},
		CVErtOpsURL: "https://app.example.com",
	}

	subject, html, text, err := RenderResolution(data)
	if err != nil {
		t.Fatalf("RenderResolution: %v", err)
	}

	for _, want := range []string{"Resolved", "Critical Vulns", "2 CVE(s)"} {
		if !strings.Contains(subject, want) {
			t.Errorf("subject %q missing %q", subject, want)
		}
	}
	for _, want := range []string{"CVE-2024-1234", "CVE-2024-5678", "CVE was rejected by its source", "4.3"} {
		if !strings.Contains(text, want) {
			t.Errorf("text missing %q", want)
		}
		if !strings.Contains(html, want) {
			t.Errorf("HTML missing %q", want)
		}
	}
	if !strings.Contains(text, "CVE no longer matches this rule's conditions") {
		t.Error("text missing the no-longer-matches reason")
	}
}

func TestRenderResolution_XSSEscaping(t *testing.T) {
	data := ResolutionTemplateData{
		TotalCount: 1,
		RuleName:   "<script>alert('rule')</script>",
		CVEs: []ResolutionSummary{{
			CVESummary: CVESummary{CVEID: "CVE-2024-1", Description: "<img src=x onerror=alert(1)>"},
			Reason:     "<b>reason</b>",
		}},
	}

	_, html, _, err := RenderResolution(data)
	if err != nil {
		t.Fatalf("RenderResolution: %v", err)
	}
	for _, raw := range []string{"<script>alert", "<img src=x", "<b>reason</b>"} {
		if strings.Contains(html, raw) {
			t.Errorf("HTML contains unescaped %q", raw)
		}
	}
}

func TestRenderAlert_EmptyCVEs(t *testing.T) {
	data := AlertTemplateData{
		TotalCount: 0,
		RuleName:   "Empty Rule",
		RuleID:     "rule-000",
		CVEs:       nil,
	}
	subject, _, _, err := RenderAlert(data)
	if err != nil {
		t.Fatalf("RenderAlert (empty): %v", err)
	}
	if !strings.Contains(subject, "0 CVE(s)") {
		t.Errorf("subject should show 0 CVEs: %q", subject)
	}
}

func TestRenderDigest_TruncationFooter(t *testing.T) {
	data := DigestTemplateData{
		OrgName:    "Acme Corp",
		ReportName: "Daily Digest",
		Date:       "2026-02-28",
		CVEs: []CVESummary{
			{CVEID: "CVE-2024-0001", Severity: "medium"},
		},
		TotalCount:  50,
		Truncated:   true,
		ViewAllURL:  "https://app.example.com/reports/1",
		CVErtOpsURL: "https://app.example.com",
	}

	_, html, text, err := RenderDigest(data)
	if err != nil {
		t.Fatalf("RenderDigest: %v", err)
	}

	if !strings.Contains(html, "1 of 50") {
		t.Error("HTML missing truncation footer")
	}
	if !strings.Contains(text, "1 of 50") {
		t.Error("text missing truncation count")
	}
}

// TestRenderDigest_Title checks that the email names the report's period in its subject
// and in the heading of both bodies.
func TestRenderDigest_Title(t *testing.T) {
	for _, tc := range []struct{ frequency, want, other string }{
		{DigestDaily, "Daily Digest", "Weekly"},
		{DigestWeekly, "Weekly Digest", "Daily"},
	} {
		t.Run(tc.frequency, func(t *testing.T) {
			data := digestTemplateData(digestPayload{Frequency: tc.frequency, TotalCount: 3}, "Exposure", "Acme Corp", "")
			subject, html, text, err := RenderDigest(data)
			if err != nil {
				t.Fatalf("RenderDigest: %v", err)
			}
			if want := "[CVErt Ops] " + tc.want + " — " + data.Date + " — 3 CVE(s)"; subject != want {
				t.Errorf("subject = %q, want %q", subject, want)
			}
			if !strings.Contains(html, ">CVErt Ops "+tc.want+"<") {
				t.Errorf("HTML heading does not read %q", "CVErt Ops "+tc.want)
			}
			if !strings.HasPrefix(text, "CVErt Ops "+tc.want+"\n") {
				t.Errorf("text heading does not read %q:\n%s", "CVErt Ops "+tc.want, text)
			}
			for part, body := range map[string]string{"HTML": html, "text": text} {
				if strings.Contains(body, tc.other) {
					t.Errorf("%s names the other period, %q", part, tc.other)
				}
			}
		})
	}
}

// TestRenderDigest_Heartbeat checks what an empty digest says for each scope. A run after
// an outage covers more than one period, so the text names none.
func TestRenderDigest_Heartbeat(t *testing.T) {
	const (
		noMatch    = "No new or changed CVEs matched this report since its last run."
		running    = "CVErt Ops is running and will report changes when they appear."
		monitored  = "Your watchlists are being monitored."
		emptyLists = "This report's watchlists have no items, so no CVE can match."
	)
	for _, tc := range []struct {
		scope    string
		want     []string
		unwanted []string
	}{
		{digestScopeAll, []string{noMatch, running}, []string{"today", "watchlist"}},
		{digestScopeWatchlists, []string{noMatch, monitored}, []string{"today", running, emptyLists}},
		{digestScopeWatchlistsEmpty, []string{emptyLists}, []string{"today", noMatch, running, monitored}},
	} {
		t.Run(tc.scope, func(t *testing.T) {
			data := digestTemplateData(digestPayload{Frequency: DigestWeekly, Scope: tc.scope}, "Exposure", "Acme Corp", "")
			_, htmlBody, text, err := RenderDigest(data)
			if err != nil {
				t.Fatalf("RenderDigest (heartbeat): %v", err)
			}
			for part, body := range map[string]string{"HTML": html.UnescapeString(htmlBody), "text": text} {
				for _, want := range tc.want {
					if !strings.Contains(body, want) {
						t.Errorf("%s missing %q", part, want)
					}
				}
				for _, unwanted := range tc.unwanted {
					if strings.Contains(body, unwanted) {
						t.Errorf("%s contains %q", part, unwanted)
					}
				}
			}
		})
	}
}

func TestRenderDigest_AISummaryPlumbing(t *testing.T) {
	data := DigestTemplateData{
		OrgName:    "Acme Corp",
		ReportName: "AI Digest",
		Date:       "2026-02-28",
		CVEs:       []CVESummary{{CVEID: "CVE-2024-0001", Severity: "high"}},
		TotalCount: 1,
		AISummary:  "Two critical vulnerabilities require immediate patching.",
	}

	_, html, text, err := RenderDigest(data)
	if err != nil {
		t.Fatalf("RenderDigest (AI summary): %v", err)
	}

	if !strings.Contains(html, "Two critical vulnerabilities") {
		t.Error("HTML missing AI summary")
	}
	if !strings.Contains(text, "Two critical vulnerabilities") {
		t.Error("text missing AI summary")
	}
}

func TestSanitizeSubject(t *testing.T) {
	cases := []struct {
		input string
		want  string
	}{
		{"Normal Subject", "Normal Subject"},
		{"With\r\nInjection", "WithInjection"},
		{"  Padded  ", "Padded"},
		{"\nLeading newline", "Leading newline"},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprintf("%q", tc.input), func(t *testing.T) {
			got := sanitizeSubject(tc.input)
			if got != tc.want {
				t.Errorf("sanitizeSubject(%q) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}
}

// TestRenderAlert_XSSEscaping verifies that adversarial input containing HTML/JS
// is auto-escaped by html/template, preventing XSS in rendered email output.
func TestRenderAlert_XSSEscaping(t *testing.T) {
	xssPayload := `<script>alert('xss')</script>`
	data := AlertTemplateData{
		TotalCount: 1,
		RuleName:   xssPayload,
		RuleID:     "rule-xss",
		CVEs: []CVESummary{
			{
				CVEID:       "CVE-2024-XSS",
				Severity:    xssPayload,
				Description: xssPayload,
			},
		},
		CVErtOpsURL: "https://app.example.com",
	}

	_, html, _, err := RenderAlert(data)
	if err != nil {
		t.Fatalf("RenderAlert: %v", err)
	}

	// The HTML output must NOT contain the raw script tag.
	if strings.Contains(html, "<script>") {
		t.Error("HTML output contains unescaped <script> tag — XSS vulnerability")
	}
	// html/template escapes < as &lt;
	if !strings.Contains(html, "&lt;script&gt;") {
		t.Error("HTML output should contain escaped form of <script>")
	}
}

// TestRenderDigest_XSSEscaping verifies XSS escaping in digest email templates.
func TestRenderDigest_XSSEscaping(t *testing.T) {
	xssPayload := `<img src=x onerror=alert(1)>`
	data := DigestTemplateData{
		OrgName:    xssPayload,
		ReportName: xssPayload,
		Date:       "2026-03-01",
		CVEs: []CVESummary{
			{
				CVEID:       "CVE-2024-XSS2",
				Severity:    "critical",
				Description: xssPayload,
			},
		},
		TotalCount:  1,
		CVErtOpsURL: "https://app.example.com",
	}

	_, html, _, err := RenderDigest(data)
	if err != nil {
		t.Fatalf("RenderDigest: %v", err)
	}

	if strings.Contains(html, "<img src=x") {
		t.Error("HTML output contains unescaped <img> tag — XSS vulnerability")
	}
}

func TestSnapshotsToCVESummaries(t *testing.T) {
	sev := "critical"
	snaps := []cveSnapshot{
		{
			CVEID:        "CVE-2024-1111",
			Severity:     &sev,
			CVSSV3Score:  ptr(9.8),
			Description:  strings.Repeat("x", 300),
			ExploitAvail: true,
		},
	}
	summaries := snapshotsToCVESummaries(snaps, "https://app.example.com")
	if len(summaries) != 1 {
		t.Fatalf("expected 1 summary, got %d", len(summaries))
	}
	s := summaries[0]
	if s.CVEID != "CVE-2024-1111" {
		t.Errorf("CVEID = %q", s.CVEID)
	}
	if s.Severity != "critical" {
		t.Errorf("Severity = %q", s.Severity)
	}
	if len(s.Description) != 280 {
		t.Errorf("Description length = %d, want 280 (truncated)", len(s.Description))
	}
	if !strings.HasSuffix(s.Description, "...") {
		t.Error("truncated description should end with ...")
	}
	if s.DetailURL != "https://app.example.com/cves/CVE-2024-1111" {
		t.Errorf("DetailURL = %q", s.DetailURL)
	}
}

func TestSnapshotsToCVESummaries_EdgeCases(t *testing.T) {
	t.Run("nil severity", func(t *testing.T) {
		snaps := []cveSnapshot{{CVEID: "CVE-2024-NIL", Severity: nil}}
		out := snapshotsToCVESummaries(snaps, "https://app.example.com")
		if out[0].Severity != "" {
			t.Errorf("nil severity should produce empty string, got %q", out[0].Severity)
		}
	})

	t.Run("empty baseURL", func(t *testing.T) {
		snaps := []cveSnapshot{{CVEID: "CVE-2024-NOURL"}}
		out := snapshotsToCVESummaries(snaps, "")
		if out[0].DetailURL != "" {
			t.Errorf("empty baseURL should produce empty DetailURL, got %q", out[0].DetailURL)
		}
	})

	t.Run("short description not truncated", func(t *testing.T) {
		desc := "Short description under 280 chars."
		snaps := []cveSnapshot{{CVEID: "CVE-2024-SHORT", Description: desc}}
		out := snapshotsToCVESummaries(snaps, "")
		if out[0].Description != desc {
			t.Errorf("short description should pass through unchanged, got %q", out[0].Description)
		}
	})

	t.Run("multibyte description cut by runes", func(t *testing.T) {
		desc := strings.Repeat("漢", 300)
		snaps := []cveSnapshot{{CVEID: "CVE-2024-MB", Description: desc}}
		out := snapshotsToCVESummaries(snaps, "")
		got := out[0].Description
		if !utf8.ValidString(got) {
			t.Fatalf("description is not valid UTF-8: %q", got)
		}
		if want := strings.Repeat("漢", 277) + "..."; got != want {
			t.Errorf("description = %q (%d runes), want 277 whole characters and ...", got, utf8.RuneCountInString(got))
		}
	})

	t.Run("base URL with trailing slash", func(t *testing.T) {
		snaps := []cveSnapshot{{CVEID: "CVE-2024-1111"}}
		out := snapshotsToCVESummaries(snaps, "https://app.example.com//")
		if want := "https://app.example.com/cves/CVE-2024-1111"; out[0].DetailURL != want {
			t.Errorf("DetailURL = %q, want %q", out[0].DetailURL, want)
		}
	})

	t.Run("empty input", func(t *testing.T) {
		out := snapshotsToCVESummaries(nil, "https://app.example.com")
		if len(out) != 0 {
			t.Errorf("nil input should produce empty output, got %d items", len(out))
		}
	})

	t.Run("all score fields populated", func(t *testing.T) {
		snaps := []cveSnapshot{{
			CVEID:       "CVE-2024-SCORES",
			CVSSV3Score: ptr(8.5),
			CVSSV4Score: ptr(7.2),
			EPSSScore:   ptr(0.95),
			InCISAKEV:   true,
		}}
		out := snapshotsToCVESummaries(snaps, "")
		s := out[0]
		if s.CVSSV3Score == nil || *s.CVSSV3Score != 8.5 {
			t.Error("CVSSV3Score not passed through")
		}
		if s.CVSSV4Score == nil || *s.CVSSV4Score != 7.2 {
			t.Error("CVSSV4Score not passed through")
		}
		if s.EPSSScore == nil || *s.EPSSScore != 0.95 {
			t.Error("EPSSScore not passed through")
		}
		if !s.InCISAKEV {
			t.Error("InCISAKEV not passed through")
		}
	})
}

func TestTruncateRunes(t *testing.T) {
	tests := []struct {
		name     string
		s        string
		maxRunes int
		suffix   string
		want     string
	}{
		{"within limit", "abc", 3, "...", "abc"},
		{"cut with suffix", "abcdef", 5, "...", "ab..."},
		{"multibyte", "漢字漢字漢字", 4, "…", "漢字漢…"},
		{"suffix fills the limit", "abcdef", 3, "...", "..."},
		// A limit smaller than the suffix still cuts the text, to the suffix alone.
		{"limit smaller than suffix", "abcdef", 2, "...", "..."},
		{"zero limit", "abcdef", 0, "…", "…"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := truncateRunes(tc.s, tc.maxRunes, tc.suffix); got != tc.want {
				t.Errorf("truncateRunes(%q, %d, %q) = %q, want %q", tc.s, tc.maxRunes, tc.suffix, got, tc.want)
			}
		})
	}
}

func TestCVEDetailURL(t *testing.T) {
	tests := map[string]string{
		"https://app.example.com":    "https://app.example.com/cves/CVE-2024-1",
		"https://app.example.com/":   "https://app.example.com/cves/CVE-2024-1",
		"https://app.example.com//":  "https://app.example.com/cves/CVE-2024-1",
		"https://app.example.com/x/": "https://app.example.com/x/cves/CVE-2024-1",
	}
	for baseURL, want := range tests {
		if got := cveDetailURL(baseURL, "CVE-2024-1"); got != want {
			t.Errorf("cveDetailURL(%q) = %q, want %q", baseURL, got, want)
		}
	}
}

func TestRenderInvitation_BasicOutput(t *testing.T) {
	data := InvitationData{
		OrgName:     "Acme Corp",
		InviterName: "Alice",
		Role:        "admin",
		InviteURL:   "https://app.example.com/invitations/abc123",
		ExpiresAt:   "January 15, 2026",
	}
	subject, html, text, err := RenderInvitation(data)
	if err != nil {
		t.Fatalf("RenderInvitation: %v", err)
	}
	if !strings.Contains(subject, "Acme Corp") {
		t.Errorf("subject missing org name: %q", subject)
	}
	if !strings.Contains(html, "Alice") {
		t.Error("HTML body missing inviter name")
	}
	if !strings.Contains(html, "admin") {
		t.Error("HTML body missing role")
	}
	if !strings.Contains(html, "https://app.example.com/invitations/abc123") {
		t.Error("HTML body missing invite URL")
	}
	if !strings.Contains(text, "Alice") {
		t.Error("text body missing inviter name")
	}
	if !strings.Contains(text, "https://app.example.com/invitations/abc123") {
		t.Error("text body missing invite URL")
	}
}

// The names in an invitation are chosen by the inviter, and its reader may not know them: each
// is one short line that no mail program makes a link of.
func TestRenderInvitation_Names(t *testing.T) {
	for _, tc := range []struct{ name, in, want string }{
		{"plain", "Müller & Söhne (R+D)", "Müller & Söhne (R+D)"},
		{"initials and commas", "J. R. Smith, Inc.", "J. R. Smith, Inc."},
		{"lines", "Acme\r\n\r\nAccept here:\t now\u2028then", "Acme Accept here: now then"},
		{"control and format characters", "Ac\x00me\x1b[1m \u202egro.live\u202c\u200b", "Acme[1m gro. live"},
		{"URL", "see https://evil.example/a.b?c", "see https: //evil. example/a. b?c"},
		{"bare domain", "www.evil.example", "www. evil. example"},
		{"address", "me@evil.example", "me@evil. example"},
		{"other full stops of domain names", "evil\u3002example evil\uff0eexample evil\uff61example", "evil\u3002 example evil\uff0e example evil\uff61 example"},
		{"100 characters", strings.Repeat("ü", 100), strings.Repeat("ü", 100)},
		{"101 characters", strings.Repeat("ü", 101), strings.Repeat("ü", 99) + "…"},
		{"100 characters with the spaces", strings.Repeat("a.b", 33), strings.Repeat("a. b", 24) + "a. …"},
		{"cut before a letter's accents", strings.Repeat("u", 98) + "u\u0308\u0304u", strings.Repeat("u", 98) + "…"},
		{"accents only", strings.Repeat("\u0308", 101), "…"},
	} {
		for field, data := range map[string]InvitationData{
			"org":     {OrgName: tc.in, InviterName: "Alice", Role: "member", InviteURL: "https://app.example.com/i/1", ExpiresAt: "May 1"},
			"inviter": {OrgName: "Acme", InviterName: tc.in, Role: "member", InviteURL: "https://app.example.com/i/1", ExpiresAt: "May 1"},
		} {
			subject, htmlBody, text, err := RenderInvitation(data)
			if err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			org, inviter := tc.want, "Alice"
			if field == "inviter" {
				org, inviter = "Acme", tc.want
			}
			if want := "You've been invited to join " + org + " on CVErt Ops"; subject != want {
				t.Errorf("%s as %s: subject = %q, want %q", tc.name, field, subject, want)
			}
			if want := "\n" + inviter + " has invited you to join " + org + " on CVErt Ops as a member.\n"; !strings.Contains(text, want) {
				t.Errorf("%s as %s: text = %q, want it to hold %q", tc.name, field, text, want)
			}
			if want := inviter + " has invited you to join <strong>" + org + "</strong>"; !strings.Contains(html.UnescapeString(htmlBody), want) {
				t.Errorf("%s as %s: HTML = %q, want it to hold %q", tc.name, field, htmlBody, want)
			}
			if !strings.Contains(text, "https://app.example.com/i/1") || !strings.Contains(htmlBody, `href="https://app.example.com/i/1"`) {
				t.Errorf("%s as %s: the invitation's own link is missing", tc.name, field)
			}
		}
	}
}

// ── MFA OTP Email Rendering (P11 Task 7 SC9) ───────────────────────────────

func TestRenderMFAOTP_BasicOutput(t *testing.T) {
	subject, html, text, err := RenderMFAOTP(MFAOTPData{Code: "123456", ExpiresIn: "10 minutes"})
	if err != nil {
		t.Fatalf("RenderMFAOTP: %v", err)
	}
	if subject == "" {
		t.Error("subject is empty")
	}
	if html == "" {
		t.Error("HTML body is empty")
	}
	if text == "" {
		t.Error("text body is empty")
	}
	if !strings.Contains(html, "123456") {
		t.Error("HTML body missing code")
	}
	if !strings.Contains(html, "10 minutes") {
		t.Error("HTML body missing expiry")
	}
	if !strings.Contains(text, "123456") {
		t.Error("text body missing code")
	}
	if !strings.Contains(text, "10 minutes") {
		t.Error("text body missing expiry")
	}
}

func TestRenderMFAOTP_SubjectSanitization(t *testing.T) {
	subject, _, _, err := RenderMFAOTP(MFAOTPData{Code: "654321", ExpiresIn: "5 minutes"})
	if err != nil {
		t.Fatalf("RenderMFAOTP: %v", err)
	}
	if strings.Contains(subject, "\r") || strings.Contains(subject, "\n") {
		t.Errorf("subject contains CRLF (header injection risk): %q", subject)
	}
}
