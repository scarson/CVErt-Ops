// ABOUTME: Tests for shared feed utility functions.
// ABOUTME: Covers HTTP helpers, string/time parsing, temp file downloads, and canonical ID resolution.
package feed

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// ── ParseTime ─────────────────────────────────────────────────────────────────

func TestParseTimeRFC3339Nano(t *testing.T) {
	t.Parallel()

	got := ParseTime("2024-03-15T10:30:00.123456789Z")
	want := time.Date(2024, 3, 15, 10, 30, 0, 123456789, time.UTC)
	if !got.Equal(want) {
		t.Errorf("ParseTime(RFC3339Nano) = %v, want %v", got, want)
	}
}

func TestParseTimeRFC3339(t *testing.T) {
	t.Parallel()

	got := ParseTime("2024-03-15T10:30:00Z")
	want := time.Date(2024, 3, 15, 10, 30, 0, 0, time.UTC)
	if !got.Equal(want) {
		t.Errorf("ParseTime(RFC3339) = %v, want %v", got, want)
	}
}

func TestParseTimeNoTimezone(t *testing.T) {
	t.Parallel()

	// Feeds sometimes omit the timezone suffix; we must still parse it.
	got := ParseTime("2024-03-15T10:30:00")
	if got.IsZero() {
		t.Fatal("ParseTime(no-tz) returned zero time")
	}
	if got.Year() != 2024 || got.Month() != 3 || got.Day() != 15 {
		t.Errorf("ParseTime(no-tz) = %v: wrong date", got)
	}
}

func TestParseTimeDateOnly(t *testing.T) {
	t.Parallel()

	got := ParseTime("2024-03-15")
	if got.IsZero() {
		t.Fatal("ParseTime(date-only) returned zero time")
	}
	if got.Year() != 2024 || got.Month() != 3 || got.Day() != 15 {
		t.Errorf("ParseTime(date-only) = %v: wrong date", got)
	}
}

func TestParseTimeInvalidReturnsZero(t *testing.T) {
	t.Parallel()

	got := ParseTime("not-a-date")
	if !got.IsZero() {
		t.Errorf("ParseTime(invalid) = %v, want zero", got)
	}
}

// JSON holds a year from 0 to 9999 only, so a time that UTC moves outside that range
// could not be stored with its record.
func TestParseTimeOutsideTheYearsJSONHoldsReturnsZero(t *testing.T) {
	t.Parallel()

	for _, s := range []string{"9999-12-31T23:59:59-05:00", "0000-01-01T00:00:00+01:00"} {
		if got := ParseTime(s); !got.IsZero() {
			t.Errorf("ParseTime(%q) = %v, want zero", s, got)
		}
	}
	for _, s := range []string{"9999-12-31T23:59:59Z", "0000-01-01T00:00:00Z"} {
		got := ParseTime(s)
		if got.IsZero() {
			t.Errorf("ParseTime(%q) = zero, want the time", s)
		}
		if _, err := json.Marshal(got); err != nil {
			t.Errorf("ParseTime(%q) does not marshal: %v", s, err)
		}
	}
}

func TestParseTimeEmptyReturnsZero(t *testing.T) {
	t.Parallel()

	got := ParseTime("")
	if !got.IsZero() {
		t.Errorf("ParseTime(\"\") = %v, want zero", got)
	}
}

func TestParseTimeReturnsUTC(t *testing.T) {
	t.Parallel()

	got := ParseTime("2024-03-15T10:30:00Z")
	if got.Location() != time.UTC {
		t.Errorf("ParseTime returned location %v, want UTC", got.Location())
	}
}

// ── ParseTimePtr ──────────────────────────────────────────────────────────────

func TestParseTimePtrNilOnEmpty(t *testing.T) {
	t.Parallel()

	if got := ParseTimePtr(""); got != nil {
		t.Errorf("ParseTimePtr(\"\") = %v, want nil", got)
	}
}

func TestParseTimePtrNilOnInvalid(t *testing.T) {
	t.Parallel()

	if got := ParseTimePtr("not-a-date"); got != nil {
		t.Errorf("ParseTimePtr(invalid) = %v, want nil", got)
	}
}

func TestParseTimePtrNonNilOnValid(t *testing.T) {
	t.Parallel()

	got := ParseTimePtr("2024-03-15T10:30:00Z")
	if got == nil {
		t.Fatal("ParseTimePtr(valid) = nil, want non-nil")
	}
	if got.Year() != 2024 {
		t.Errorf("ParseTimePtr year = %d, want 2024", got.Year())
	}
}

// ── StripNullBytes ────────────────────────────────────────────────────────────

func TestStripNullBytesRemovesNulls(t *testing.T) {
	t.Parallel()

	input := "hello\x00world\x00"
	got := StripNullBytes(input)
	want := "helloworld"
	if got != want {
		t.Errorf("StripNullBytes(%q) = %q, want %q", input, got, want)
	}
}

func TestStripNullBytesNoOpOnCleanString(t *testing.T) {
	t.Parallel()

	input := "no null bytes here"
	if got := StripNullBytes(input); got != input {
		t.Errorf("StripNullBytes(%q) = %q, want unchanged", input, got)
	}
}

func TestStripNullBytesJSONRemovesNulls(t *testing.T) {
	t.Parallel()

	input := []byte(`{"k":"v` + "\x00" + `alue"}`)
	got := StripNullBytesJSON(input)
	for _, b := range got {
		if b == 0 {
			t.Errorf("StripNullBytesJSON left a null byte in output")
		}
	}
}

func TestStorableJSON(t *testing.T) {
	t.Parallel()
	// Escapes are built from runes so this file holds no backslash literals.
	bs := string(rune(0x5c))
	esc := func(hex string) string { return bs + "u" + hex }
	replaced := string(utf8.RuneError)

	cases := []struct {
		name, in, want string
	}{
		{
			name: "escaped NUL removed from values, keys and nested arrays",
			in:   `{"x_note":"bad` + esc("0000") + `value","x_nested":{"k` + esc("0000") + `ey":["a` + esc("0000") + `"]}}`,
			want: `{"x_nested":{"key":["a"]},"x_note":"badvalue"}`,
		},
		{
			name: "escaped backslash before u0000 is text and stays",
			in:   `{"x":"keep ` + bs + bs + `u0000 as text"}`,
			want: `{"x":"keep ` + bs + bs + `u0000 as text"}`,
		},
		{
			name: "invalid UTF-8 becomes U+FFFD",
			in:   `{"x":"a` + string([]byte{0xff, 0xfe}) + `b"}`,
			want: `{"x":"a` + replaced + replaced + `b"}`,
		},
		{
			name: "unpaired surrogate becomes U+FFFD",
			in:   `{"x":"a` + esc("d800") + `b"}`,
			want: `{"x":"a` + replaced + `b"}`,
		},
		{
			name: "numbers keep their text",
			in:   `{"n":1.50,"big":12345678901234567890}`,
			want: `{"big":12345678901234567890,"n":1.50}`,
		},
		{
			name: "HTML characters are not escaped",
			in:   `{"u":"a<b>&c"}`,
			want: `{"u":"a<b>&c"}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := StorableJSON(json.RawMessage(tc.in))
			if string(got) != tc.want {
				t.Errorf("StorableJSON(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestStorableJSONKeyCollisionKeepsFirstKeyInSortedOrder(t *testing.T) {
	t.Parallel()
	esc := string(rune(0x5c)) + "u0000"
	// "a" sorts before "a" + U+0000, so its value wins whatever the input order.
	for _, in := range []string{
		`{"a":1,"a` + esc + `":2}`,
		`{"a` + esc + `":2,"a":1}`,
	} {
		for range 20 {
			if got := string(StorableJSON(json.RawMessage(in))); got != `{"a":1}` {
				t.Fatalf("StorableJSON(%q) = %q, want %q", in, got, `{"a":1}`)
			}
		}
	}
}

func TestStorableJSONReturnsNilForUnstorableNumbers(t *testing.T) {
	t.Parallel()
	for _, n := range []string{
		"1e131072",
		"1" + strings.Repeat("0", 131072),
		"1e-16384",
		"1.0e-16383",
		"1e99999999999999999999",
		"1e-99999999999999999999",
		"0.01e131074",
		"0e-16384",
		"0e1073741824",
		"0e-1073741823",
	} {
		in := `{"a":[1,{"n":` + n + `}]}`
		if got := StorableJSON(json.RawMessage(in)); got != nil {
			t.Errorf("StorableJSON(%.40q...) = %.40q..., want nil", in, got)
		}
	}
	for _, n := range []string{"1e131071", "9" + strings.Repeat("9", 131071), "1e-16383", "0", "-0.0e5", "-1.5E+3", "0.000e-16380", "0.01e131073", "0e131073", "0e1073741823"} {
		in := `{"n":` + n + `}`
		if got := StorableJSON(json.RawMessage(in)); string(got) != in {
			t.Errorf("StorableJSON(%.40q...) = %.40q..., want it unchanged", in, got)
		}
	}
}

func TestStorableJSONReturnsNilForNonJSON(t *testing.T) {
	t.Parallel()
	for _, in := range []json.RawMessage{
		nil, json.RawMessage(``), json.RawMessage(`{"x":`),
		json.RawMessage(`{"x":1} trailing`), json.RawMessage(`{"x":1} {"y":2}`),
	} {
		if got := StorableJSON(in); got != nil {
			t.Errorf("StorableJSON(%q) = %q, want nil", in, got)
		}
	}
}

// ── IsCVEID ───────────────────────────────────────────────────────────────────

func TestIsCVEID(t *testing.T) {
	t.Parallel()

	tests := []struct {
		id   string
		want bool
	}{
		{"CVE-1999-0001", true},
		{"CVE-2024-1234567", true},
		{"", false},
		{"cve-2024-1234", false},
		{"CVE-24-1234", false},
		{"CVE-2024-", false},
		{"CVE-2024-" + strings.Repeat("9", 19), true},
		{"CVE-2024-" + strings.Repeat("9", 20), false},
		{"CVE-2024-1234\n", false},
		{"CVE-2024-\xff", false},
		{"GHSA-1234-5678-9012", false},
	}

	for _, tc := range tests {
		if got := IsCVEID(tc.id); got != tc.want {
			t.Errorf("IsCVEID(%q) = %v, want %v", tc.id, got, tc.want)
		}
	}
}

// ── ResolveCanonicalID ────────────────────────────────────────────────────────

func TestResolveCanonicalIDReturnsAlias(t *testing.T) {
	t.Parallel()

	// GHSA record with a CVE alias — CVE ID should be returned.
	got := ResolveCanonicalID("GHSA-1234-5678-9012", []string{"CVE-2024-12345"})
	if got != "CVE-2024-12345" {
		t.Errorf("ResolveCanonicalID = %q, want %q", got, "CVE-2024-12345")
	}
}

func TestResolveCanonicalIDNoAlias(t *testing.T) {
	t.Parallel()

	// No CVE alias: native ID is returned unchanged.
	got := ResolveCanonicalID("GHSA-1234-5678-9012", []string{"PYSEC-2024-123"})
	if got != "GHSA-1234-5678-9012" {
		t.Errorf("ResolveCanonicalID = %q, want %q", got, "GHSA-1234-5678-9012")
	}
}

// An alias with more digits than a CVE ID can have is not one. Taking it would lose the
// record, whose other IDs are good.
func TestResolveCanonicalIDPassesOverLongAlias(t *testing.T) {
	t.Parallel()

	long := "CVE-2024-" + strings.Repeat("0", 4096)
	if got := ResolveCanonicalID("GHSA-1234-5678-9012", []string{long, "CVE-2024-12345"}); got != "CVE-2024-12345" {
		t.Errorf("ResolveCanonicalID with a good alias too = %.40q, want CVE-2024-12345", got)
	}
	if got := ResolveCanonicalID("GHSA-1234-5678-9012", []string{long}); got != "GHSA-1234-5678-9012" {
		t.Errorf("ResolveCanonicalID with the long alias alone = %.40q, want the native ID", got)
	}
}

func TestResolveCanonicalIDEmptyAliases(t *testing.T) {
	t.Parallel()

	got := ResolveCanonicalID("GHSA-1234-5678-9012", nil)
	if got != "GHSA-1234-5678-9012" {
		t.Errorf("ResolveCanonicalID(nil aliases) = %q, want native ID", got)
	}
}

func TestResolveCanonicalIDFirstCVEAlias(t *testing.T) {
	t.Parallel()

	// Multiple aliases; the first CVE match should be returned.
	got := ResolveCanonicalID("GHSA-xxxx", []string{"PYSEC-1", "CVE-2024-00001", "CVE-2024-00002"})
	if got != "CVE-2024-00001" {
		t.Errorf("ResolveCanonicalID = %q, want first CVE alias", got)
	}
}

func TestResolveCanonicalIDNativeIsAlreadyCVE(t *testing.T) {
	t.Parallel()

	// When the native ID is itself a CVE ID, still check aliases for the
	// canonical form — but if none found, return nativeID.
	got := ResolveCanonicalID("CVE-2024-99999", []string{"GHSA-xxxx"})
	if got != "CVE-2024-99999" {
		t.Errorf("ResolveCanonicalID = %q, want native CVE ID", got)
	}
}

func TestResolveCanonicalIDMalformedCVEAlias(t *testing.T) {
	t.Parallel()

	// Malformed CVE IDs should not match the cveIDPattern regex.
	// "CVE-abc" has no year digits; "CVE-2024" has no sequence number.
	tests := []struct {
		name    string
		aliases []string
	}{
		{"no digits in year", []string{"CVE-abc-1234"}},
		{"missing sequence", []string{"CVE-2024"}},
		{"extra prefix", []string{"XCVE-2024-12345"}},
		{"lowercase cve prefix", []string{"cve-2024-12345"}},
		{"spaces in alias", []string{"CVE -2024-12345"}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := ResolveCanonicalID("GHSA-xxxx", tc.aliases)
			if got != "GHSA-xxxx" {
				t.Errorf("ResolveCanonicalID(%v) = %q, want native ID (malformed CVE should not match)", tc.aliases, got)
			}
		})
	}
}

func TestResolveCanonicalIDWhitespaceAlias(t *testing.T) {
	t.Parallel()

	// Aliases with leading/trailing whitespace should not match the strict
	// CVE ID regex pattern (no trimming is performed).
	got := ResolveCanonicalID("GHSA-xxxx", []string{" CVE-2024-12345 "})
	if got != "GHSA-xxxx" {
		t.Errorf("ResolveCanonicalID = %q, want native ID (whitespace-padded CVE should not match regex)", got)
	}

	// But a clean CVE alias after a whitespace-padded one should match.
	got = ResolveCanonicalID("GHSA-xxxx", []string{" CVE-2024-11111 ", "CVE-2024-22222"})
	if got != "CVE-2024-22222" {
		t.Errorf("ResolveCanonicalID = %q, want %q (first clean CVE alias)", got, "CVE-2024-22222")
	}
}

// ── CanonicalPatch VendorEnrichment ──────────────────────────────────────────

// ── CloneStrings ──────────────────────────────────────────────────────────────

func TestCloneStrings_NilReturnsNil(t *testing.T) {
	t.Parallel()

	result := CloneStrings(nil)
	if result != nil {
		t.Errorf("CloneStrings(nil) = %v, want nil", result)
	}
}

func TestCloneStrings_EmptyReturnsEmpty(t *testing.T) {
	t.Parallel()

	result := CloneStrings([]string{})
	if result == nil {
		t.Fatal("CloneStrings([]string{}) = nil, want non-nil empty slice")
	}
	if len(result) != 0 {
		t.Errorf("len(CloneStrings([]string{})) = %d, want 0", len(result))
	}
}

func TestCloneStrings_IndependentCopy(t *testing.T) {
	t.Parallel()

	input := []string{"alpha", "beta", "gamma"}
	result := CloneStrings(input)

	if len(result) != 3 {
		t.Fatalf("len = %d, want 3", len(result))
	}
	for i, want := range []string{"alpha", "beta", "gamma"} {
		if result[i] != want {
			t.Errorf("result[%d] = %q, want %q", i, result[i], want)
		}
	}

	// Verify it's a true copy: mutating input doesn't affect result.
	input[0] = "mutated"
	if result[0] == "mutated" {
		t.Error("CloneStrings did not create independent copy; mutating input affected result")
	}
}

// ── DownloadToTemp ────────────────────────────────────────────────────────────

func TestDownloadToTemp_Success(t *testing.T) {
	t.Parallel()

	payload := "hello from test server"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, payload)
	}))
	defer srv.Close()

	f, err := DownloadToTemp(t.Context(), srv.Client(), srv.URL, "cvert-test-*.dat", MaxDownloadSize) //nolint:gosec // G704: test URL
	if err != nil {
		t.Fatalf("DownloadToTemp error: %v", err)
	}
	defer f.Close() //nolint:errcheck

	// File should be seeked to start — read should give us the full payload.
	got, err := io.ReadAll(f)
	if err != nil {
		t.Fatalf("read downloaded file: %v", err)
	}
	if string(got) != payload {
		t.Errorf("file content = %q, want %q", got, payload)
	}
}

// TestDownloadToTemp_LeavesNoFileBehind covers a process that is killed while it holds a
// download: nothing runs after the kill, so the file must have no directory entry while
// it is still in use.
func TestDownloadToTemp_LeavesNoFileBehind(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not remove an open file")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "payload")
	}))
	defer srv.Close()

	f, err := DownloadToTemp(t.Context(), srv.Client(), srv.URL, "cvert-test-*.dat", MaxDownloadSize) //nolint:gosec // G704: test URL
	if err != nil {
		t.Fatalf("DownloadToTemp error: %v", err)
	}
	if _, err := os.Stat(f.Name()); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("open download has a directory entry: Stat error = %v", err)
	}
	if err := f.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
}

// TestTempFile_CloseRemovesFileStillOnDisk covers a system that does not remove an open
// file: Close must remove it.
func TestTempFile_CloseRemovesFileStillOnDisk(t *testing.T) {
	t.Parallel()
	file, err := os.Create(filepath.Join(t.TempDir(), "download.zip")) //nolint:gosec // G304: test temp dir
	if err != nil {
		t.Fatal(err)
	}
	f := &TempFile{File: file, onDisk: true}
	if err := f.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := os.Stat(f.Name()); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("file still on disk after Close: Stat error = %v", err)
	}
}

func TestDownloadToTemp_SizeLimit(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write(make([]byte, 2048)) //nolint:errcheck,gosec // G104: test helper
	}))
	defer srv.Close()

	f, err := DownloadToTemp(t.Context(), srv.Client(), srv.URL, "cvert-test-*.dat", 1024) //nolint:gosec // G704: test URL
	if err == nil {
		_ = f.Close()
		t.Fatal("expected error for oversized response")
	}
	if !strings.Contains(err.Error(), "exceeds") {
		t.Errorf("expected 'exceeds' in error, got: %v", err)
	}
}

func TestDownloadToTemp_HTTPError(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	f, err := DownloadToTemp(t.Context(), srv.Client(), srv.URL, "cvert-test-*.dat", MaxDownloadSize) //nolint:gosec // G704: test URL
	if err == nil {
		_ = f.Close()
		t.Fatal("expected error for HTTP 500, got nil")
	}
	if f != nil {
		t.Error("expected nil file on error")
	}
}

// ── UserAgentTransport ────────────────────────────────────────────────────────

func TestUserAgentTransport_SetsUA(t *testing.T) {
	t.Parallel()

	var gotUA string
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
	}))
	defer srv.Close()

	client := &http.Client{
		Transport: &UserAgentTransport{
			Base:      srv.Client().Transport,
			UserAgent: "TestAgent/1.0",
		},
	}

	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil) //nolint:gosec // G704: test URL
	resp, err := client.Do(req)                                                     //nolint:gosec // G704: httptest URL
	if err != nil {
		t.Fatalf("request error: %v", err)
	}
	resp.Body.Close() //nolint:errcheck,gosec // G104: test cleanup

	if gotUA != "TestAgent/1.0" {
		t.Errorf("User-Agent = %q, want %q", gotUA, "TestAgent/1.0")
	}
}

func TestUserAgentTransport_DoesNotOverride(t *testing.T) {
	t.Parallel()

	var gotUA string
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
	}))
	defer srv.Close()

	client := &http.Client{
		Transport: &UserAgentTransport{
			Base:      srv.Client().Transport,
			UserAgent: "TestAgent/1.0",
		},
	}

	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil) //nolint:gosec // G704: test URL
	req.Header.Set("User-Agent", "CustomAgent/2.0")
	resp, err := client.Do(req) //nolint:gosec // G704: httptest URL
	if err != nil {
		t.Fatalf("request error: %v", err)
	}
	resp.Body.Close() //nolint:errcheck,gosec // G104: test cleanup

	if gotUA != "CustomAgent/2.0" {
		t.Errorf("User-Agent = %q, want %q (should not be overridden)", gotUA, "CustomAgent/2.0")
	}
}

// ── WrapClientWithUA ──────────────────────────────────────────────────────────

func TestWrapClientWithUA_OriginalUnmutated(t *testing.T) {
	t.Parallel()

	original := &http.Client{Timeout: 30 * time.Second}
	wrapped := WrapClientWithUA(original)

	if wrapped == original {
		t.Error("WrapClientWithUA returned same pointer, want shallow copy")
	}
	if original.Transport != nil {
		t.Error("original client Transport was mutated")
	}
}

func TestWrapClientWithUA_SetsUA(t *testing.T) {
	t.Parallel()

	var gotUA string
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
	}))
	defer srv.Close()

	client := WrapClientWithUA(srv.Client())

	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil) //nolint:gosec // G704: test URL
	resp, err := client.Do(req)                                                     //nolint:gosec // G704: httptest URL
	if err != nil {
		t.Fatalf("request error: %v", err)
	}
	resp.Body.Close() //nolint:errcheck,gosec // G104: test cleanup

	if gotUA != DefaultUserAgent {
		t.Errorf("User-Agent = %q, want %q", gotUA, DefaultUserAgent)
	}
}

// The feed User-Agent names the project and a contact URL in the form
// self-identifying crawlers use, because some vendor edges (www.cisco.com)
// refuse agents without one. It carries no personal email address.
func TestDefaultUserAgentIdentifiesProject(t *testing.T) {
	t.Parallel()

	const want = "CVErt-Ops/1.0 (+https://github.com/scarson/CVErt-Ops)"
	if DefaultUserAgent != want {
		t.Errorf("DefaultUserAgent = %q, want %q", DefaultUserAgent, want)
	}
	if strings.Contains(DefaultUserAgent, "@") {
		t.Errorf("DefaultUserAgent %q contains an email address", DefaultUserAgent)
	}
}

func TestWrapClientWithUA_Idempotent(t *testing.T) {
	t.Parallel()

	client := &http.Client{}
	wrapped1 := WrapClientWithUA(client)
	wrapped2 := WrapClientWithUA(wrapped1)

	// Double-wrapping should not nest transports.
	_, ok := wrapped2.Transport.(*UserAgentTransport)
	if !ok {
		t.Fatal("expected UserAgentTransport after double wrap")
	}
	inner := wrapped2.Transport.(*UserAgentTransport).Base
	if _, nested := inner.(*UserAgentTransport); nested {
		t.Error("double-wrapping nested UserAgentTransport — should be idempotent")
	}
}

// http.RoundTripper's contract forbids modifying the caller's request, so the
// agent goes on a copy: the server sees it and the caller's headers stay empty.
func TestUserAgentTransport_LeavesCallersRequestUnchanged(t *testing.T) {
	t.Parallel()

	var gotUA string
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
	}))
	defer srv.Close()

	client := &http.Client{
		Transport: &UserAgentTransport{
			Base:      srv.Client().Transport,
			UserAgent: "TestAgent/1.0",
		},
	}

	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil) //nolint:gosec // G704: test URL
	resp, err := client.Do(req)                                                     //nolint:gosec // G704: httptest URL
	if err != nil {
		t.Fatalf("request error: %v", err)
	}
	resp.Body.Close() //nolint:errcheck,gosec // G104: test cleanup

	if gotUA != "TestAgent/1.0" {
		t.Errorf("server saw User-Agent = %q, want %q", gotUA, "TestAgent/1.0")
	}
	if got := req.Header.Get("User-Agent"); got != "" {
		t.Errorf("caller's request User-Agent = %q after Do, want it unchanged (empty)", got)
	}
	if len(req.Header) != 0 {
		t.Errorf("caller's request headers = %v after Do, want none", req.Header)
	}
}

// capturingTransport records the request it is given, closes its body as a
// RoundTripper must, and answers 200 with no body.
type capturingTransport struct{ got *http.Request }

func (c *capturingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	c.got = r
	if r.Body != nil {
		r.Body.Close() //nolint:errcheck,gosec // G104: test transport
	}
	return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Request: r}, nil
}

// A caller may fill in declared trailer values while the body is being read,
// so the request handed on must share the caller's Trailer map, not a copy.
func TestUserAgentTransport_KeepsCallersTrailerMap(t *testing.T) {
	t.Parallel()

	base := &capturingTransport{}
	ut := &UserAgentTransport{Base: base, UserAgent: "TestAgent/1.0"}

	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://feed.invalid/upload", strings.NewReader("payload"))
	req.Trailer = http.Header{"X-Checksum": nil}
	req.ContentLength = -1 // a trailer needs a chunked body, whose length is unknown
	resp, err := ut.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip error: %v", err)
	}
	resp.Body.Close() //nolint:errcheck,gosec // G104: test cleanup

	if base.got == nil {
		t.Fatal("base transport was not called")
	}
	if got := base.got.Header.Get("User-Agent"); got != "TestAgent/1.0" {
		t.Errorf("forwarded User-Agent = %q, want %q", got, "TestAgent/1.0")
	}
	if got := req.Header.Get("User-Agent"); got != "" {
		t.Errorf("caller's request User-Agent = %q, want it unchanged (empty)", got)
	}
	req.Trailer.Set("X-Checksum", "abc")
	if got := base.got.Trailer.Get("X-Checksum"); got != "abc" {
		t.Errorf("forwarded trailer X-Checksum = %q after the caller set it, want %q: the forwarded request must share the caller's Trailer map", got, "abc")
	}
}

// ── DrainAndClose ─────────────────────────────────────────────────────────────

func TestDrainAndClose_DrainsAndCloses(t *testing.T) {
	t.Parallel()

	body := &trackingReadCloser{data: []byte("remaining data")}
	DrainAndClose(body)

	if !body.closed {
		t.Error("DrainAndClose did not close the body")
	}
	if !body.drained {
		t.Error("DrainAndClose did not drain the body")
	}
}

func TestDrainAndClose_NilSafe(t *testing.T) {
	t.Parallel()

	// Should not panic on nil.
	DrainAndClose(nil)
}

// trackingReadCloser records whether it was read from and closed.
type trackingReadCloser struct {
	data    []byte
	offset  int
	drained bool
	closed  bool
}

func (r *trackingReadCloser) Read(p []byte) (int, error) {
	if r.offset >= len(r.data) {
		r.drained = true
		return 0, io.EOF
	}
	n := copy(p, r.data[r.offset:])
	r.offset += n
	if r.offset >= len(r.data) {
		r.drained = true
	}
	return n, nil
}

func (r *trackingReadCloser) Close() error {
	r.closed = true
	return nil
}

func TestCanonicalPatch_VendorEnrichmentRoundTrip(t *testing.T) {
	t.Parallel()

	t.Run("nil vendor enrichment omitted from JSON", func(t *testing.T) {
		t.Parallel()
		p := CanonicalPatch{CVEID: "CVE-2025-0001"}
		data, err := json.Marshal(p)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		if strings.Contains(string(data), "vendor_enrichment") {
			t.Errorf("nil VendorEnrichment should be omitted, got %s", data)
		}
	})

	t.Run("populated vendor enrichment round-trips", func(t *testing.T) {
		t.Parallel()
		sev := "Critical"
		p := CanonicalPatch{
			CVEID: "CVE-2025-0002",
			VendorEnrichment: &VendorEnrichment{
				VendorSeverity: &sev,
				Data:           json.RawMessage(`{"kb":"KB12345"}`),
			},
		}
		data, err := json.Marshal(p)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		var decoded CanonicalPatch
		if err := json.Unmarshal(data, &decoded); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if decoded.VendorEnrichment == nil {
			t.Fatal("VendorEnrichment should not be nil after round-trip")
		}
		if decoded.VendorEnrichment.VendorSeverity == nil || *decoded.VendorEnrichment.VendorSeverity != "Critical" {
			t.Errorf("VendorSeverity = %v, want Critical", decoded.VendorEnrichment.VendorSeverity)
		}
	})
}

// ── RawPayload json:"-" tag ─────────────────────────────────────────────────

func TestCanonicalPatch_RawPayloadExcludedFromJSON(t *testing.T) {
	t.Parallel()

	patch := CanonicalPatch{
		CVEID:      "CVE-2024-0001",
		SourceID:   "CVE-2024-0001",
		RawPayload: json.RawMessage(`{"secret":"upstream-data","cveID":"CVE-2024-0001"}`),
	}

	data, err := json.Marshal(patch)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}

	serialized := string(data)
	if strings.Contains(serialized, "secret") {
		t.Error("RawPayload content leaked into JSON serialization")
	}
	if strings.Contains(serialized, "RawPayload") || strings.Contains(serialized, "raw_payload") {
		t.Error("RawPayload field name appeared in JSON serialization")
	}
	if !strings.Contains(serialized, "CVE-2024-0001") {
		t.Error("CVEID should still be present in serialized output")
	}
}

func TestSameOrigin(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"https://feed.example/a", "https://FEED.example:443/b?c=d", true},
		{"http://feed.example:80", "http://feed.example", true},
		{"https://[2001:db8::1]", "https://[2001:db8::1]:443", true},
		{"https://feed.example:8443", "https://feed.example:8443/x", true},
		{"https://feed.example", "https://user@feed.example", true},
		{"https://feed.example", "http://feed.example", false},
		{"https://feed.example", "https://feed.example:80", false},
		{"https://feed.example", "https://feed.example:8443", false},
		{"https://feed.example", "https://www.feed.example", false},
		{"https://feed.example", "https://feed.example.elsewhere.example", false},
		{"https://feed.example", "https://feed.example@elsewhere.example", false},
	} {
		a, errA := url.Parse(tc.a)
		b, errB := url.Parse(tc.b)
		if errA != nil || errB != nil {
			t.Fatalf("parse %s, %s: %v, %v", tc.a, tc.b, errA, errB)
		}
		if got := SameOrigin(a, b); got != tc.want {
			t.Errorf("SameOrigin(%s, %s) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}
