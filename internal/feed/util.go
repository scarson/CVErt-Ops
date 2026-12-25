// ABOUTME: Shared utility functions for CVE feed adapters.
// ABOUTME: Provides HTTP helpers (User-Agent transport, body drain), string/time parsing, and temp file downloads.
package feed

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// timeLayouts is the ordered list of timestamp formats encountered in CVE feeds.
// Never call time.Parse(time.RFC3339, val) directly on feed data — upstream
// sources are inconsistent about timezone suffixes and sub-second precision.
var timeLayouts = []string{
	time.RFC3339Nano,
	time.RFC3339,
	"2006-01-02T15:04:05",
	"2006-01-02",
	time.RFC1123,
	time.RFC1123Z,
}

// ParseTime parses a feed timestamp using a multi-layout fallback. Returns a
// zero time.Time (not an error) on failure so callers can use nil-pointer
// semantics with a simple zero check. A time that is outside the years 0 to 9999 once in
// UTC, such as 9999-12-31T23:59:59-05:00, counts as a failure: JSON cannot hold it, so
// its record could not be stored.
func ParseTime(s string) time.Time {
	s = strings.TrimSpace(s)
	for _, layout := range timeLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			if t = t.UTC(); t.Year() < 0 || t.Year() > 9999 {
				return time.Time{}
			}
			return t
		}
	}
	return time.Time{}
}

// ParseTimePtr is like ParseTime but returns nil for zero/empty input.
func ParseTimePtr(s string) *time.Time {
	if s == "" {
		return nil
	}
	t := ParseTime(s)
	if t.IsZero() {
		return nil
	}
	return &t
}

// IsTruncatedJSON reports whether err, from decoding a JSON response, means that
// the body ended before its JSON did. A body that ends inside a value gives
// io.ErrUnexpectedEOF, but one that ends between two values, such as after a record
// or the comma after it, gives a *json.SyntaxError that only its message tells
// apart from malformed text.
func IsTruncatedJSON(err error) bool {
	if errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var syntaxErr *json.SyntaxError
	return errors.As(err, &syntaxErr) && syntaxErr.Error() == "unexpected end of JSON input"
}

// ExpectDelim reads the next token and fails unless it is want.
func ExpectDelim(dec *json.Decoder, want json.Delim) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := tok.(json.Delim); !ok || d != want {
		return fmt.Errorf("expected %q, got %s", want, tokenKind(tok))
	}
	return nil
}

// tokenKind says what a JSON token is without its text, which can be of any length.
func tokenKind(tok json.Token) string {
	switch t := tok.(type) {
	case nil:
		return "null"
	case json.Delim:
		return fmt.Sprintf("%q", t)
	default:
		return fmt.Sprintf("a %T", t)
	}
}

// StripNullBytes removes null bytes (\x00) from a string. Postgres TEXT and
// JSONB columns reject null bytes (implementation-pitfalls.md §2.10).
func StripNullBytes(s string) string {
	return strings.ReplaceAll(s, "\x00", "")
}

// StripNullBytesJSON removes null bytes from a JSON byte slice.
func StripNullBytesJSON(b []byte) []byte {
	return bytes.ReplaceAll(b, []byte{0}, []byte{})
}

// StorableJSON returns raw re-encoded so Postgres jsonb accepts it, or nil
// when raw is not a single JSON value or holds a number jsonb cannot store.
// Go's decoder accepts text jsonb rejects: U+0000 (pitfall DB-10), invalid
// UTF-8, and unpaired UTF-16 surrogate escapes. A raw payload keeps the
// upstream text as sent, so without this one such string in any field, modeled
// or not, costs the feed the whole record. Decoding turns
// invalid UTF-8 and unpaired surrogates into U+FFFD, U+0000 is removed from
// strings and keys, and numbers keep their text (UseNumber). An escaped
// backslash followed by "u0000" is text and stays.
func StorableJSON(raw json.RawMessage) json.RawMessage {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil // data after the value
	}
	v, ok := storableValue(v)
	if !ok {
		return nil
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil
	}
	return json.RawMessage(bytes.TrimSuffix(out.Bytes(), []byte("\n")))
}

// storableValue removes U+0000 from the strings and keys of a decoded JSON
// value, and reports false when the value holds a number jsonb cannot store.
// Keys that are equal once U+0000 is removed keep the value of the key that
// sorts first, so the result does not depend on map iteration order.
func storableValue(v any) (any, bool) {
	switch t := v.(type) {
	case string:
		return strings.ReplaceAll(t, "\x00", ""), true
	case json.Number:
		return t, numericStorable(t)
	case []any:
		for i := range t {
			c, ok := storableValue(t[i])
			if !ok {
				return nil, false
			}
			t[i] = c
		}
		return t, true
	case map[string]any:
		out := make(map[string]any, len(t))
		for _, k := range slices.Sorted(maps.Keys(t)) {
			c, ok := storableValue(t[k])
			if !ok {
				return nil, false
			}
			key := strings.ReplaceAll(k, "\x00", "")
			if _, taken := out[key]; !taken {
				out[key] = c
			}
		}
		return out, true
	default:
		return v, true
	}
}

// Limits of Postgres numeric, which jsonb stores numbers as: digits before the
// decimal point, digits after it as written (a "1.0e-16383" has 16384), and the
// exponent its parser accepts (INT_MAX/2, measured on Postgres 18: "0e1073741823"
// is stored and "0e1073741824" is not).
const (
	maxNumericIntegerDigits = 131072
	maxNumericScale         = 16383
	maxNumericExponent      = 1073741823
)

// numericStorable reports whether Postgres numeric can hold the JSON number n.
func numericStorable(n json.Number) bool {
	mantissa, exponentText, hasExponent := strings.Cut(strings.TrimPrefix(string(n), "-"), "e")
	if !hasExponent {
		mantissa, exponentText, hasExponent = strings.Cut(mantissa, "E")
	}
	exponent := 0
	if hasExponent {
		e, err := strconv.Atoi(exponentText)
		// The lower bound also keeps len(fraction)-exponent from overflowing.
		if err != nil || e > maxNumericExponent || e < -maxNumericExponent {
			return false
		}
		exponent = e
	}
	integer, fraction, _ := strings.Cut(mantissa, ".")
	if len(fraction)-exponent > maxNumericScale {
		return false
	}
	significant := strings.TrimLeft(integer+fraction, "0")
	if significant == "" {
		return true // zero
	}
	return len(significant)-len(fraction)+exponent <= maxNumericIntegerDigits
}

// cveIDPattern matches CVE IDs in the canonical format CVE-YYYY-NNNNN+. The CVE record
// schema allows at most 19 digits after the year.
var cveIDPattern = regexp.MustCompile(`^CVE-\d{4}-\d{1,19}$`)

// IsCVEID reports whether s has the canonical CVE ID format.
func IsCVEID(s string) bool {
	return cveIDPattern.MatchString(s)
}

// MaxDownloadSize is the upper bound for DownloadToTemp. Package-level var for testability.
var MaxDownloadSize int64 = 5 << 30 // 5 GiB

// DefaultUserAgent is the standard User-Agent string for all feed HTTP requests.
// It follows the self-identifying crawler form, product/version followed by a
// "+URL" contact in parentheses: some vendor edges (www.cisco.com) refuse
// agents that carry no contact. The project URL is the contact, so the string
// holds no personal email address. The version is a literal because the build
// version is set in package main, which this package cannot import.
const DefaultUserAgent = "CVErt-Ops/1.0 (+https://github.com/scarson/CVErt-Ops)"

// UserAgentTransport wraps an http.RoundTripper to set the User-Agent header
// on every request that doesn't already have one.
type UserAgentTransport struct {
	Base      http.RoundTripper
	UserAgent string
}

// RoundTrip sets the User-Agent header if not already present, then delegates.
// The header goes on a shallow copy with its own header map, because
// http.RoundTripper must not modify the caller's request. The copy shares
// everything else, the Trailer map included, which a caller may fill in while
// the body is read.
func (t *UserAgentTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Header.Get("User-Agent") == "" {
		req = req.WithContext(req.Context())
		req.Header = req.Header.Clone()
		req.Header.Set("User-Agent", t.UserAgent)
	}
	return t.Base.RoundTrip(req)
}

// WrapClientWithUA returns a shallow copy of client with a UserAgentTransport
// applied. Safe to call multiple times (idempotent — checks if already wrapped).
func WrapClientWithUA(client *http.Client) *http.Client {
	if client == nil {
		client = http.DefaultClient
	}
	// Shallow copy so the original isn't mutated.
	c := *client
	base := c.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	// Idempotent: don't double-wrap.
	if _, ok := base.(*UserAgentTransport); ok {
		return &c
	}
	c.Transport = &UserAgentTransport{
		Base:      base,
		UserAgent: DefaultUserAgent,
	}
	return &c
}

// DrainAndClose drains remaining response body bytes (for HTTP connection reuse)
// and closes the body. Safe to call on nil.
func DrainAndClose(body io.ReadCloser) {
	if body == nil {
		return
	}
	_, _ = io.Copy(io.Discard, body)
	_ = body.Close()
}

// CloneStrings returns a new slice with all strings copied via strings.Clone.
// Returns nil for nil input.
func CloneStrings(ss []string) []string {
	if ss == nil {
		return nil
	}
	out := make([]string, len(ss))
	for i, s := range ss {
		out[i] = strings.Clone(s)
	}
	return out
}

// TempFile is an open temporary file that leaves nothing on disk once it is closed or
// its process ends. Its directory entry is removed as soon as the file is created, so
// the space is freed even when the process is killed. Windows does not remove an open
// file: there Close removes it, and a killed process leaves it behind.
type TempFile struct {
	*os.File
	// onDisk is true while the file still has a directory entry.
	onDisk bool
}

// createTemp creates a TempFile named after pattern, as os.CreateTemp does.
func createTemp(pattern string) (*TempFile, error) {
	f, err := os.CreateTemp("", pattern)
	if err != nil {
		return nil, err
	}
	removeErr := os.Remove(f.Name()) //nolint:gosec // G703: path from os.CreateTemp, not user input
	return &TempFile{File: f, onDisk: removeErr != nil}, nil
}

// Close closes the file and removes its directory entry if it still has one.
func (f *TempFile) Close() error {
	err := f.File.Close()
	if f.onDisk {
		f.onDisk = false
		err = errors.Join(err, os.Remove(f.Name())) //nolint:gosec // G703: path from os.CreateTemp, not user input
	}
	return err
}

// DownloadToTemp streams an HTTP response body to a temp file for ZIP reading.
// The caller must close the file; nothing else is needed to delete it.
// The tempPattern parameter is passed directly to os.CreateTemp (e.g., "cvert-mitre-*.zip").
// maxSize caps the download; responses at or above this limit are rejected.
func DownloadToTemp(ctx context.Context, client *http.Client, url, tempPattern string, maxSize int64) (*TempFile, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}

	resp, err := client.Do(req) //nolint:gosec // G704: URL comes from hardcoded adapter constants
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, resp.Body) //nolint:errcheck,gosec // drain for connection reuse
		return nil, fmt.Errorf("feed: download %s: HTTP %d", url, resp.StatusCode)
	}

	f, err := createTemp(tempPattern)
	if err != nil {
		return nil, err
	}

	n, err := io.Copy(f, io.LimitReader(resp.Body, maxSize))
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("feed: copy to temp: %w", err)
	}
	if n >= maxSize {
		_ = f.Close()
		return nil, fmt.Errorf("feed: download %s: response exceeds %d byte limit", url, maxSize)
	}

	// Rewind for zip.NewReader.
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("feed: seek temp file: %w", err)
	}
	return f, nil
}

// ResolveCanonicalID returns a CVE ID from the aliases slice if one is present,
// otherwise returns nativeID unchanged. This is required for OSV and GHSA records
// where the native ID (GHSA-*, PYSEC-*, etc.) is an alias and the CVE ID should
// be used as the canonical primary key to prevent split-brain records.
//
// The nativeID is returned as-is when no CVE alias is found (the record will be
// stored under its own ID and merged if a CVE alias is discovered later via
// late-binding PK migration).
func ResolveCanonicalID(nativeID string, aliases []string) string {
	// Sort aliases so the result is deterministic when multiple CVE IDs exist.
	sorted := make([]string, len(aliases))
	copy(sorted, aliases)
	sort.Strings(sorted)

	for _, alias := range sorted {
		if cveIDPattern.MatchString(alias) {
			return alias
		}
	}
	return nativeID
}
