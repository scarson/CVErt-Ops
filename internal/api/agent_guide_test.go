// ABOUTME: Tests GET /api/v1/agents.md and the guard that the agent guide agrees with the code:
// ABOUTME: the problem types the declared error responses name, and the numbers of the guide's limits table.
package api

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/docs"
	"github.com/scarson/cvert-ops/internal/alert/dsl"
	"github.com/scarson/cvert-ops/internal/check"
	"github.com/scarson/cvert-ops/internal/ecosystem"
)

// agentGuideTitle is the first line of docs/agents.md.
const agentGuideTitle = "# CVErt Ops API guide for AI agents\n"

// TestAgentGuideRoute_ServesEmbeddedGuide checks that the guide is served as the embedded
// file, as Markdown with the security headers, to a caller with no credential and to one
// that sends an Authorization header, which the public route ignores.
func TestAgentGuideRoute_ServesEmbeddedGuide(t *testing.T) {
	t.Parallel()
	handler := newOpenAPITestHandler(t)
	guide := docs.AgentGuide()
	if !bytes.HasPrefix(guide, []byte(agentGuideTitle)) {
		t.Fatalf("docs/agents.md does not start with %q", agentGuideTitle)
	}
	for _, tc := range []struct {
		name          string
		authorization string
	}{
		{"no credential", ""},
		{"bearer header", "Bearer cvo_not-a-key-the-server-holds"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/agents.md", nil)
			if tc.authorization != "" {
				req.Header.Set("Authorization", tc.authorization)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status %d, want 200; body: %s", rec.Code, rec.Body.String())
			}
			if got := rec.Header().Get("Content-Type"); got != "text/markdown; charset=utf-8" {
				t.Errorf("Content-Type = %q, want text/markdown; charset=utf-8", got)
			}
			if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
				t.Errorf("X-Content-Type-Options = %q, want the security headers every response gets", got)
			}
			if !bytes.Equal(rec.Body.Bytes(), guide) {
				t.Errorf("body (%d bytes) is not the embedded guide (%d bytes)", rec.Body.Len(), len(guide))
			}
		})
	}
}

// guideLimitSources maps each Source cell of the guide's limits table to the value of the
// constant it names, in the table's unit.
func guideLimitSources() map[string]int {
	cveLimit, _ := reflect.TypeFor[ListCVEsInput]().FieldByName("Limit")
	cveQuery, _ := reflect.TypeFor[ListCVEsInput]().FieldByName("Q")
	tagInt := func(f reflect.StructField, tag string) int {
		n, _ := strconv.Atoi(f.Tag.Get(tag))
		return n
	}
	return map[string]int{
		"maxCheckItems":                      maxCheckItems,
		"checkTimeout":                       int(checkTimeout / time.Second),
		"maxConcurrentChecks":                maxConcurrentChecks,
		"check.DefaultLimits.ItemRows":       check.DefaultLimits.ItemRows,
		"check.DefaultLimits.AdvisoryRanges": check.DefaultLimits.AdvisoryRanges,
		"maxTargetIDLen":                     maxTargetIDLen,
		"check.MaxTargetRecords()":           check.MaxTargetRecords(),
		"maxConcurrentDryRuns":               maxConcurrentDryRuns,
		"ListCVEsInput.Limit default":        tagInt(cveLimit, "default"),
		"ListCVEsInput.Limit maximum":        tagInt(cveLimit, "maximum"),
		"ListCVEsInput.Q maxLength":          tagInt(cveQuery, "maxLength"),
		"defaultAlertEventLimit":             defaultAlertEventLimit,
		"maxAlertEventLimit":                 maxAlertEventLimit,
		"maxExpandedRuleLimit":               maxExpandedRuleLimit,
		"maxAlertRulePage":                   maxAlertRulePage,
		"dsl.MaxTextSearches":                dsl.MaxTextSearches,
		"maxWatchlistPage":                   maxWatchlistPage,
		"maxWatchlistItemPage":               maxWatchlistItemPage,
		"maxReplaceWatchlistItems":           maxReplaceWatchlistItems,
		"maxWatchlistPackageNameLen":         maxWatchlistPackageNameLen,
		"maxWatchlistNamespaceLen":           maxWatchlistNamespaceLen,
		"maxWatchlistCPELen":                 maxWatchlistCPELen,
		"maxWatchlistCVEIDLen":               maxWatchlistCVEIDLen,
		"maxWatchlistVersionLen":             maxWatchlistVersionLen,
		"corpusSessionRequestsPerMinute":     corpusSessionRequestsPerMinute,
		"replayMaxPerHour":                   replayMaxPerHour,
	}
}

// unguardedLimitSources are Source cells of the guide's limits table whose value this package
// cannot read: unexported constants of other packages, and a literal with no constant. Each was
// read by hand when the guide was written.
var unguardedLimitSources = map[string]bool{
	"server.go middleware.RequestSize(1 << 20)": true,
	"store.defaultCheckLimits.RequestRows":      true,
	"store.defaultCheckLimits.RequestBytes":     true,
	"check.maxListedAdvisories":                 true,
	"check.maxMatchedRanges":                    true,
	"check.maxNameLen":                          true,
}

// guideLimitRows returns the rows of the guide's limits table: the table that follows the
// "## 8. Limits in one place" heading, with columns Limit, Value, Unit, Applies to and Source.
func guideLimitRows(t *testing.T, guide string) [][]string {
	t.Helper()
	_, section, ok := strings.Cut(guide, "\n## 8. Limits in one place\n")
	if !ok {
		t.Fatal(`the guide has no "## 8. Limits in one place" section`)
	}
	var rows [][]string
	inTable := false
	for line := range strings.SplitSeq(section, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "|") {
			if inTable {
				break
			}
			continue
		}
		inTable = true
		cells := strings.Split(strings.Trim(line, "|"), "|")
		for i := range cells {
			cells[i] = strings.Trim(strings.TrimSpace(cells[i]), "`")
		}
		rows = append(rows, cells)
	}
	if len(rows) < 3 {
		t.Fatalf("limits table has %d lines, want a header, a separator and rows", len(rows))
	}
	if want := []string{"Limit", "Value", "Unit", "Applies to", "Source"}; !reflect.DeepEqual(rows[0], want) {
		t.Fatalf("limits table header = %q, want %q", rows[0], want)
	}
	return rows[2:]
}

// TestAgentGuide_AgreesWithCode fails when the guide goes stale in the ways that would mislead
// an agent most: a problem type the declared error responses name that the guide does not
// mention, or a number in the guide's limits table that differs from the constant it was read from.
func TestAgentGuide_AgreesWithCode(t *testing.T) {
	t.Parallel()
	guide := string(docs.AgentGuide())

	named := tableProblemTypes()
	if len(named) == 0 {
		t.Fatal("operationErrorResponses names no problem type")
	}
	for _, problemType := range named {
		if !strings.Contains(guide, problemType) {
			t.Errorf("the guide does not mention %s, which the declared error responses name", problemType)
		}
	}

	sources := guideLimitSources()
	seen := map[string]bool{}
	for _, row := range guideLimitRows(t, guide) {
		if len(row) == 5 {
			seen[row[4]] = true
		}
		if len(row) != 5 {
			t.Errorf("limits row %q has %d cells, want 5", row, len(row))
			continue
		}
		limit, value, source := row[0], row[1], row[4]
		got, err := strconv.Atoi(strings.ReplaceAll(value, ",", ""))
		if err != nil {
			t.Errorf("%s: value %q is not an integer", limit, value)
			continue
		}
		if unguardedLimitSources[source] {
			continue
		}
		want, ok := sources[source]
		if !ok {
			t.Errorf("%s: source %q names no constant the test knows; add it to guideLimitSources", limit, source)
			continue
		}
		if got != want {
			t.Errorf("%s: the guide says %d, %s is %d", limit, got, source, want)
		}
	}
	// A row deleted from the guide would otherwise escape the comparison above.
	for source := range sources {
		if !seen[source] {
			t.Errorf("the limits table has no row with source %s", source)
		}
	}
	for source := range unguardedLimitSources {
		if !seen[source] {
			t.Errorf("the limits table has no row with source %s", source)
		}
	}
}

// TestAgentGuide_NamesTheSourcePackageDistributions checks that the guide's rule for package
// watchlist items names each distribution whose advisories name source packages, and no other.
func TestAgentGuide_NamesTheSourcePackageDistributions(t *testing.T) {
	t.Parallel()
	_, rule, found := strings.Cut(string(docs.AgentGuide()), "names a source package on ")
	rule, _, _ = strings.Cut(rule, "\n")
	if !found || !strings.Contains(rule, "binary package") {
		t.Fatalf("the guide does not say where an advisory names a source package: %q", rule)
	}
	for _, name := range ecosystem.Names() {
		if ecosystem.IsDistro(name) && strings.Contains(rule, name) != ecosystem.NamesSourcePackages(name) {
			t.Errorf("the source package rule %q names %s: want %v", rule, name, ecosystem.NamesSourcePackages(name))
		}
	}
}
