// ABOUTME: Unit tests for the CVE search filters that resolveOptionalFilters refuses with 422.
// ABOUTME: Covers date_from and date_to values and hexadecimal score values, without a database.
package api

import (
	"strings"
	"testing"

	"github.com/danielgtaylor/huma/v2"
)

// resolvedFilterError runs resolveOptionalFilters on input and returns its one error as a
// *huma.ErrorDetail, failing the test when there is not exactly one.
func resolvedFilterError(t *testing.T, input *ListCVEsInput) *huma.ErrorDetail {
	t.Helper()
	errs := input.resolveOptionalFilters()
	if len(errs) != 1 {
		t.Fatalf("errors = %v, want one", errs)
	}
	detail, ok := errs[0].(*huma.ErrorDetail)
	if !ok {
		t.Fatalf("error = %#v, want a *huma.ErrorDetail", errs[0])
	}
	return detail
}

// TestResolveOptionalFilters_DateFields checks that a date_from or date_to value that is
// neither a YYYY-MM-DD date nor an RFC 3339 timestamp is refused at its parameter, with a
// message naming both accepted forms, and that values of either form are accepted.
func TestResolveOptionalFilters_DateFields(t *testing.T) {
	t.Parallel()

	for _, value := range []string{"2026-12-1", "20261201", "2026-12-01T12:00Z", "2026-12-01 12:00:00Z", "2026-12-01T12:00:00", "yesterday"} {
		for _, param := range []string{"date_from", "date_to"} {
			input := &ListCVEsInput{}
			if param == "date_from" {
				input.DateFrom = value
			} else {
				input.DateTo = value
			}
			detail := resolvedFilterError(t, input)
			if detail.Location != "query."+param {
				t.Errorf("%s=%s: location = %q, want query.%s", param, value, detail.Location, param)
			}
			if !strings.Contains(detail.Message, "YYYY-MM-DD") || !strings.Contains(detail.Message, "RFC 3339") {
				t.Errorf("%s=%s: message = %q, want it to name YYYY-MM-DD and RFC 3339", param, value, detail.Message)
			}
		}
	}

	for _, value := range []string{"2026-12-01", "2026-12-01T12:00:00Z", "2026-12-01T07:00:00-05:00", "2026-12-01T11:59:59.5Z"} {
		input := &ListCVEsInput{DateFrom: value, DateTo: value}
		if errs := input.resolveOptionalFilters(); len(errs) != 0 {
			t.Errorf("date_from and date_to = %s: errors %v, want none", value, errs)
		}
	}
}

// TestResolveOptionalFilters_RefusesHexScores checks that the score filters refuse a
// hexadecimal float, which strconv.ParseFloat would read as a number, at the parameter.
func TestResolveOptionalFilters_RefusesHexScores(t *testing.T) {
	t.Parallel()

	for _, value := range []string{"0x1p-2", "0X1P-2", "0x5", "-0x0p0", "0x_1p0"} {
		for _, tc := range []struct {
			param string
			input ListCVEsInput
		}{
			{"cvss_min", ListCVEsInput{CVSSMin: value}},
			{"cvss_max", ListCVEsInput{CVSSMax: value}},
			{"epss_min", ListCVEsInput{EPSSMin: value}},
			{"epss_max", ListCVEsInput{EPSSMax: value}},
		} {
			detail := resolvedFilterError(t, &tc.input)
			if detail.Location != "query."+tc.param {
				t.Errorf("%s=%s: location = %q, want query.%s", tc.param, value, detail.Location, tc.param)
			}
		}
	}

	// A decimal exponent is not a hexadecimal float.
	input := &ListCVEsInput{CVSSMin: "7e0", EPSSMax: "5e-1"}
	if errs := input.resolveOptionalFilters(); len(errs) != 0 {
		t.Errorf("decimal exponents: errors %v, want none", errs)
	}
}
