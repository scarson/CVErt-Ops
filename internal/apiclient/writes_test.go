// ABOUTME: Tests of the validation of the four watchlist write responses: the documented status, an added item that is
// ABOUTME: the one asked for, replace counts that cover every distinct item sent, and no replay of a malformed answer.
package apiclient_test

import (
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/scarson/cvert-ops/internal/apiclient"
	"github.com/scarson/cvert-ops/internal/apiclient/gen"
)

// itemAnswer is an add's answer: the stored item with id and created_at.
func itemAnswer(fields string) string {
	return `{"id":"9e8d7c6b-5a4f-4e3d-9c2b-1a0f9e8d7c6b","created_at":"2026-12-01T00:00:00Z"` + fields + `}`
}

func TestWatchlistWriteResponses(t *testing.T) {
	cve := func(id string) gen.CreateWatchlistItemBody {
		return gen.CreateWatchlistItemBody{ItemType: "cve", CveId: ptr(id)}
	}
	pkg := func(eco, name string, ns *string) gen.CreateWatchlistItemBody {
		return gen.CreateWatchlistItemBody{ItemType: "package", Ecosystem: ptr(eco), PackageName: ptr(name), Namespace: ns}
	}
	cpe := func(s string) gen.CreateWatchlistItemBody {
		return gen.CreateWatchlistItemBody{ItemType: "cpe", CpeNormalized: ptr(s)}
	}
	add := func(item gen.CreateWatchlistItemBody) func(c *apiclient.Client) error {
		return func(c *apiclient.Client) error {
			_, err := c.CreateWatchlistItem(exec(t), orgID, watchlistID, item)
			return err
		}
	}
	replace := func(items ...gen.CreateWatchlistItemBody) func(c *apiclient.Client) error {
		return func(c *apiclient.Client) error {
			if items == nil {
				items = []gen.CreateWatchlistItemBody{}
			}
			_, err := c.ReplaceWatchlistItems(exec(t), orgID, watchlistID, items)
			return err
		}
	}
	replaceCVEs := func(ids ...string) func(c *apiclient.Client) error {
		return func(c *apiclient.Client) error {
			if ids == nil {
				ids = []string{}
			}
			_, err := c.ReplaceWatchlistCVEItems(exec(t), orgID, watchlistID, ids)
			return err
		}
	}
	versioned := func(eco, name, version string) gen.CreateWatchlistItemBody {
		item := pkg(eco, name, nil)
		item.Version = &version
		return item
	}
	purl := func(p string) gen.CreateWatchlistItemBody {
		return gen.CreateWatchlistItemBody{ItemType: "package", Purl: &p}
	}
	remove := func(c *apiclient.Client) error {
		_, err := c.DeleteWatchlistItem(exec(t), orgID, watchlistID, itemID)
		return err
	}
	cases := []struct {
		name     string
		call     func(c *apiclient.Client) error
		status   int
		body     string
		accepted bool
	}{
		// The documented answers.
		{"an add answered with the item", add(cve("CVE-2026-0001")), 201, itemAnswer(`,"item_type":"cve","cve_id":"CVE-2026-0001"`), true},
		{"a lower-case CVE add answered in upper case", add(cve("cve-2026-0001")), 201, itemAnswer(`,"item_type":"cve","cve_id":"CVE-2026-0001"`), true},
		{"a package add with an empty namespace answered without one", add(pkg("npm", "left-pad", ptr(""))), 201,
			itemAnswer(`,"item_type":"package","ecosystem":"npm","package_name":"left-pad"`), true},
		{"a package add with a namespace", add(pkg("Maven", "core", ptr("org.acme"))), 201,
			itemAnswer(`,"item_type":"package","ecosystem":"Maven","package_name":"core","namespace":"org.acme"`), true},
		{"a CPE add", add(cpe("cpe:2.3:a:acme:widget")), 201, itemAnswer(`,"item_type":"cpe","cpe_normalized":"cpe:2.3:a:acme:widget"`), true},
		{"a mixed-case CPE add answered in lower case", add(cpe("cpe:2.3:a:Acme:Widget")), 201,
			itemAnswer(`,"item_type":"cpe","cpe_normalized":"cpe:2.3:a:acme:widget"`), true},
		{"a remove", remove, 204, "", true},
		{"a replace", replace(cve("CVE-2026-0001")), 200, `{"added":1,"removed":0,"unchanged":0}`, true},
		{"a CVE replace", replaceCVEs("CVE-2026-0001"), 200, `{"added":0,"removed":2,"unchanged":1}`, true},

		{"a version add", add(versioned("npm", "left-pad", "1.0.0")), 201,
			itemAnswer(`,"item_type":"package","ecosystem":"npm","package_name":"left-pad","version":"1.0.0"`), true},
		{"a purl add answered with the package it names", add(purl("pkg:npm/%40scope/left-pad@1.0.0")), 201,
			itemAnswer(`,"item_type":"package","ecosystem":"npm","package_name":"@scope/left-pad","version":"1.0.0"`), true},
		{"a replace that names one package at one version in both forms, and at another",
			replace(versioned("npm", "left-pad", "1.0.0"), purl("pkg:npm/left-pad@1.0.0"), purl("pkg:npm/left-pad@1.0.1")), 200, `{"added":2,"removed":0,"unchanged":0}`, true},
		{"a purl add answered with another version", add(purl("pkg:npm/left-pad@1.0.0")), 201,
			itemAnswer(`,"item_type":"package","ecosystem":"npm","package_name":"left-pad","version":"1.0.1"`), false},
		{"a version add answered without it", add(versioned("npm", "left-pad", "1.0.0")), 201,
			itemAnswer(`,"item_type":"package","ecosystem":"npm","package_name":"left-pad"`), false},

		// Missing and null members.
		{"an add without id", add(cve("CVE-2026-0001")), 201, `{"created_at":"2026-12-01T00:00:00Z","item_type":"cve","cve_id":"CVE-2026-0001"}`, false},
		{"an add with a null id", add(cve("CVE-2026-0001")), 201, `{"id":null,"created_at":"2026-12-01T00:00:00Z","item_type":"cve","cve_id":"CVE-2026-0001"}`, false},
		{"an add with the nil id", add(cve("CVE-2026-0001")), 201,
			`{"id":"00000000-0000-0000-0000-000000000000","created_at":"2026-12-01T00:00:00Z","item_type":"cve","cve_id":"CVE-2026-0001"}`, false},
		{"an add without created_at", add(cve("CVE-2026-0001")), 201, `{"id":"9e8d7c6b-5a4f-4e3d-9c2b-1a0f9e8d7c6b","item_type":"cve","cve_id":"CVE-2026-0001"}`, false},
		{"an add without item_type", add(cve("CVE-2026-0001")), 201, itemAnswer(`,"cve_id":"CVE-2026-0001"`), false},
		{"an add answered with an empty object", add(cve("CVE-2026-0001")), 201, `{}`, false},
		{"a replace without added", replace(cve("CVE-2026-0001")), 200, `{"removed":0,"unchanged":1}`, false},
		{"a replace with a null removed", replace(cve("CVE-2026-0001")), 200, `{"added":1,"removed":null,"unchanged":0}`, false},
		{"a CVE replace answered with an empty object", replaceCVEs("CVE-2026-0001"), 200, `{}`, false},
		{"a replace with a negative count", replaceCVEs("CVE-2026-0001"), 200, `{"added":2,"removed":-1,"unchanged":-1}`, false},

		// Another success status.
		{"an add answered 200", add(cve("CVE-2026-0001")), 200, itemAnswer(`,"item_type":"cve","cve_id":"CVE-2026-0001"`), false},
		{"a remove answered 200", remove, 200, `{}`, false},
		{"a replace answered 201", replace(cve("CVE-2026-0001")), 201, `{"added":1,"removed":0,"unchanged":0}`, false},
		{"a CVE replace answered 202", replaceCVEs("CVE-2026-0001"), 202, `{"added":1,"removed":0,"unchanged":0}`, false},

		// An add answered with another item.
		{"another CVE", add(cve("CVE-2026-0001")), 201, itemAnswer(`,"item_type":"cve","cve_id":"CVE-2026-0002"`), false},
		{"another type", add(cpe("cpe:2.3:a:acme:widget")), 201, itemAnswer(`,"item_type":"cve","cve_id":"CVE-2026-0001"`), false},
		{"another package name", add(pkg("npm", "left-pad", nil)), 201, itemAnswer(`,"item_type":"package","ecosystem":"npm","package_name":"right-pad"`), false},
		{"another ecosystem", add(pkg("npm", "left-pad", nil)), 201, itemAnswer(`,"item_type":"package","ecosystem":"PyPI","package_name":"left-pad"`), false},
		{"a namespace not asked for", add(pkg("npm", "left-pad", nil)), 201,
			itemAnswer(`,"item_type":"package","ecosystem":"npm","package_name":"left-pad","namespace":"x"`), false},
		{"another CPE", add(cpe("cpe:2.3:a:acme:widget")), 201, itemAnswer(`,"item_type":"cpe","cpe_normalized":"cpe:2.3:a:acme:gadget"`), false},

		// A known type answered with a field of another type.
		{"a CVE answered with a package name", add(cve("CVE-2026-0001")), 201,
			itemAnswer(`,"item_type":"cve","cve_id":"CVE-2026-0001","package_name":"another-item"`), false},
		{"a package answered with a CVE ID", add(pkg("npm", "left-pad", nil)), 201,
			itemAnswer(`,"item_type":"package","ecosystem":"npm","package_name":"left-pad","cve_id":"CVE-2026-0001"`), false},
		{"a CPE answered with an ecosystem", add(cpe("cpe:2.3:a:acme:widget")), 201,
			itemAnswer(`,"item_type":"cpe","cpe_normalized":"cpe:2.3:a:acme:widget","ecosystem":"npm"`), false},

		// Counts that cover every distinct item sent.
		{"mixed-case CVEs counted once", replaceCVEs("cve-2026-0001", "CVE-2026-0001", "CVE-2026-0002"), 200, `{"added":1,"removed":0,"unchanged":1}`, true},
		{"a CVE undercount", replaceCVEs("CVE-2026-0001", "CVE-2026-0002"), 200, `{"added":1,"removed":0,"unchanged":0}`, false},
		{"a CVE overcount", replaceCVEs("CVE-2026-0001"), 200, `{"added":1,"removed":0,"unchanged":1}`, false},
		{"an explicit CVE clear", replaceCVEs(), 200, `{"added":0,"removed":5,"unchanged":0}`, true},
		{"duplicate items counted once", replace(pkg("npm", "a", ptr("")), pkg("npm", "a", nil), cve("cve-2026-0001"), cve("CVE-2026-0001")), 200,
			`{"added":1,"removed":20000,"unchanged":1}`, true},
		{"mixed-case CPEs counted once", replace(cpe("cpe:2.3:a:Acme:Widget"), cpe("cpe:2.3:a:acme:widget")), 200,
			`{"added":1,"removed":0,"unchanged":0}`, true},
		{"an item undercount", replace(pkg("npm", "a", nil), pkg("npm", "b", nil)), 200, `{"added":1,"removed":0,"unchanged":0}`, false},
		{"an explicit clear", replace(), 200, `{"added":0,"removed":3,"unchanged":0}`, true},
		{"a clear answered with an addition", replace(), 200, `{"added":1,"removed":0,"unchanged":0}`, false},
	}
	for _, tc := range cases {
		c, rc := recordingClient(t, tc.status, tc.body)
		err := tc.call(c)
		var de *apiclient.DecodeError
		switch {
		case tc.accepted && err != nil:
			t.Errorf("%s: err = %v, want the answer accepted", tc.name, err)
		case !tc.accepted && !errors.As(err, &de):
			t.Errorf("%s: err = %v, want a DecodeError", tc.name, err)
		}
		if n := len(rc.all()); n != 1 {
			t.Errorf("%s: %d requests, want 1", tc.name, n)
		}
	}

	// A malformed success answer is an uncertain outcome: never sent again.
	for name, call := range map[string]func(c *apiclient.Client) error{
		"add":         add(cve("CVE-2026-0001")),
		"replace":     replace(cve("CVE-2026-0001")),
		"CVE replace": replaceCVEs("CVE-2026-0001"),
	} {
		rt := &scripted{respond: func(_ int, r *http.Request) (*http.Response, error) {
			return jsonResponse(r, http.StatusCreated, `{"unchanged":1}`), nil
		}}
		err := call(inProcessClient(t, rt))
		var de *apiclient.DecodeError
		if !errors.As(err, &de) || rt.count() != 1 {
			t.Errorf("%s: err %v after %d requests, want a DecodeError after 1", name, err, rt.count())
		}
	}
}

func TestWriteOutcomeUnknown(t *testing.T) {
	t.Parallel()
	op := apiclient.OpCreateWatchlistItem
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"a request with no complete answer", &apiclient.TransportError{Operation: op, Err: errors.New("reset")}, true},
		{"a certificate refused before the request was sent", refusedCertificate(&x509.Certificate{}, x509.UnknownAuthorityError{}), false},
		{"a success answer refused", &apiclient.DecodeError{Operation: op, Status: 201, Err: errors.New("bad")}, true},
		{"a 500", &apiclient.Problem{Operation: op, Status: 500}, true},
		{"a 502", &apiclient.Problem{Operation: op, Status: 502}, true},
		{"an oversized 2xx", &apiclient.BodyTooLargeError{Operation: op, Status: 201}, true},
		{"an oversized 5xx", &apiclient.BodyTooLargeError{Operation: op, Status: 503}, true},
		{"an oversized 4xx", &apiclient.BodyTooLargeError{Operation: op, Status: 409}, false},
		{"a 404", &apiclient.Problem{Operation: op, Status: 404}, false},
		{"a 409", &apiclient.Problem{Operation: op, Status: 409, Type: apiclient.ProblemTypeWatchlistItemExists}, false},
		{"a 429", &apiclient.Problem{Operation: op, Status: 429, Type: apiclient.ProblemTypeRateLimited}, false},
		{"a redirect", &apiclient.RedirectError{Operation: op, Status: 302}, false},
		{"an input refused before sending", &apiclient.InputError{Operation: op, Field: "items"}, false},
		{"a refused attempt", &apiclient.AttemptRefusedError{Operation: op, Err: errors.New("no")}, false},
		{"a transport error wrapped in another", fmt.Errorf("x: %w", &apiclient.TransportError{Operation: op}), false},
		{"nil", nil, false},
	} {
		if got := apiclient.WriteOutcomeUnknown(tc.err); got != tc.want {
			t.Errorf("%s: WriteOutcomeUnknown = %v, want %v", tc.name, got, tc.want)
		}
	}
}
