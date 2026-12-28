// ABOUTME: Tests that the configured key never reaches stdout or stderr, whatever the source of the text:
// ABOUTME: a success body, a problem detail, a constructor error that quotes the URL or the CA file's path.
package main

import (
	"net/http"
	"path/filepath"
	"strings"
	"testing"
)

// assertWithheld checks a run whose output held the key: exit 1, nothing of it
// written, and the fixed message on stderr.
func assertWithheld(t *testing.T, res cliResult) {
	t.Helper()
	if res.code != exitFailure {
		t.Errorf("exit %d, want %d", res.code, exitFailure)
	}
	if res.stdout != "" {
		t.Errorf("stdout = %q, want nothing", res.stdout)
	}
	if res.stderr != withheldMessage+"\n" {
		t.Errorf("stderr = %q, want only %q", res.stderr, withheldMessage)
	}
}

func TestKeyInSuccessBodyIsWithheld(t *testing.T) {
	srv := newAPIServer(t, func(w http.ResponseWriter, _ *http.Request, _ string) {
		writeJSON(w, 200, strings.Replace(whoamiBody, `"name": "ci"`, `"name": "`+testKey+`"`, 1))
	})
	assertWithheld(t, runCLI(t, srv.URL, "", "whoami"))
}

func TestKeyInProblemDetailNeverPrinted(t *testing.T) {
	srv := newAPIServer(t, func(w http.ResponseWriter, _ *http.Request, _ string) {
		writeProblem(w, 403, "", "Forbidden", "key "+testKey+" may not do this")
	})
	res := runCLI(t, srv.URL, "", "whoami")
	if res.code != exitPermission {
		t.Errorf("exit %d, want %d", res.code, exitPermission)
	}
	if !strings.HasPrefix(res.stderr, "cvert: ") || !strings.Contains(res.stderr, "may not do this") {
		t.Errorf("stderr = %q, want a cvert: line and the problem's detail without the key", res.stderr)
	}
}

func TestKeyInURLIsWithheld(t *testing.T) {
	env := []string{"CVERT_URL=https://cvert example.internal/" + testKey, "CVERT_API_KEY=" + testKey}
	assertWithheld(t, runWith(t, testKey, env, "", "whoami"))
}

func TestKeyInCAFilePathIsWithheld(t *testing.T) {
	srv := unusedServer(t)
	caFile := filepath.Join(t.TempDir(), testKey+".pem")
	env := []string{"CVERT_URL=" + srv.URL, "CVERT_API_KEY=" + testKey, "CVERT_CA_FILE=" + caFile}
	assertWithheld(t, runWith(t, testKey, env, "", "whoami"))
}

func TestKeyGivenAsTheKeyFileIsNeverPrinted(t *testing.T) {
	srv := unusedServer(t)
	res := runWith(t, testKey, []string{"CVERT_URL=" + srv.URL, "CVERT_API_KEY_FILE=" + testKey}, "", "whoami")
	if res.code != exitUsage || res.stdout != "" || !strings.Contains(res.stderr, "CVERT_API_KEY_FILE") || !strings.Contains(res.stderr, "does not exist") {
		t.Errorf("exit %d, stdout %q, stderr %q; want 2 and a fixed message naming CVERT_API_KEY_FILE", res.code, res.stdout, res.stderr)
	}
}

func TestMalformedKeyEchoedByAUsageErrorIsWithheld(t *testing.T) {
	const malformed = "cvo_malformed1234567"
	srv := unusedServer(t)
	assertWithheld(t, runWith(t, malformed, []string{"CVERT_URL=" + srv.URL, "CVERT_API_KEY=" + malformed}, "", malformed))
}

func TestBothKeySettingsWithholdEachValue(t *testing.T) {
	srv := unusedServer(t)
	keyFile := filepath.Join(t.TempDir(), "key")
	writeFile(t, keyFile, testKey+"\n")
	env := []string{"CVERT_URL=" + srv.URL, "CVERT_API_KEY=" + testKey, "CVERT_API_KEY_FILE=" + keyFile}
	// Each case echoes one of the two values only, so each comparison is
	// exercised on its own.
	for name, echoed := range map[string]string{"CVERT_API_KEY's value": testKey, "CVERT_API_KEY_FILE's value": keyFile} {
		t.Run(name, func(t *testing.T) {
			res := runWith(t, testKey, env, "", echoed)
			assertWithheld(t, res)
			if strings.Contains(res.stderr, keyFile) {
				t.Errorf("stderr holds the key file's path: %q", res.stderr)
			}
		})
	}
}

func TestKeyWithSurroundingWhitespaceIsWithheldWhenQuoted(t *testing.T) {
	srv := unusedServer(t)
	// A mistaken --output "$CVERT_API_KEY" quotes the value with %q, which
	// prints the newline as \n.
	res := runWith(t, testKey, []string{"CVERT_URL=" + srv.URL, "CVERT_API_KEY=" + testKey + "\n"}, "", "--output", testKey+"\n", "whoami")
	assertWithheld(t, res)
}

func TestEachLineOfAKeyFileIsWithheld(t *testing.T) {
	srv := unusedServer(t)
	keyFile := filepath.Join(t.TempDir(), "key")
	writeFile(t, keyFile, "# the CI key\n"+testKey+"\n")
	res := runWith(t, testKey, []string{"CVERT_URL=" + srv.URL, "CVERT_API_KEY_FILE=" + keyFile}, "", testKey)
	assertWithheld(t, res)
}

func TestKeyInJSONEscapedFormIsWithheld(t *testing.T) {
	escaped := "cvo\\u005f" + testKeyHex
	for name, body := range map[string]string{
		"in a member value": `{"cve_id":"CVE-2026-1","x_echo":"` + escaped + `",` + cveItemFields + cveDetailLists + `}`,
		"in a member name":  `{"cve_id":"CVE-2026-1","` + escaped + `":true,` + cveItemFields + cveDetailLists + `}`,
	} {
		t.Run(name, func(t *testing.T) {
			srv := newAPIServer(t, func(w http.ResponseWriter, _ *http.Request, _ string) { writeJSON(w, 200, body) })
			assertWithheld(t, runCLI(t, srv.URL, "", "cves", "get", "CVE-2026-1"))
		})
	}
}

// cveDetailLists are the list members a CVEDetail answer holds.
const cveDetailLists = `,"affected_cpe_matches":[],"affected_cpes":[],"affected_packages":[],"cna_affected":[],"references":[]`

// TestSuppliedSecretsQuotedThreshold covers the %q form of a supplied value:
// it is compared only when the value itself is at least 8 bytes long, and then
// it is compared on its own. The invalid --output diagnostic prints its value
// with %q and sends nothing.
func TestSuppliedSecretsQuotedThreshold(t *testing.T) {
	srv := unusedServer(t)
	t.Run("a 7-byte value whose quoted form is 8 bytes withholds nothing", func(t *testing.T) {
		const short = `ab\cdef`
		res := runWith(t, "", []string{"CVERT_URL=" + srv.URL, "CVERT_API_KEY=" + short}, "", "--output", short, "whoami")
		if res.code != exitUsage || !strings.Contains(res.stderr, "--output must be") {
			t.Errorf("exit %d, stderr %q; want 2 and the ordinary usage error", res.code, res.stderr)
		}
	})
	t.Run("an 8-byte value matched only in its quoted form is withheld", func(t *testing.T) {
		const long = `abc\defg` // exactly 8 bytes
		res := runWith(t, "", []string{"CVERT_URL=" + srv.URL, "CVERT_API_KEY=" + long}, "", "--output", long, "whoami")
		assertWithheld(t, res)
	})
}
