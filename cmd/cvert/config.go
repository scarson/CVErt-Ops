// ABOUTME: cvert's configuration: CVERT_URL or --url, CVERT_API_KEY or CVERT_API_KEY_FILE, and CVERT_CA_FILE.
// ABOUTME: The wrapper's constructor validates the URL, the key format and the CA file; this file only gathers them.
package main

import (
	"errors"
	"io/fs"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/scarson/cvert-ops/internal/apiclient"
)

// configError is a configuration that cannot be used, such as a missing
// setting or one the client's constructor refused. Nothing was sent.
type configError struct{ err error }

func (e *configError) Error() string { return strings.TrimPrefix(e.err.Error(), "apiclient: ") }

func (e *configError) Unwrap() error { return e.err }

// suppliedKey is the API key as configured: the key, the setting it came
// from, and, for CVERT_API_KEY_FILE, the file's content as read.
type suppliedKey struct {
	key, source, fileContent string
}

// loadKey reads the API key from exactly one of CVERT_API_KEY and
// CVERT_API_KEY_FILE. A file's content is trimmed of surrounding whitespace.
// No error repeats the key, the setting's value or the file's content.
func loadKey(env map[string]string) (suppliedKey, error) {
	value, file := env["CVERT_API_KEY"], env["CVERT_API_KEY_FILE"]
	switch {
	case value != "" && file != "":
		return suppliedKey{}, &configError{err: errors.New("set CVERT_API_KEY or CVERT_API_KEY_FILE, not both")}
	case value != "":
		return suppliedKey{key: value, source: "CVERT_API_KEY"}, nil
	case file != "":
		raw, err := os.ReadFile(file) //nolint:gosec // G304: the file is the one the user names for the key
		if err != nil {
			// The OS error's text holds the path, which can be the key itself
			// when it was put in the wrong variable: only its kind is shown.
			return suppliedKey{}, &configError{err: errors.New("CVERT_API_KEY_FILE " + fileErrorKind(err))}
		}
		return suppliedKey{key: strings.TrimSpace(string(raw)), source: "CVERT_API_KEY_FILE", fileContent: string(raw)}, nil
	default:
		return suppliedKey{}, &configError{err: errors.New("set CVERT_API_KEY, or CVERT_API_KEY_FILE naming a file that holds the key")}
	}
}

// fileErrorKind describes a failed read of the key file by its kind alone.
func fileErrorKind(err error) string {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "names a file that does not exist"
	case errors.Is(err, fs.ErrPermission):
		return "names a file this user may not read"
	default:
		return "names a file that could not be read"
	}
}

// minSecretLength is the shortest value, in bytes, the final check of both
// streams compares: a shorter one would withhold unrelated output, and every
// diagnostic about the key is a fixed sentence that never repeats it.
const minSecretLength = 8

// suppliedSecrets returns the credential-like values the configuration
// supplied, whether or not the client would accept them. For each source
// (CVERT_API_KEY, CVERT_API_KEY_FILE as given, the key file's content) it
// holds the raw value, its trimmed form and each trimmed line, each when at
// least minSecretLength bytes long, and of each of those the form Go's %q
// prints between its quotes, so a value echoed by a diagnostic that escapes a
// newline or a backslash is still recognised. The length is that of the form
// itself: a shorter value whose quoted spelling grows past it is not compared.
func suppliedSecrets(env map[string]string, fileContent string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(v string) {
		if seen[v] {
			return
		}
		seen[v] = true
		out = append(out, v)
	}
	for _, source := range []string{env["CVERT_API_KEY"], env["CVERT_API_KEY_FILE"], fileContent} {
		forms := []string{source, strings.TrimSpace(source)}
		for _, line := range strings.Split(source, "\n") {
			forms = append(forms, strings.TrimSpace(line))
		}
		for _, f := range forms {
			if len(f) < minSecretLength {
				continue
			}
			add(f)
			quoted := strconv.Quote(f)
			add(quoted[1 : len(quoted)-1])
		}
	}
	return out
}

// noTransport is the transport of the client built only to check a key's
// form; that client is never used to send.
type noTransport struct{}

func (noTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("cvert: the key check sends nothing")
}

// clientConfig gathers the network client's configuration. Its error is a
// *configError.
func (inv *invocation) clientConfig() (apiclient.Config, error) {
	if inv.keyErr != nil {
		return apiclient.Config{}, inv.keyErr
	}
	// The wrapper's own check of the key's form; its refusal is reported
	// naming the setting the key came from, never the value.
	if _, err := apiclient.NewInProcess(noTransport{}, inv.key.key, ""); err != nil {
		return apiclient.Config{}, &configError{err: errors.New(inv.key.source + " holds a malformed API key: want cvo_ and 64 lower-case hex characters")}
	}
	url := inv.url
	if url == "" {
		url = inv.env["CVERT_URL"]
	}
	if url == "" {
		return apiclient.Config{}, &configError{err: errors.New("set CVERT_URL, or --url, to the server's base URL, such as https://cvert.example.internal")}
	}
	return apiclient.Config{
		URL:       url,
		APIKey:    inv.key.key,
		CAFile:    inv.env["CVERT_CA_FILE"],
		UserAgent: "cvert/" + buildVersion(),
	}, nil
}
