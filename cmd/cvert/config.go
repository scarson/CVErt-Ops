// ABOUTME: cvert's configuration: CVERT_URL or --url, CVERT_API_KEY or CVERT_API_KEY_FILE, and CVERT_CA_FILE.
// ABOUTME: The wrapper's constructor validates the URL, the key format and the CA file; this file only gathers them.
package main

import (
	"errors"
	"net/http"
	"os"
	"strings"

	"github.com/scarson/cvert-ops/internal/apiclient"
)

// configError is a configuration that cannot be used, such as a missing
// setting or one the client's constructor refused. Nothing was sent.
type configError struct{ err error }

func (e *configError) Error() string { return strings.TrimPrefix(e.err.Error(), "apiclient: ") }

func (e *configError) Unwrap() error { return e.err }

// loadKey reads the API key from exactly one of CVERT_API_KEY and
// CVERT_API_KEY_FILE. A file's content is trimmed of surrounding whitespace.
// No error repeats the key or the file's content.
func loadKey(env map[string]string) (string, error) {
	value, file := env["CVERT_API_KEY"], env["CVERT_API_KEY_FILE"]
	switch {
	case value != "" && file != "":
		return "", &configError{err: errors.New("set CVERT_API_KEY or CVERT_API_KEY_FILE, not both")}
	case value != "":
		return value, nil
	case file != "":
		raw, err := os.ReadFile(file) //nolint:gosec // G304: the file is the one the user names for the key
		if err != nil {
			var pathErr *os.PathError
			if errors.As(err, &pathErr) {
				err = pathErr.Err
			}
			return "", &configError{err: errors.New("read CVERT_API_KEY_FILE " + file + ": " + err.Error())}
		}
		return strings.TrimSpace(string(raw)), nil
	default:
		return "", &configError{err: errors.New("set CVERT_API_KEY, or CVERT_API_KEY_FILE naming a file that holds the key")}
	}
}

// wellFormedKey reports whether the wrapper's own key check accepts key. Only
// such a key is ever sent, so only such a key is withheld from the output.
func wellFormedKey(key string) bool {
	_, err := apiclient.NewInProcess(http.DefaultTransport, key, "")
	return err == nil
}

// clientConfig gathers the network client's configuration. Its error is a
// *configError.
func (inv *invocation) clientConfig() (apiclient.Config, error) {
	if inv.keyErr != nil {
		return apiclient.Config{}, inv.keyErr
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
		APIKey:    inv.apiKey,
		CAFile:    inv.env["CVERT_CA_FILE"],
		UserAgent: "cvert/" + buildVersion(),
	}, nil
}
