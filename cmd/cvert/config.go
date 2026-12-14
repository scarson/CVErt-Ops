// ABOUTME: cvert's configuration: CVERT_URL or --url, CVERT_API_KEY or CVERT_API_KEY_FILE, and CVERT_CA_FILE.
// ABOUTME: The wrapper's constructor validates the URL, the key format and the CA file; this file only gathers them.
package main

import (
	"errors"
	"io/fs"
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
			// The OS error's text holds the path, which can be the key itself
			// when it was put in the wrong variable: only its kind is shown.
			return "", &configError{err: errors.New("CVERT_API_KEY_FILE " + fileErrorKind(err))}
		}
		return strings.TrimSpace(string(raw)), nil
	default:
		return "", &configError{err: errors.New("set CVERT_API_KEY, or CVERT_API_KEY_FILE naming a file that holds the key")}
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

// minSecretLength is the shortest supplied value the final check of both
// streams compares: a shorter one would withhold unrelated output, and every
// diagnostic about the key is a fixed sentence that never repeats it.
const minSecretLength = 8

// suppliedSecrets returns the credential-like values the configuration
// supplied, whether or not the client would accept them: both key settings as
// given, and the key loaded from the file.
func suppliedSecrets(env map[string]string, loaded string) []string {
	var out []string
	for _, v := range []string{env["CVERT_API_KEY"], env["CVERT_API_KEY_FILE"], loaded} {
		if len(v) >= minSecretLength {
			out = append(out, v)
		}
	}
	return out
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
