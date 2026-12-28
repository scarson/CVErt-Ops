// ABOUTME: Requests to the sign-in providers: the client for GitHub and Google, and the reading of answers and ID tokens.
// ABOUTME: An answer counts only with status 200 and one whole JSON value; errors for the log hold no whole answer.
package api

import (
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/scarson/cvert-ops/internal/notify"
	"github.com/scarson/cvert-ops/internal/store"
)

// providerTimeout bounds one request to GitHub or Google, from dial to the end of the
// response body.
const providerTimeout = 10 * time.Second

// providerMaxResponseBytes caps the body of one answer from a sign-in provider. It is one byte
// less than golang.org/x/oauth2 reads of a token response, so a longer one is an error there
// too: oauth2's own limit cuts it, and what is left can still parse.
const providerMaxResponseBytes = 1<<20 - 1

// newProviderClient returns the client for every request to GitHub and Google: the code
// exchange, GitHub's API, and Google's discovery document and keys. It follows no redirect,
// because the requests carry the client secret, the code or the person's token, and because
// the answer of another address is not the provider's.
func newProviderClient() *http.Client {
	return &http.Client{
		Timeout:       providerTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport:     notify.LimitResponseBody(http.DefaultTransport, providerMaxResponseBytes),
	}
}

// providerContext returns ctx carrying srv.providerClient under the key that both go-oidc and
// golang.org/x/oauth2 read their HTTP client from. Without one, both use http.DefaultClient,
// which has no time limit and follows redirects.
func (srv *Server) providerContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, oauth2.HTTPClient, srv.providerClient)
}

// getProviderJSON reads the JSON value a provider answers for GET url into dst. Only an answer
// with status 200 and an application/json body that holds exactly one value and names no
// member twice is accepted. Member names match case-sensitively.
func getProviderJSON(ctx context.Context, client *http.Client, url string, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req) //nolint:gosec // G704 false positive: url is the provider's API address, not user input
	if err != nil {
		return err
	}
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s answered status %d", req.URL.Path, resp.StatusCode)
	}
	contentType := resp.Header.Get("Content-Type")
	if mediaType, _, err := mime.ParseMediaType(contentType); err != nil || mediaType != "application/json" {
		return fmt.Errorf("GET %s answered content type %.100q", req.URL.Path, contentType)
	}
	if err := jsonv2.UnmarshalRead(resp.Body, dst); err != nil {
		return fmt.Errorf("GET %s: decode answer: %w", req.URL.Path, err)
	}
	return nil
}

// idTokenClaims reads the claims of idToken, whose signature is verified, into dst. Unlike
// idToken.Claims alone, it matches claim names case-sensitively and refuses a claim named twice
// and text that is not valid Unicode, so no other claim can stand in for one that dst names.
func idTokenClaims(idToken *oidc.IDToken, dst any) error {
	var claims json.RawMessage
	if err := idToken.Claims(&claims); err != nil {
		return err
	}
	return jsonv2.Unmarshal(claims, dst)
}

// providerEmail returns the address a provider gives without the spaces around it, or "" if it
// cannot be an account's address: over maxEmailLength characters, or with a control character.
func providerEmail(email string) string {
	email = store.TrimEmail(email)
	if utf8.RuneCountInString(email) > maxEmailLength || strings.ContainsFunc(email, unicode.IsControl) {
		return ""
	}
	return email
}

// maxLoggedText is how many bytes the log gets of a text that others chose and that can be long.
const maxLoggedText = 300

// cutForLog returns text, or the start of it when it is longer than maxLoggedText.
func cutForLog(text string) string {
	if len(text) <= maxLoggedText {
		return text
	}
	return strings.ToValidUTF8(text[:maxLoggedText], "") + "..."
}

// oidcError returns err, an error of go-oidc, for the log. The text of a failed fetch of a
// discovery document or key set holds the whole answer, so a long text is cut.
func oidcError(err error) error {
	text := err.Error()
	if len(text) <= maxLoggedText {
		return err
	}
	return errors.New(cutForLog(text))
}

// codeExchangeError returns err, the error of an oauth2 code exchange, for the log. The text of
// an oauth2.RetrieveError holds what the token endpoint answered, which can be a token or an
// echo of the request with its code and client secret, so only the status and the error code
// of such an answer are kept.
func codeExchangeError(err error) error {
	refused, ok := errors.AsType[*oauth2.RetrieveError](err)
	if !ok {
		return err
	}
	return fmt.Errorf("token endpoint answered status %d, error code %.100q", refused.Response.StatusCode, refused.ErrorCode)
}

// providerDisplayName returns the display name for the account of a person who signs up through
// a provider: name without control characters, or fallback if that is blank, cut to the length a
// name may have.
func providerDisplayName(name, fallback string) string {
	name = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, name)
	if name = strings.TrimSpace(name); name == "" {
		name = strings.TrimSpace(fallback)
	}
	return store.TruncateName(name)
}
