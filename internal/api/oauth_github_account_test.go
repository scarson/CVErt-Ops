// ABOUTME: Integration tests of which answers of the GitHub API the sign-in callback takes as a person's account.
// ABOUTME: A simulated GitHub answers GET /user and GET /user/emails; the handler, store and database are real.
package api

import (
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/scarson/cvert-ops/internal/testutil"
)

const (
	gitHubAccessToken = "gho_test_access_token"
	gitHubUserJSON    = `{"id":12345,"login":"testghuser","name":"Test GitHub User"}`
	gitHubEmailsJSON  = `[{"email":"ghuser@example.com","primary":true,"verified":true}]`
)

// answer returns a handler that answers status with body as JSON.
func answer(status int, body string) http.HandlerFunc {
	return answerAs(status, "application/json; charset=utf-8", body)
}

func answerAs(status int, contentType, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", contentType)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
}

// answerCutShort answers 200 and closes the connection after the first half of body.
func answerCutShort(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", fmt.Sprint(len(body)))
		_, _ = w.Write([]byte(body[:len(body)/2]))
	}
}

// gitHubAPI is a simulated GitHub. A nil handler answers as GitHub does for the account
// 12345 with a verified primary address.
type gitHubAPI struct {
	token, user, emails http.HandlerFunc
}

// newSignIn returns a test server that signs in through g.
func (g gitHubAPI) newSignIn(t *testing.T) *providerSignIn {
	t.Helper()
	mux := http.NewServeMux()
	for path, handler := range map[string]struct{ set, usual http.HandlerFunc }{
		"/login/oauth/access_token": {g.token, answer(http.StatusOK, `{"access_token":"`+gitHubAccessToken+`","token_type":"bearer","scope":"user:email"}`)},
		"/user":                     {g.user, answer(http.StatusOK, gitHubUserJSON)},
		"/user/emails":              {g.emails, answer(http.StatusOK, gitHubEmailsJSON)},
	} {
		if handler.set == nil {
			handler.set = handler.usual
		}
		mux.HandleFunc(path, handler.set)
	}
	gitHub := httptest.NewServer(mux)
	t.Cleanup(gitHub.Close)

	db := testutil.NewTestDB(t)
	srv, ts := newGitHubTestServer(t, db, gitHub)
	return &providerSignIn{
		srv: srv, ts: ts, db: db,
		initPath:       "/api/v1/auth/oauth/github",
		callbackPath:   "/api/v1/auth/oauth/github/callback",
		providerKey:    "github",
		providerUserID: "12345",
		authorizeURL:   srv.ghOAuth.Endpoint.AuthURL,
		rootLocation:   "http://localhost:5173/",
	}
}

// signInRows counts the rows a sign-in can create.
type signInRows struct{ users, identities, orgs, sessions int }

func (p *providerSignIn) rows(t *testing.T) signInRows {
	t.Helper()
	var n signInRows
	if err := p.db.Pool().QueryRow(t.Context(),
		`SELECT (SELECT count(*) FROM users), (SELECT count(*) FROM user_identities),
			(SELECT count(*) FROM organizations), (SELECT count(*) FROM browser_sessions)`,
	).Scan(&n.users, &n.identities, &n.orgs, &n.sessions); err != nil {
		t.Fatalf("count rows: %v", err)
	}
	return n
}

// requireRefused runs the provider flow and fails the test unless the callback answers status
// with a page that says message and leads back to the sign-in page, sets no session cookie, and
// creates no user, identity, org or session.
func (p *providerSignIn) requireRefused(t *testing.T, status int, message string) {
	t.Helper()
	before := p.rows(t)
	resp := p.runFlow(t, newSignInClient(t))
	defer resp.Body.Close() //nolint:errcheck
	p.requireSignInErrorPage(t, resp, status, message)
	for _, name := range []string{"access_token", "refresh_token", "mfa_pending_token"} {
		if liveCookieValue(resp, name) != "" {
			t.Errorf("the callback set the %s cookie", name)
		}
	}
	if after := p.rows(t); after != before {
		t.Errorf("rows after the callback = %+v, want %+v as before it", after, before)
	}
}

// requireSignInErrorPage fails the test unless resp has status and is an HTML page that says
// message and links to the sign-in page.
func (p *providerSignIn) requireSignInErrorPage(t *testing.T, resp *http.Response, status int, message string) {
	t.Helper()
	requireBrowserErrorPage(t, p.srv, resp.StatusCode, resp.Header, string(readAll(t, resp)), status, message, "/login")
}

// requireBrowserErrorPage fails the test unless an answer has wantStatus and is an HTML page that
// says message and links to the page of the web app at path.
func requireBrowserErrorPage(t *testing.T, srv *Server, status int, header http.Header, body string, wantStatus int, message, path string) {
	t.Helper()
	if status != wantStatus || !strings.Contains(body, "<p>"+html.EscapeString(message)+"</p>") {
		t.Errorf("answer = %d %q, want %d and a page that says %q", status, body, wantStatus, message)
	}
	if got := header.Get("Content-Type"); got != "text/html; charset=utf-8" {
		t.Errorf("Content-Type = %q, want text/html; charset=utf-8", got)
	}
	if link := `<a href="` + srv.frontendURL(t.Context(), path, nil) + `">`; !strings.Contains(body, link) {
		t.Errorf("the page %q has no link %s", body, link)
	}
	// The page's own address holds the authorization code.
	if got := header.Get("Referrer-Policy"); got != "no-referrer" {
		t.Errorf("Referrer-Policy = %q, want no-referrer", got)
	}
}

// TestGitHubCallback_AnswerWithoutAccount covers answers of GET /user that name no account,
// for a person whose addresses GitHub does give.
func TestGitHubCallback_AnswerWithoutAccount(t *testing.T) {
	t.Parallel()
	padded := `{"id":12345,"login":"testghuser","bio":"` + strings.Repeat("x", 1<<20) + `"}`
	for name, user := range map[string]http.HandlerFunc{
		"server error":          answer(http.StatusInternalServerError, `{"message":"Server Error"}`),
		"server error, account": answer(http.StatusBadGateway, gitHubUserJSON),
		"rate limit":            answer(http.StatusForbidden, `{"message":"API rate limit exceeded"}`),
		"bad credentials":       answer(http.StatusUnauthorized, `{"message":"Bad credentials"}`),
		"another success":       answer(http.StatusAccepted, gitHubUserJSON),
		"error with status 200": answer(http.StatusOK, `{"message":"API rate limit exceeded"}`),
		"HTML page":             answerAs(http.StatusOK, "text/html", "<html>Unicorn!</html>"),
		"account sent as HTML":  answerAs(http.StatusOK, "text/html", gitHubUserJSON),
		"no content type":       answerAs(http.StatusOK, "", gitHubUserJSON),
		"empty body":            answer(http.StatusOK, ""),
		"cut short":             answerCutShort(gitHubUserJSON),
		"over 1 MiB":            answer(http.StatusOK, padded),
		"over 1 MiB of space":   answer(http.StatusOK, gitHubUserJSON+strings.Repeat(" ", 1<<20)),
		"two values":            answer(http.StatusOK, gitHubUserJSON+gitHubUserJSON),
		"null":                  answer(http.StatusOK, "null"),
		"empty object":          answer(http.StatusOK, "{}"),
		"list":                  answer(http.StatusOK, "["+gitHubUserJSON+"]"),
		"two IDs":               answer(http.StatusOK, `{"id":12345,"login":"testghuser","id":67890}`),
		"ID null":               answer(http.StatusOK, `{"id":null,"login":"testghuser"}`),
		"ID zero":               answer(http.StatusOK, `{"id":0,"login":"testghuser"}`),
		"ID negative":           answer(http.StatusOK, `{"id":-12345,"login":"testghuser"}`),
		"ID a string":           answer(http.StatusOK, `{"id":"12345","login":"testghuser"}`),
		"ID a fraction":         answer(http.StatusOK, `{"id":12345.5,"login":"testghuser"}`),
		"ID over int64":         answer(http.StatusOK, `{"id":9223372036854775808,"login":"testghuser"}`),
		"ID under another name": answer(http.StatusOK, `{"ID":12345,"login":"testghuser"}`),
		"no login":              answer(http.StatusOK, `{"id":12345,"name":"Test GitHub User"}`),
		"login of only spaces":  answer(http.StatusOK, `{"id":12345,"login":"  "}`),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			gitHubAPI{user: user}.newSignIn(t).requireRefused(t, http.StatusBadGateway, gitHubAccountUnread)
		})
	}
}

// TestGitHubCallback_AnswerWithoutAddresses is TestGitHubCallback_AnswerWithoutAccount for
// GET /user/emails, for a person whose account GitHub does give.
func TestGitHubCallback_AnswerWithoutAddresses(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		emails  http.HandlerFunc
		status  int
		message string
	}{
		"server error":         {answer(http.StatusInternalServerError, gitHubEmailsJSON), http.StatusBadGateway, gitHubAccountUnread},
		"rate limit":           {answer(http.StatusForbidden, `{"message":"API rate limit exceeded"}`), http.StatusBadGateway, gitHubAccountUnread},
		"not found":            {answer(http.StatusNotFound, "[]"), http.StatusBadGateway, gitHubAccountUnread},
		"object":               {answer(http.StatusOK, `{"message":"error"}`), http.StatusBadGateway, gitHubAccountUnread},
		"cut short":            {answerCutShort(gitHubEmailsJSON), http.StatusBadGateway, gitHubAccountUnread},
		"address named twice":  {answer(http.StatusOK, `[{"email":"a@example.com","email":"b@example.com","primary":true,"verified":true}]`), http.StatusBadGateway, gitHubAccountUnread},
		"null":                 {answer(http.StatusOK, "null"), http.StatusBadRequest, "no verified primary email on GitHub account"},
		"primary not verified": {answer(http.StatusOK, `[{"email":"a@example.com","primary":true,"verified":false},{"email":"b@example.com","primary":false,"verified":true}]`), http.StatusBadRequest, "no verified primary email on GitHub account"},
		"address of spaces":    {answer(http.StatusOK, `[{"email":"  ","primary":true,"verified":true}]`), http.StatusBadRequest, "no verified primary email on GitHub account"},
		"address too long":     {answer(http.StatusOK, `[{"email":"`+tooLongEmail+`","primary":true,"verified":true}]`), http.StatusBadRequest, "no verified primary email on GitHub account"},
		"address with NUL":     {answer(http.StatusOK, `[{"email":"a\u0000@example.com","primary":true,"verified":true}]`), http.StatusBadRequest, "no verified primary email on GitHub account"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			gitHubAPI{emails: c.emails}.newSignIn(t).requireRefused(t, c.status, c.message)
		})
	}
}

// TestGitHubCallback_TwoPeopleWithoutAnAccount signs in two people, each with an address of
// their own, for whom GET /user fails. Neither gets a session, so neither gets the other's.
func TestGitHubCallback_TwoPeopleWithoutAnAccount(t *testing.T) {
	t.Parallel()
	var person atomic.Int32
	p := gitHubAPI{
		user: answer(http.StatusForbidden, `{"message":"API rate limit exceeded"}`),
		emails: func(w http.ResponseWriter, r *http.Request) {
			answer(http.StatusOK, fmt.Sprintf(`[{"email":"person%d@example.com","primary":true,"verified":true}]`, person.Load()))(w, r)
		},
	}.newSignIn(t)
	for i := range int32(2) {
		person.Store(i + 1)
		p.requireRefused(t, http.StatusBadGateway, gitHubAccountUnread)
	}
}

// TestGitHubCallback_FailedAnswerKeepsAccount covers a person with an account, for whom
// GET /user fails once: no session, the account and its identity stay as they are, and the
// next sign-in works.
func TestGitHubCallback_FailedAnswerKeepsAccount(t *testing.T) {
	t.Parallel()
	var failing atomic.Bool
	p := gitHubAPI{user: func(w http.ResponseWriter, r *http.Request) {
		if failing.Load() {
			answer(http.StatusServiceUnavailable, `{"message":"Service Unavailable"}`)(w, r)
			return
		}
		answer(http.StatusOK, gitHubUserJSON)(w, r)
	}}.newSignIn(t)
	user := p.newLinkedUser(t, "linked@example.com", "")

	failing.Store(true)
	p.requireRefused(t, http.StatusBadGateway, gitHubAccountUnread)

	failing.Store(false)
	resp := p.signIn(t, newSignInClient(t))
	resp.Body.Close() //nolint:errcheck,gosec // G104
	p.requireFullSession(t, resp, user.ID)
}

// TestGitHubCallback_RedirectNotFollowed covers a redirect of each request the callback sends.
// The request carries the client secret or the person's token, and the answer of another
// address is not GitHub's.
func TestGitHubCallback_RedirectNotFollowed(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		redirects func(g *gitHubAPI, to http.HandlerFunc)
		body      string
		status    int
		message   string
	}{
		"token":  {func(g *gitHubAPI, to http.HandlerFunc) { g.token = to }, `{"access_token":"other","token_type":"bearer"}`, http.StatusBadRequest, "authentication failed"},
		"user":   {func(g *gitHubAPI, to http.HandlerFunc) { g.user = to }, gitHubUserJSON, http.StatusBadGateway, gitHubAccountUnread},
		"emails": {func(g *gitHubAPI, to http.HandlerFunc) { g.emails = to }, gitHubEmailsJSON, http.StatusBadGateway, gitHubAccountUnread},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var reached atomic.Int32
			other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reached.Add(1)
				answer(http.StatusOK, c.body)(w, r)
			}))
			t.Cleanup(other.Close)
			var g gitHubAPI
			c.redirects(&g, http.RedirectHandler(other.URL, http.StatusTemporaryRedirect).ServeHTTP)
			g.newSignIn(t).requireRefused(t, c.status, c.message)
			if n := reached.Load(); n != 0 {
				t.Errorf("the redirect's target got %d requests, want none", n)
			}
		})
	}
}

// TestGitHubCallback_NoAnswer covers a GitHub that accepts the request and does not answer, or
// stops within its answer.
func TestGitHubCallback_NoAnswer(t *testing.T) {
	t.Parallel()
	for name, user := range map[string]http.HandlerFunc{
		"nothing": func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() },
		"part of the body": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(gitHubUserJSON[:10]))
			_ = http.NewResponseController(w).Flush()
			<-r.Context().Done()
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := gitHubAPI{user: user}.newSignIn(t)
			if p.srv.providerClient.Timeout != providerTimeout {
				t.Errorf("time limit = %s, want %s", p.srv.providerClient.Timeout, providerTimeout)
			}
			p.srv.providerClient.Timeout = 200 * time.Millisecond
			p.requireRefused(t, http.StatusBadGateway, gitHubAccountUnread)
		})
	}
}

// TestGitHubCallback_TokenAnswerTooLarge covers an answer of the code exchange over the size
// limit, in the form encoding GitHub uses. The part within the limit would parse.
func TestGitHubCallback_TokenAnswerTooLarge(t *testing.T) {
	t.Parallel()
	form := "access_token=" + gitHubAccessToken + "&token_type=bearer&scope=" + strings.Repeat("x", 1<<20)
	gitHubAPI{token: answerAs(http.StatusOK, "application/x-www-form-urlencoded", form)}.newSignIn(t).
		requireRefused(t, http.StatusBadRequest, "authentication failed")
}

// TestGitHubCallback_AddressChosen signs up with the first address that is both primary and
// verified.
func TestGitHubCallback_AddressChosen(t *testing.T) {
	t.Parallel()
	p := gitHubAPI{emails: answer(http.StatusOK, `[
		{"email":"other@example.com","primary":false,"verified":true},
		{"email":"unverified@example.com","primary":true,"verified":false},
		{"email":" chosen@example.com ","primary":true,"verified":true},
		{"email":"later@example.com","primary":true,"verified":true}]`)}.newSignIn(t)
	p.signIn(t, newSignInClient(t)).Body.Close() //nolint:errcheck,gosec // G104
	user, err := p.db.GetUserByProviderID(t.Context(), "github", "12345")
	if err != nil || user == nil || user.Email != "chosen@example.com" {
		t.Errorf("GetUserByProviderID = %+v, %v; want the user with chosen@example.com", user, err)
	}
}

// TestGitHubCallback_FailureLog checks the log record of a refused answer: it says what GitHub
// answered and holds no token, secret or code. Not parallel: it replaces the default logger.
func TestGitHubCallback_FailureLog(t *testing.T) {
	const secretInBody = "ghs_secret_in_the_answer" //nolint:gosec // G101 false positive: no credential
	for name, c := range map[string]struct {
		gitHub  gitHubAPI
		status  int
		message string
		log     string
		want    []string
	}{
		"rate limit": {
			gitHubAPI{user: answer(http.StatusForbidden, `{"message":"`+secretInBody+`"}`)},
			http.StatusBadGateway, gitHubAccountUnread, "github oauth: read account", []string{"403", "/user"},
		},
		"token at its end": {
			gitHubAPI{
				token: func(w http.ResponseWriter, r *http.Request) {
					if r.FormValue("grant_type") == "refresh_token" {
						answer(http.StatusBadRequest, `{"refresh_token":"`+secretInBody+`"}`)(w, r)
						return
					}
					answer(http.StatusOK, `{"access_token":"`+gitHubAccessToken+`","token_type":"bearer","expires_in":1,"refresh_token":"`+secretInBody+`"}`)(w, r)
				},
				user: answer(http.StatusUnauthorized, `{}`),
			},
			http.StatusBadGateway, gitHubAccountUnread, "github oauth: read account", []string{"401", "/user"},
		},
		"code exchange": {
			gitHubAPI{token: answer(http.StatusInternalServerError, `{"access_token":"`+secretInBody+`"}`)},
			http.StatusBadRequest, "authentication failed", "github oauth: exchange code", []string{"500"},
		},
		"code refused": {
			gitHubAPI{token: answer(http.StatusOK, `{"error":"bad_verification_code","error_description":"`+secretInBody+`"}`)},
			http.StatusBadRequest, "authentication failed", "github oauth: exchange code", []string{"200", "bad_verification_code"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)
			c.gitHub.newSignIn(t).requireRefused(t, c.status, c.message)
			records := logs.JSONRecords(t, "level", "ERROR")
			if len(records) != 1 || records[0]["msg"] != c.log {
				t.Fatalf("ERROR log records = %v, want one %q", records, c.log)
			}
			for _, want := range c.want {
				if got := fmt.Sprint(records[0]["error"]); !strings.Contains(got, want) {
					t.Errorf("logged error = %q, want it to hold %q", got, want)
				}
			}
			for _, secret := range []string{secretInBody, gitHubAccessToken, "test-gh-secret", "fake-code"} {
				if strings.Contains(logs.String(), secret) {
					t.Errorf("the log holds %q:\n%s", secret, logs.String())
				}
			}
		})
	}
}

// TestGitHubCallback_LargestID signs in the account with the largest ID GitHub's int64 holds.
func TestGitHubCallback_LargestID(t *testing.T) {
	t.Parallel()
	p := gitHubAPI{user: answer(http.StatusOK, `{"id":9223372036854775807,"login":"last"}`)}.newSignIn(t)
	p.signIn(t, newSignInClient(t)).Body.Close() //nolint:errcheck,gosec // G104
	user, err := p.db.GetUserByProviderID(t.Context(), "github", "9223372036854775807")
	if err != nil || user == nil || user.DisplayName != "last" {
		t.Errorf("GetUserByProviderID = %+v, %v; want the user named last", user, err)
	}
}
