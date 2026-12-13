// ABOUTME: Throwaway test site that runs Chrome's Device Bound Session Credentials (DBSC) protocol on localhost.
// ABOUTME: Models the device-binding design spike's session rules and logs every DBSC exchange to a JSON-lines file.
package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"embed"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed index.html
var static embed.FS

const (
	accessCookie  = "access_token"
	refreshCookie = "refresh_token"
	registerPath  = "/dbsc/register"
	refreshPath   = "/dbsc/refresh"
)

// session is the prototype's stand-in for the design spike's browser_sessions row.
type session struct {
	ID               string    `json:"id"`
	Created          time.Time `json:"created"`
	RegChallenge     string    `json:"reg_challenge,omitempty"`
	RegAuthorization string    `json:"reg_authorization,omitempty"`
	Registered       bool      `json:"registered"` // key stored
	Confirmed        bool      `json:"confirmed"`  // first DBSC refresh succeeded; refresh tokens retired
	Ended            bool      `json:"ended"`
	Alg              string    `json:"alg,omitempty"`
	JWK              any       `json:"jwk,omitempty"`
	Challenge        string    `json:"challenge,omitempty"` // current refresh challenge
	DBSCRefreshes    int       `json:"dbsc_refreshes"`
	TokenRefreshes   int       `json:"token_refreshes"`
	key              any
}

type accessGrant struct {
	sid     string
	expires time.Time
}

type server struct {
	mu       sync.Mutex
	origin   string
	sessions map[string]*session
	access   map[string]accessGrant
	refresh  map[string]string // refresh token -> session id
	cfg      map[string]string
	log      *slog.Logger
}

// defaults lists every switch /admin/set accepts, with its default value.
var defaults = map[string]string{
	"offer":         "me",          // where registration is offered: me | signin | both | off
	"algs":          "ES256 RS256", // algorithm list in the registration header, in order
	"challenge":     "on",          // send challenge= in the registration header
	"authorization": "on",          // send authorization= in the registration header
	"aik":           "off",         // send aik_required=?1
	"reg":           "ok",          // registration response: ok | malformed | nosid | noscope | terminate | 500 | 400
	"reg_cookie":    "on",          // registration response also sets a fresh access cookie
	"refresh":       "ok",          // refresh response: ok | 500 | 429 | timeout | terminate | terminate-nosid | csd | 401
	"refresh_body":  "empty",       // successful refresh body: empty (no config change) | full (instructions again)
	"prechallenge":  "off",         // send the next challenge on every successful refresh
	"delay":         "0",           // seconds to wait before answering a refresh
	"timeout_s":     "35",          // seconds the refresh=timeout mode sleeps
	"access_ttl":    "60",          // access cookie Max-Age and server-side lifetime, seconds
	"secure":        "off",         // Secure attribute on cookies and in the credentials attributes
	"logout":        "plain",       // logout response: plain | csd (Clear-Site-Data: "cookies")
	// reg_lookup: how registration finds its session. authorization: from the proof's
	// authorization claim; cookie: from the access cookie, which a concurrent refresh
	// of an older session can overwrite.
	"reg_lookup": "authorization",
	// signin_ends_prior: sign-in ends the session named by the access cookie it receives,
	// so an older session's in-flight refresh is terminated instead of overwriting the cookie.
	"signin_ends_prior": "on",
}

func main() {
	port := flag.Int("port", 8743, "port to listen on, on 127.0.0.1")
	logDir := flag.String("logdir", "runs", "directory for the per-run JSON-lines log and the TLS certificate")
	useTLS := flag.Bool("tls", true, "serve HTTPS with a self-signed localhost certificate (Chrome ignores DBSC headers without valid TLS)")
	summarizePath := flag.String("summarize", "", "print a summary of this run log and exit")
	since := flag.String("since", "", "with -summarize: skip lines before this UTC time (HH:MM:SS)")
	flag.Parse()

	if *summarizePath != "" {
		if err := summarize(*summarizePath, *since, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	if err := os.MkdirAll(*logDir, 0o755); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	logPath := filepath.Join(*logDir, time.Now().UTC().Format("20060102T150405Z")+".jsonl")
	f, err := os.Create(logPath) //nolint:gosec // path built from a flag and a timestamp
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer func() { _ = f.Close() }()

	scheme := "http"
	if *useTLS {
		scheme = "https"
	}
	s := &server{
		origin:   fmt.Sprintf("%s://localhost:%d", scheme, *port),
		sessions: map[string]*session{},
		access:   map[string]accessGrant{},
		refresh:  map[string]string{},
		cfg:      map[string]string{},
		log:      slog.New(slog.NewJSONHandler(io.MultiWriter(f, os.Stdout), nil)),
	}
	for k, v := range defaults {
		s.cfg[k] = v
	}
	if *useTLS {
		defaults["secure"] = "on"
		s.cfg["secure"] = "on"
	}

	srv := &http.Server{
		Addr:              net.JoinHostPort("127.0.0.1", strconv.Itoa(*port)),
		Handler:           s.routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	if !*useTLS {
		s.log.Info("start", "origin", s.origin, "log", logPath)
		err = srv.ListenAndServe()
	} else {
		cert, spki, cerr := loadOrCreateCert(*logDir)
		if cerr != nil {
			s.log.Error("certificate", "err", cerr)
			os.Exit(1)
		}
		srv.TLSConfig = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
		s.log.Info("start", "origin", s.origin, "log", logPath, "spki", spki)
		err = srv.ListenAndServeTLS("", "")
	}
	if err != nil {
		s.log.Error("serve", "err", err)
		os.Exit(1)
	}
}

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.index)
	mux.HandleFunc("POST /auth/signin", s.signin)
	mux.HandleFunc("GET /auth/signin-redirect", s.signinRedirect)
	mux.HandleFunc("POST /auth/refresh", s.tokenRefresh)
	mux.HandleFunc("POST /auth/logout", s.logout)
	mux.HandleFunc("GET /api/me", s.me)
	mux.HandleFunc("GET /api/data", s.data)
	mux.HandleFunc("POST /api/write", s.write)
	mux.HandleFunc("POST /api/csd", s.csd)
	mux.HandleFunc("POST "+registerPath, s.register)
	mux.HandleFunc("POST "+refreshPath, s.dbscRefresh)
	mux.HandleFunc("POST /client-log", s.clientLog)
	mux.HandleFunc("GET /admin/set", s.adminSet)
	mux.HandleFunc("GET /admin/state", s.adminState)
	mux.HandleFunc("GET /admin/reset", s.adminReset)
	return s.logged(mux)
}

// ---- logging ----

type notesKey struct{}

type notes struct {
	mu    sync.Mutex
	items []any
}

// note attaches key/value pairs to the request's log line.
func note(r *http.Request, kv ...any) {
	if n, ok := r.Context().Value(notesKey{}).(*notes); ok {
		n.mu.Lock()
		n.items = append(n.items, kv...)
		n.mu.Unlock()
	}
}

type recorder struct {
	http.ResponseWriter
	status int
}

func (r *recorder) WriteHeader(code int) {
	if r.status == 0 {
		r.status = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *recorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(b)
}

func headerMap(h http.Header) map[string]string {
	m := map[string]string{}
	for k, v := range h {
		m[k] = strings.Join(v, " | ")
	}
	return m
}

func (s *server) logged(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		n := &notes{}
		r = r.WithContext(context.WithValue(r.Context(), notesKey{}, n))
		if tok := r.Header.Get("Secure-Session-Response"); tok != "" {
			h, p, err := decodeJWT(tok)
			note(r, "proof_header", h, "proof_payload", p, "proof_decode_err", errString(err))
		}
		if isUnsafe(r.Method) && hasCookie(r, accessCookie) && r.Header.Get("X-Requested-By") != "CVErt-Ops" {
			note(r, "csrfProtect_would_refuse", true)
		}
		rec := &recorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		if r.URL.Path == "/" || strings.HasPrefix(r.URL.Path, "/favicon") {
			return
		}
		n.mu.Lock()
		attrs := append([]any{
			"method", r.Method, "path", r.URL.Path, "query", r.URL.RawQuery,
			"status", rec.status, "ms", time.Since(start).Milliseconds(),
			"req", headerMap(r.Header), "resp", headerMap(rec.Header()),
		}, n.items...)
		n.mu.Unlock()
		s.log.Info("http", attrs...)
	})
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func isUnsafe(method string) bool {
	return method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions
}

func hasCookie(r *http.Request, name string) bool {
	_, err := r.Cookie(name)
	return err == nil
}

// ---- helpers ----

func randomToken() string {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func (s *server) cfgInt(k string) int {
	v, err := strconv.Atoi(s.cfg[k])
	if err != nil {
		return 0
	}
	return v
}

func (s *server) cookieAttrs(path string) string {
	a := "Path=" + path + "; HttpOnly; SameSite=Lax"
	if s.cfg["secure"] == "on" {
		a += "; Secure"
	}
	return a
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// setAccess issues an access cookie for sid. Caller holds s.mu.
func (s *server) setAccess(w http.ResponseWriter, sid string) {
	ttl := s.cfgInt("access_ttl")
	tok := randomToken()
	s.access[tok] = accessGrant{sid: sid, expires: time.Now().Add(time.Duration(ttl) * time.Second)}
	w.Header().Add("Set-Cookie", fmt.Sprintf("%s=%s; Max-Age=%d; %s", accessCookie, tok, ttl, s.cookieAttrs("/")))
}

// setRefresh issues a refresh-token cookie for sid. Caller holds s.mu.
func (s *server) setRefresh(w http.ResponseWriter, sid string) {
	tok := randomToken()
	s.refresh[tok] = sid
	w.Header().Add("Set-Cookie", fmt.Sprintf("%s=%s; Max-Age=604800; %s", refreshCookie, tok, s.cookieAttrs("/auth")))
}

// retireRefreshTokens deletes every refresh token of sid and clears the cookie. Caller holds s.mu.
func (s *server) retireRefreshTokens(w http.ResponseWriter, sid string) {
	for tok, id := range s.refresh {
		if id == sid {
			delete(s.refresh, tok)
		}
	}
	w.Header().Add("Set-Cookie", fmt.Sprintf("%s=; Max-Age=0; %s", refreshCookie, s.cookieAttrs("/auth")))
}

// sessionFromAccess returns the live session named by the request's access cookie. Caller holds s.mu.
func (s *server) sessionFromAccess(r *http.Request) (*session, string) {
	c, err := r.Cookie(accessCookie)
	if err != nil {
		return nil, "no access cookie"
	}
	g, ok := s.access[c.Value]
	if !ok {
		return nil, "unknown access token"
	}
	if time.Now().After(g.expires) {
		return nil, "access token expired"
	}
	sess := s.sessions[g.sid]
	if sess == nil || sess.Ended {
		return nil, "session ended"
	}
	return sess, ""
}

// registrationHeader builds Secure-Session-Registration for sess. Caller holds s.mu.
func (s *server) registrationHeader(sess *session) string {
	h := "(" + s.cfg["algs"] + `);path="` + registerPath + `"`
	if s.cfg["challenge"] == "on" {
		sess.RegChallenge = randomToken()
		h += `;challenge="` + sess.RegChallenge + `"`
	}
	if s.cfg["authorization"] == "on" {
		sess.RegAuthorization = "reg-" + sess.ID
		h += `;authorization="` + sess.RegAuthorization + `"`
	}
	if s.cfg["aik"] == "on" {
		h += ";aik_required=?1"
	}
	return h
}

func (s *server) offerRegistration(w http.ResponseWriter, r *http.Request, sess *session, where string) {
	o := s.cfg["offer"]
	if sess.Registered || o == "off" || (o != "both" && o != where) {
		return
	}
	h := s.registrationHeader(sess)
	w.Header().Set("Secure-Session-Registration", h)
	note(r, "offered_registration", h)
}

func (s *server) instructions(sid string) map[string]any {
	return map[string]any{
		"session_identifier": sid,
		"refresh_url":        refreshPath,
		"scope": map[string]any{
			"origin":       s.origin,
			"include_site": false,
			"scope_specification": []map[string]any{
				{"type": "exclude", "domain": "localhost", "path": "/admin"},
				{"type": "exclude", "domain": "localhost", "path": "/client-log"},
				{"type": "exclude", "domain": "localhost", "path": "/auth/signin"},
			},
		},
		"credentials": []map[string]any{
			{"type": "cookie", "name": accessCookie, "attributes": s.cookieAttrs("/")},
		},
	}
}

// challengeHeader issues a new refresh challenge for sess. Caller holds s.mu.
func challengeHeader(sess *session) string {
	sess.Challenge = randomToken()
	return `"` + sess.Challenge + `";id="` + sess.ID + `"`
}

// ---- handlers ----

func (s *server) index(w http.ResponseWriter, _ *http.Request) {
	b, err := static.ReadFile("index.html")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(b)
}

func (s *server) newSession(w http.ResponseWriter, r *http.Request) *session {
	if s.cfg["signin_ends_prior"] == "on" {
		if prior, _ := s.sessionFromAccess(r); prior != nil {
			prior.Ended = true
			note(r, "ended_prior_session", prior.ID)
		}
	}
	sess := &session{ID: "s-" + randomToken()[:12], Created: time.Now().UTC()}
	s.sessions[sess.ID] = sess
	s.setAccess(w, sess.ID)
	s.setRefresh(w, sess.ID)
	note(r, "new_session", sess.ID)
	return sess
}

func (s *server) signin(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := s.newSession(w, r)
	s.offerRegistration(w, r, sess, "signin")
	writeJSON(w, http.StatusOK, map[string]any{"sid": sess.ID})
}

func (s *server) signinRedirect(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := s.newSession(w, r)
	s.offerRegistration(w, r, sess, "signin")
	http.Redirect(w, r, "/?after=redirect", http.StatusFound)
}

// tokenRefresh is the unbound refresh-token path. A confirmed session refuses it.
func (s *server) tokenRefresh(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, err := r.Cookie(refreshCookie)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "no refresh cookie"})
		return
	}
	sid, ok := s.refresh[c.Value]
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unknown refresh token"})
		return
	}
	sess := s.sessions[sid]
	if sess == nil || sess.Ended || sess.Confirmed {
		note(r, "refused_reason", "session ended or confirmed")
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "refresh token refused"})
		return
	}
	delete(s.refresh, c.Value)
	sess.TokenRefreshes++
	s.setAccess(w, sid)
	s.setRefresh(w, sid)
	writeJSON(w, http.StatusOK, map[string]any{"sid": sid})
}

func (s *server) logout(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, reason := s.sessionFromAccess(r)
	if sess == nil {
		if c, err := r.Cookie(refreshCookie); err == nil {
			if sid, ok := s.refresh[c.Value]; ok {
				sess = s.sessions[sid]
			}
		}
	}
	if sess != nil {
		sess.Ended = true
		s.retireRefreshTokens(w, sess.ID)
		note(r, "ended_session", sess.ID)
	} else {
		note(r, "logout_unidentified", reason)
	}
	w.Header().Add("Set-Cookie", fmt.Sprintf("%s=; Max-Age=0; %s", accessCookie, s.cookieAttrs("/")))
	if s.cfg["logout"] == "csd" {
		w.Header().Set("Clear-Site-Data", `"cookies"`)
	}
	writeJSON(w, http.StatusOK, map[string]any{"identified": sess != nil})
}

func (s *server) me(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, reason := s.sessionFromAccess(r)
	if sess == nil {
		note(r, "unauthenticated", reason)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": reason})
		return
	}
	s.offerRegistration(w, r, sess, "me")
	writeJSON(w, http.StatusOK, sess)
}

func (s *server) data(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, reason := s.sessionFromAccess(r)
	if sess == nil {
		note(r, "unauthenticated", reason)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": reason})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sid": sess.ID, "time": time.Now().UTC()})
}

func (s *server) write(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Requested-By") != "CVErt-Ops" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "missing X-Requested-By"})
		return
	}
	s.data(w, r)
}

func (s *server) register(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	note(r, "sec_fetch_site", r.Header.Get("Sec-Fetch-Site"), "origin", r.Header.Get("Origin"))

	sess, reason := s.registrationSession(r)
	if sess == nil {
		note(r, "register_unidentified", reason)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": reason})
		return
	}
	switch s.cfg["reg"] {
	case "500":
		w.WriteHeader(http.StatusInternalServerError)
		return
	case "400":
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	res, err := verifyRegistration(r.Header.Get("Secure-Session-Response"), sess.RegChallenge, s.origin+registerPath)
	if err != nil {
		note(r, "proof_error", err.Error())
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	note(r, "proof_alg", res.Alg, "proof_aud_present", res.AudPresent, "proof_authorization", res.Authorization)
	if sess.RegAuthorization != "" && res.Authorization != sess.RegAuthorization {
		note(r, "authorization_mismatch", res.Authorization)
	}
	sess.Registered, sess.Alg, sess.JWK, sess.key = true, res.Alg, res.JWK, res.Key
	if s.cfg["reg_cookie"] == "on" {
		s.setAccess(w, sess.ID)
	}

	inst := s.instructions(sess.ID)
	switch s.cfg["reg"] {
	case "malformed":
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"session_identifier": "` + sess.ID + `", `))
		return
	case "nosid":
		delete(inst, "session_identifier")
	case "noscope":
		delete(inst, "scope")
	case "terminate":
		inst = map[string]any{"session_identifier": sess.ID, "continue": false}
	}
	writeJSON(w, http.StatusOK, inst)
}

// registrationSession finds the session a registration proof is for. Caller holds s.mu.
func (s *server) registrationSession(r *http.Request) (*session, string) {
	if s.cfg["reg_lookup"] == "cookie" {
		return s.sessionFromAccess(r)
	}
	_, payload, err := decodeJWT(r.Header.Get("Secure-Session-Response"))
	if err != nil {
		return nil, "undecodable proof: " + err.Error()
	}
	auth, _ := payload["authorization"].(string)
	for _, sess := range s.sessions {
		if auth != "" && sess.RegAuthorization == auth && !sess.Ended {
			return sess, ""
		}
	}
	return nil, "no live session for authorization " + strconv.Quote(auth)
}

// csd sends Clear-Site-Data: "cookies" and changes nothing on the server.
func (s *server) csd(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Clear-Site-Data", `"cookies"`)
	writeJSON(w, http.StatusOK, map[string]string{"cleared": "cookies"})
}

func (s *server) dbscRefresh(w http.ResponseWriter, r *http.Request) {
	if d := s.cfgIntLocked("delay"); d > 0 {
		note(r, "delayed_s", d)
		time.Sleep(time.Duration(d) * time.Second)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sid := r.Header.Get("Sec-Secure-Session-Id")
	note(r, "sec_fetch_site", r.Header.Get("Sec-Fetch-Site"), "origin", r.Header.Get("Origin"),
		"has_access_cookie", hasCookie(r, accessCookie))

	switch s.cfg["refresh"] {
	case "500":
		w.WriteHeader(http.StatusInternalServerError)
		return
	case "429":
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(http.StatusTooManyRequests)
		return
	case "401":
		w.WriteHeader(http.StatusUnauthorized)
		return
	case "timeout":
		s.mu.Unlock()
		time.Sleep(time.Duration(s.cfgIntLocked("timeout_s")) * time.Second)
		s.mu.Lock()
		w.WriteHeader(http.StatusInternalServerError)
		return
	case "terminate":
		writeJSON(w, http.StatusOK, map[string]any{"session_identifier": sid, "continue": false})
		return
	case "terminate-nosid":
		writeJSON(w, http.StatusOK, map[string]any{"continue": false})
		return
	case "csd":
		w.Header().Set("Clear-Site-Data", `"cookies"`)
		w.WriteHeader(http.StatusOK)
		return
	}

	sess := s.sessions[sid]
	if sess == nil || sess.Ended || !sess.Registered {
		note(r, "refresh_terminating", "unknown, ended or unregistered session")
		writeJSON(w, http.StatusOK, map[string]any{"session_identifier": sid, "continue": false})
		return
	}
	proof := r.Header.Get("Secure-Session-Response")
	// Challenges are one-time: with no outstanding challenge, any proof is a replay.
	if proof == "" || sess.Challenge == "" {
		if proof != "" {
			note(r, "proof_refused", "no outstanding challenge (replayed proof)")
		}
		w.Header().Set("Secure-Session-Challenge", challengeHeader(sess))
		w.WriteHeader(http.StatusForbidden)
		return
	}
	res, err := verifyProof(proof, sess.key, sess.Challenge, s.origin+refreshPath)
	if err != nil {
		note(r, "proof_error", err.Error())
		w.Header().Set("Secure-Session-Challenge", challengeHeader(sess))
		w.WriteHeader(http.StatusForbidden)
		return
	}
	note(r, "proof_alg", res.Alg, "proof_aud_present", res.AudPresent)
	sess.Challenge = ""
	sess.DBSCRefreshes++
	if !sess.Confirmed {
		sess.Confirmed = true
		s.retireRefreshTokens(w, sess.ID)
		note(r, "confirmed", sess.ID)
	}
	s.setAccess(w, sess.ID)
	if s.cfg["prechallenge"] == "on" {
		w.Header().Set("Secure-Session-Challenge", challengeHeader(sess))
	}
	if s.cfg["refresh_body"] == "full" {
		writeJSON(w, http.StatusOK, s.instructions(sess.ID))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
}

func (s *server) cfgIntLocked(k string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfgInt(k)
}

func (s *server) clientLog(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(io.LimitReader(r.Body, 8192))
	note(r, "client", string(b))
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) adminSet(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range r.URL.Query() {
		if _, ok := defaults[k]; !ok {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown switch " + k})
			return
		}
		s.cfg[k] = v[0]
	}
	writeJSON(w, http.StatusOK, s.cfg)
}

func (s *server) adminState(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := make([]string, 0, len(s.sessions))
	for id := range s.sessions {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return s.sessions[ids[i]].Created.Before(s.sessions[ids[j]].Created) })
	list := make([]*session, 0, len(ids))
	for _, id := range ids {
		list = append(list, s.sessions[id])
	}
	writeJSON(w, http.StatusOK, map[string]any{"cfg": s.cfg, "sessions": list, "refresh_tokens": len(s.refresh)})
}

func (s *server) adminReset(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions, s.access, s.refresh = map[string]*session{}, map[string]accessGrant{}, map[string]string{}
	for k, v := range defaults {
		s.cfg[k] = v
	}
	writeJSON(w, http.StatusOK, map[string]string{"reset": "ok"})
}
