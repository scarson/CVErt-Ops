// ABOUTME: The MCP endpoint's in-process transport: hands the API client's requests to the server's
// ABOUTME: own router as new inner requests, admits only the tools' operations, and bounds each response.
package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/apiclient"
)

// mcpTransportRoutes is every request the MCP tools may make, as method and normalised route
// pattern (matchedRoutePattern), with the operation it is. Anything else is refused before
// it reaches a handler: the CLI-only operations, the endpoint itself, admin routes.
var mcpTransportRoutes = map[string]apiclient.Operation{
	"GET /api/v1/whoami":                                           apiclient.OpWhoami,
	"GET /api/v1/cves":                                             apiclient.OpListCVEs,
	"GET /api/v1/cves/{cve_id}":                                    apiclient.OpGetCVE,
	"GET /api/v1/cves/{cve_id}/fix-status":                         apiclient.OpGetCVEFixStatus,
	"POST /api/v1/orgs/{org_id}/check":                             apiclient.OpCheckComponents,
	"GET /api/v1/orgs/{org_id}/alert-events":                       apiclient.OpListAlertEvents,
	"GET /api/v1/orgs/{org_id}/watchlists":                         apiclient.OpListWatchlists,
	"GET /api/v1/orgs/{org_id}/watchlists/{id}/items":              apiclient.OpListWatchlistItems,
	"POST /api/v1/orgs/{org_id}/watchlists/{id}/items":             apiclient.OpCreateWatchlistItem,
	"DELETE /api/v1/orgs/{org_id}/watchlists/{id}/items/{item_id}": apiclient.OpDeleteWatchlistItem,
	"GET /api/v1/orgs/{org_id}/alert-rules":                        apiclient.OpListAlertRules,
	"POST /api/v1/orgs/{org_id}/alert-rules/validate":              apiclient.OpValidateAlertRule,
	"POST /api/v1/orgs/{org_id}/alert-rules/dry-run":               apiclient.OpDryRunUnsavedAlertRule,
	"POST /api/v1/orgs/{org_id}/alert-rules/{id}/dry-run":          apiclient.OpDryRunAlertRule,
}

// errMCPHandlerPanicked reports that the handler of an inner request panicked after it had
// committed a status. chi's Recoverer then tries to write a 500, which cannot replace the
// committed status, so the bytes written before the panic could read as a whole answer; they
// are never returned, and the client never sends the request again.
var errMCPHandlerPanicked = errors.New("the API handler failed after it began its response")

// errMCPHandlerAborted reports that the handler of an inner request aborted
// (http.ErrAbortHandler) before writing a whole response. It is not a network failure, so
// the client never sends the request again, and no partial body is returned.
var errMCPHandlerAborted = errors.New("the API handler aborted its response")

// mcpTransport is the http.RoundTripper of one MCP request's API client. It hands each
// request to the server's router in the same process, as a new inner request that carries
// the caller's key and the outer request's forwarding facts, and nothing else of it.
type mcpTransport struct {
	root     *chi.Mux     // matches each request's route, as the key scope check does
	dispatch http.Handler // serves admitted requests: root in production
	routes   map[string]apiclient.Operation
	orgID    uuid.UUID // the authenticated key's org; another org's routes are refused
	// limit returns the most body bytes the client accepts for op.
	limit func(op apiclient.Operation) int64
	// now reads the clock that decides whether a deadline has passed.
	now func() time.Time

	outer         context.Context // cancellation only: no value of it reaches the inner request
	authorization string
	remoteAddr    string
	forwardedFor  []string
	forwardedProt []string
	tls           *tls.ConnectionState
	requestID     string

	// dispatched is set when a request is handed to the router, whose handlers charge for it.
	dispatched atomic.Bool
}

// newMCPTransport returns the transport for one MCP request, outer, made with the key of
// orgID. It keeps outer's cancellation, its Authorization header, peer address, forwarding
// headers and TLS state, and its request ID, also when the server generated the ID.
func newMCPTransport(root *chi.Mux, dispatch http.Handler, outer *http.Request, orgID uuid.UUID) *mcpTransport {
	return &mcpTransport{
		root:          root,
		dispatch:      dispatch,
		routes:        mcpTransportRoutes,
		orgID:         orgID,
		limit:         apiclient.Operation.ResponseLimit,
		now:           time.Now,
		outer:         outer.Context(),
		authorization: outer.Header.Get("Authorization"),
		remoteAddr:    outer.RemoteAddr,
		forwardedFor:  outer.Header.Values("X-Forwarded-For"),
		forwardedProt: outer.Header.Values("X-Forwarded-Proto"),
		tls:           outer.TLS,
		requestID:     middleware.GetReqID(outer.Context()),
	}
}

// RoundTrip dispatches req when its method and route are admitted, and returns the
// handler's response cut one byte past the operation's limit, without an error: the client's
// own bounded read then sees a body over the limit and refuses it, as it would refuse a
// network response, and never sends the request again. Below the limit it returns an error
// instead of the response when the handler aborted or panicked after committing a status, or
// when the attempt or the MCP request ended while the handler ran.
func (t *mcpTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		defer req.Body.Close() //nolint:errcheck // an in-memory body the client built
	}
	op, err := t.admit(req)
	if err != nil {
		return nil, err
	}
	if err := req.Context().Err(); err != nil {
		return nil, err
	}
	if err := t.outer.Err(); err != nil {
		return nil, fmt.Errorf("the MCP request ended: %w", err)
	}

	// A clean context: the inner request must not see the outer chi route context, which
	// would route it with the outer path, nor the outer authentication values. Only the
	// deadline and the two cancellations are carried.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if d, ok := earliestDeadline(req.Context(), t.outer); ok {
		var cancelDeadline context.CancelFunc
		ctx, cancelDeadline = context.WithDeadline(ctx, d)
		defer cancelDeadline()
	}
	stopAttempt := context.AfterFunc(req.Context(), cancel)
	defer stopAttempt()
	stopOuter := context.AfterFunc(t.outer, cancel)
	defer stopOuter()

	w := newBoundedResponseWriter(t.limit(op)+1, cancel)
	dispatch := &innerDispatch{w: w}
	inner, err := t.innerRequest(context.WithValue(ctx, innerDispatchKey{}, dispatch), req)
	if err != nil {
		return nil, err
	}
	t.dispatched.Store(true)
	aborted := serveRecoveringAbort(t.dispatch, w, inner)
	switch {
	case w.overLimit():
		// Reaching the cap cancelled the inner dispatch on purpose: the over-limit answer
		// stands, for the client to refuse by its size.
		return w.response(req), nil
	case aborted:
		return nil, errMCPHandlerAborted
	case dispatch.panickedAfterCommit.Load():
		return nil, errMCPHandlerPanicked
	}
	// A handler that finished after the attempt ended, or after the MCP request ended, wrote
	// an answer nobody waits for: report the end, not the late answer.
	if err := req.Context().Err(); err != nil {
		return nil, err
	}
	if err := t.outer.Err(); err != nil {
		return nil, fmt.Errorf("the MCP request ended: %w", err)
	}
	// The clock can reach the earliest deadline before either context's timer publishes it.
	if d, ok := earliestDeadline(req.Context(), t.outer); ok && !t.now().Before(d) {
		return nil, context.DeadlineExceeded
	}
	return w.response(req), nil
}

// innerDispatchKey is the context key of an inner request's innerDispatch.
type innerDispatchKey struct{}

// innerDispatch is what the transport learns of one inner request while it is served.
type innerDispatch struct {
	w *boundedResponseWriter
	// panickedAfterCommit is set when the handler panicked after a status was committed.
	panickedAfterCommit atomic.Bool
}

// markInnerDispatchPanic records, for an inner request of the MCP transport, a panic that
// happens after the response's status is committed, then panics again with the same value.
// It is registered on the root router immediately after chi's Recoverer, so the transport
// learns of the panic from its own marker, whatever the recovery middleware then writes.
// Every other request passes through it unchanged.
func markInnerDispatchPanic(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dispatch, ok := r.Context().Value(innerDispatchKey{}).(*innerDispatch)
		if !ok {
			next.ServeHTTP(w, r)
			return
		}
		defer func() {
			if v := recover(); v != nil {
				if dispatch.w.committedStatus() {
					dispatch.panickedAfterCommit.Store(true)
				}
				panic(v)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// admit returns the operation req is, or an error when its method and matched route are not
// admitted, or name another org.
func (t *mcpTransport) admit(req *http.Request) (apiclient.Operation, error) {
	pattern, ok := matchedRoutePattern(t.root, req)
	if !ok {
		return "", fmt.Errorf("the MCP tools may not call %s %s: no route matches", req.Method, req.URL.Path)
	}
	op, ok := t.routes[req.Method+" "+pattern]
	if !ok {
		return "", fmt.Errorf("the MCP tools may not call %s %s", req.Method, pattern)
	}
	if orgParam, ok := routeParam(t.root, req, "org_id"); ok && orgParam != t.orgID.String() {
		return "", fmt.Errorf("the MCP tools may call %s only in the key's own org", pattern)
	}
	return op, nil
}

// routeParam returns the URL parameter name of the route the root router matches for req.
func routeParam(root *chi.Mux, req *http.Request, name string) (string, bool) {
	path := req.URL.RawPath
	if path == "" {
		path = req.URL.Path
	}
	rctx := chi.NewRouteContext()
	if root.Find(rctx, req.Method, path) == "" {
		return "", false
	}
	for i, key := range rctx.URLParams.Keys {
		if key == name {
			return rctx.URLParams.Values[i], true
		}
	}
	return "", false
}

// innerRequest builds the request the router serves: req's method, path, query and body,
// the caller's Authorization header, the API media headers, and the outer request's peer
// address, forwarding headers, TLS state and request ID.
func (t *mcpTransport) innerRequest(ctx context.Context, req *http.Request) (*http.Request, error) {
	u := &url.URL{Path: req.URL.Path, RawPath: req.URL.RawPath, RawQuery: req.URL.RawQuery}
	body := req.Body
	if body == nil {
		body = http.NoBody
	}
	inner, err := http.NewRequestWithContext(ctx, req.Method, u.String(), body)
	if err != nil {
		return nil, fmt.Errorf("build the inner request: %w", err)
	}
	inner.URL = u
	inner.RequestURI = u.RequestURI()
	inner.Host = req.URL.Host
	inner.ContentLength = req.ContentLength
	inner.RemoteAddr = t.remoteAddr
	inner.TLS = t.tls
	inner.Header = http.Header{}
	inner.Header.Set("Authorization", t.authorization)
	for _, h := range []string{"Accept", "Content-Type"} {
		if v := req.Header.Values(h); len(v) > 0 {
			inner.Header[h] = v
		}
	}
	if len(t.forwardedFor) > 0 {
		inner.Header["X-Forwarded-For"] = t.forwardedFor
	}
	if len(t.forwardedProt) > 0 {
		inner.Header["X-Forwarded-Proto"] = t.forwardedProt
	}
	if t.requestID != "" {
		inner.Header.Set(middleware.RequestIDHeader, t.requestID)
	}
	return inner, nil
}

// earliestDeadline returns the earlier of the two contexts' deadlines.
func earliestDeadline(a, b context.Context) (time.Time, bool) {
	da, okA := a.Deadline()
	db, okB := b.Deadline()
	switch {
	case okA && okB:
		if db.Before(da) {
			return db, true
		}
		return da, true
	case okA:
		return da, true
	default:
		return db, okB
	}
}

// serveRecoveringAbort serves r with h and reports whether h aborted with
// http.ErrAbortHandler. chi's Recoverer turns any other panic into a 500 and re-panics only
// that value; here the dispatch runs in a goroutine of the MCP SDK, not of the HTTP server,
// which would otherwise be what recovers it. Any other panic is not recovered.
func serveRecoveringAbort(h http.Handler, w http.ResponseWriter, r *http.Request) (aborted bool) {
	defer func() {
		if v := recover(); v != nil {
			if v != http.ErrAbortHandler { //nolint:errorlint // recover returns the value panic was given
				panic(v)
			}
			aborted = true
		}
	}()
	h.ServeHTTP(w, r)
	return false
}

// boundedResponseWriter buffers a handler's response up to a cap: the operation's limit plus
// one byte, so a body over the limit still reads as over it. The cap bounds this buffer, not
// the handler: both response paths of the API marshal the whole value before the first write
// (writeEncoded, and huma's own encoding), so the handler holds it in memory either way.
//
//   - The buffer grows with the writes; nothing is allocated at the cap in advance.
//   - The first status, and the headers at that moment, are committed; a write with no status
//     commits 200; a later WriteHeader changes nothing (huma tries 499 after a failed write).
//   - Once the cap is reached it discards further bytes and reports them written, so the
//     handler logs no write failure for an expected refusal, and it cancels the inner
//     dispatch only. The buffered body stays readable.
type boundedResponseWriter struct {
	mu        sync.Mutex
	cap       int64
	header    http.Header
	committed http.Header
	status    int
	body      bytes.Buffer
	full      bool
	onFull    func()
}

func newBoundedResponseWriter(capBytes int64, onFull func()) *boundedResponseWriter {
	return &boundedResponseWriter{cap: capBytes, header: http.Header{}, onFull: onFull}
}

// Header returns the headers the handler is setting; after the status is committed,
// changes to them no longer reach the response.
func (w *boundedResponseWriter) Header() http.Header { return w.header }

// WriteHeader commits status and the current headers, the first time only.
func (w *boundedResponseWriter) WriteHeader(status int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.commitLocked(status)
}

func (w *boundedResponseWriter) commitLocked(status int) {
	if w.committed != nil {
		return
	}
	w.status = status
	w.committed = w.header.Clone()
}

// Write buffers p up to the cap and reports it all written.
func (w *boundedResponseWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.commitLocked(http.StatusOK)
	if w.full {
		return len(p), nil
	}
	room := w.cap - int64(w.body.Len())
	if int64(len(p)) < room {
		w.body.Write(p)
		return len(p), nil
	}
	w.body.Write(p[:room])
	w.full = true
	if w.onFull != nil {
		w.onFull()
	}
	return len(p), nil
}

// committedStatus reports whether a status has been committed.
func (w *boundedResponseWriter) committedStatus() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.committed != nil
}

// overLimit reports whether the body reached the cap, which is one byte past the limit.
func (w *boundedResponseWriter) overLimit() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.full
}

// response returns what the handler wrote as a response to req. A handler that wrote
// nothing answered 200 with an empty body, as net/http would send it.
func (w *boundedResponseWriter) response(req *http.Request) *http.Response {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.commitLocked(http.StatusOK)
	body := bytes.Clone(w.body.Bytes())
	header := w.committed.Clone()
	header.Set("Content-Length", strconv.Itoa(len(body)))
	return &http.Response{
		Status:        fmt.Sprintf("%d %s", w.status, http.StatusText(w.status)),
		StatusCode:    w.status,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        header,
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       req,
	}
}
