// ABOUTME: POST /api/v1/mcp, the MCP endpoint for API keys: its Origin and cookie guards, bearer
// ABOUTME: authentication, strict identity, rate accounting and dispatch to a per-request MCP SDK server.
package api

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/google/uuid"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/scarson/cvert-ops/internal/apiclient"
	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/mcpserver"
)

// mcpRoutePattern is the endpoint's route, as matchedRoutePattern reports it.
const mcpRoutePattern = "/api/v1/mcp"

// problemTypeMCPIdentityUnavailable marks a 403 for an API key whose creator no longer has
// an active membership in the key's org, or whose org is deleted. It lasts until an org admin
// restores the membership; the caller does not retry with this key until then.
const problemTypeMCPIdentityUnavailable = "urn:cvert:error:mcp_identity_unavailable"

// problemTypeMCPIdentityLookupFailed marks a 500 for an API key whose identity could not be
// established: the lookup failed, or the key's stored role, scope or creator's role is not one
// the server writes. The caller may retry later; if it persists, it reports it to the site admin.
const problemTypeMCPIdentityLookupFailed = "urn:cvert:error:mcp_identity_lookup_failed"

// mcpWriteTimeout bounds one request from its start to the end of its response: a tool call,
// which may run for mcpserver.ToolCallTimeout, and writing its result. It replaces the
// server's own write deadline.
const mcpWriteTimeout = 90 * time.Second

// mcpMaxRequestBodyBytes is the SDK's body limit, equal to the global request size limit.
const mcpMaxRequestBodyBytes = 1 << 20

// MCP protocol facts the endpoint acts on before the SDK sees a request.
const (
	mcpProtocolVersionHeader = "Mcp-Protocol-Version"
	// mcpStatelessProtocol is the first protocol revision in which one POST is the whole
	// request, and the SDK answers an unknown method with HTTP 404.
	mcpStatelessProtocol         = "2026-07-28"
	mcpMethodToolsCall           = "tools/call"
	mcpMethodSubscriptionsListen = "subscriptions/listen"
)

// mcpUserAgent is the User-Agent of the endpoint's inner API requests.
const mcpUserAgent = "cvert-ops-mcp"

// mcpCallKey is the context key under which the endpoint hands one request's tool input to
// getServer, which cannot return an error and so runs only after every refusal.
type mcpCallKey struct{}

// mcpEndpoint serves POST /api/v1/mcp.
type mcpEndpoint struct {
	srv     *Server
	root    *chi.Mux
	lookup  func(context.Context) (*apiKeyIdentity, error)
	catalog *mcpserver.Catalog
	// dispatch is what the in-process transport hands inner requests to: root in production.
	dispatch    http.Handler
	schemaCache *mcp.SchemaCache
	sdk         http.Handler
	// logger receives the identity errors and, through the catalog, the tools' access-log lines.
	logger *slog.Logger
}

// newMCPEndpoint builds the endpoint once, while the router is built, with the tool catalog
// NewServer built. root is the router Handler returns, matched for each inner request;
// dispatch serves the inner requests; lookup establishes the caller's identity
// (srv.lookupAPIKeyIdentity in production). The endpoint logs to srv's MCP logger, or to
// slog.Default() when none is set.
func newMCPEndpoint(srv *Server, root *chi.Mux, dispatch http.Handler, lookup func(context.Context) (*apiKeyIdentity, error)) *mcpEndpoint {
	logger := srv.mcpLogger
	if logger == nil {
		logger = slog.Default()
	}
	ep := &mcpEndpoint{
		srv:         srv,
		root:        root,
		lookup:      lookup,
		catalog:     srv.mcpCatalog,
		dispatch:    dispatch,
		schemaCache: mcp.NewSchemaCache(),
		logger:      logger,
	}
	ep.sdk = mcp.NewStreamableHTTPHandler(ep.getServer, mcpHTTPOptions())
	return ep
}

// mcpHTTPOptions are the SDK handler's options: stateless, one JSON object per answered call,
// cancellation tied to the HTTP request (for 2026-07-28 and later), the global body limit, and
// no localhost check: that check refuses a backend bound to loopback behind a proxy that keeps
// the public Host, and every request here needs a bearer key while cookies and any Origin
// are refused.
func mcpHTTPOptions() *mcp.StreamableHTTPOptions {
	return &mcp.StreamableHTTPOptions{
		Stateless:                    true,
		JSONResponse:                 true,
		PropagateRequestCancellation: true,
		MaxRequestBodyBytes:          mcpMaxRequestBodyBytes,
		DisableLocalhostProtection:   true,
	}
}

// getServer builds the MCP server for one request, with exactly the tools its caller is
// offered. It returns nil, which the SDK answers with a bare 400, only for a request that did
// not pass the endpoint's checks.
func (ep *mcpEndpoint) getServer(r *http.Request) *mcp.Server {
	call, ok := r.Context().Value(mcpCallKey{}).(*mcpserver.Call)
	if !ok {
		return nil
	}
	s := mcp.NewServer(ep.catalog.Implementation(), &mcp.ServerOptions{
		SchemaCache: ep.schemaCache,
		// The tool list depends on the caller's key, so only the caller may cache it. The hook
		// runs with the server's mutex held: it assigns fields and calls nothing.
		SetCacheable: func(_ context.Context, _ mcp.Request, c *mcp.Cacheable) {
			c.CacheScope = "private"
			c.TTLMs = 0
		},
		// Tools only: the SDK's default advertises logging, and list-change notifications that
		// a server built per request never sends.
		Capabilities: &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{ListChanged: false}},
	})
	ep.catalog.Register(s, *call)
	return s
}

// mcpWebBaseURL is the base of the MCP tools' links into the web UI: FRONTEND_URL when it is
// an absolute URL, and otherwise EXTERNAL_URL, which serves the SPA.
func mcpWebBaseURL(cfg *config.Config) string {
	if u, err := url.Parse(cfg.FrontendURL); err == nil && u.IsAbs() && u.Host != "" {
		return strings.TrimSuffix(cfg.FrontendURL, "/")
	}
	return cfg.ExternalURL
}

// mcpGuard refuses, on POST /api/v1/mcp while the endpoint is enabled, a request with an
// Origin header (any, an empty one included) and a request with a session cookie (even beside
// a bearer key). It is registered ahead of csrfProtect so a cookie gets this refusal and not a
// CSRF one. Every other request passes through untouched.
func (srv *Server) mcpGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !srv.cfg.MCPEnabled || r.Method != http.MethodPost {
			next.ServeHTTP(w, r)
			return
		}
		if pattern, ok := matchedRoutePattern(srv.rootRouter, r); !ok || pattern != mcpRoutePattern {
			next.ServeHTTP(w, r)
			return
		}
		if _, present := r.Header["Origin"]; present {
			writeProblem(w, http.StatusForbidden, "requests with an Origin header are not accepted on this endpoint")
			return
		}
		if _, err := r.Cookie("access_token"); err == nil {
			writeProblem(w, http.StatusForbidden, "this endpoint accepts API keys only, as Authorization: Bearer; a session cookie is not accepted")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ServeHTTP authenticates the request with its bearer key alone, never a session cookie. A
// missing or unusable key gets 401 with WWW-Authenticate: Bearer. tryAPIKeyAuth itself refuses
// a suspended org's key and a key whose scope does not allow the route, and writes those
// refusals; nothing is written after them.
func (ep *mcpEndpoint) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(mcpWriteTimeout)); err != nil &&
		!errors.Is(err, http.ErrNotSupported) {
		slog.WarnContext(r.Context(), "mcp: set write deadline", "error", err)
	}
	rawKey, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || rawKey == "" {
		writeMCPUnauthorized(w)
		return
	}
	authenticated := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ep.serveAuthenticated(w, r, rawKey)
	})
	if !ep.srv.tryAPIKeyAuth(r, rawKey, w, authenticated) {
		writeMCPUnauthorized(w)
	}
}

// writeMCPUnauthorized answers a request with no usable key.
func writeMCPUnauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", "Bearer")
	writeProblem(w, http.StatusUnauthorized, "an API key is required, as Authorization: Bearer")
}

// serveAuthenticated establishes the caller's identity, with no inner request and no rate
// limit token, then serves the request. The checks run in this order: an identity that is
// unavailable (403); a lookup that failed (500); the org's suspension as the lookup found it
// (403); then the stored key role and scope, and the creator's role, which the lookup returns
// unjudged and which must be ones the server writes (500).
func (ep *mcpEndpoint) serveAuthenticated(w http.ResponseWriter, r *http.Request, rawKey string) {
	ctx := r.Context()
	id, err := ep.lookup(ctx)
	switch {
	case errors.Is(err, errAPIKeyIdentityUnavailable):
		writeProblemTyped(w, http.StatusForbidden, problemTypeMCPIdentityUnavailable,
			"the API key's creator has no active membership in the key's org, or the org is deleted")
		return
	case err != nil:
		ep.logger.ErrorContext(ctx, "mcp: identity lookup failed", "error", err)
		writeMCPIdentityLookupFailed(w)
		return
	}
	if id.Org.Suspended {
		writeOrgSuspended(w)
		return
	}
	if name, value := invalidStoredIdentity(id); name != "" {
		attrs := []any{"key_id", id.KeyID, "org_id", id.OrgID, "invalid", name}
		if value != "" {
			attrs = append(attrs, "stored_role", value)
		}
		ep.logger.ErrorContext(ctx, "mcp: stored API key identity is not one the server writes", attrs...)
		writeMCPIdentityLookupFailed(w)
		return
	}
	ep.serveIdentified(w, r, id, rawKey)
}

func writeMCPIdentityLookupFailed(w http.ResponseWriter) {
	writeProblemTyped(w, http.StatusInternalServerError, problemTypeMCPIdentityLookupFailed,
		"the API key's identity could not be established")
}

// invalidStoredIdentity returns the name of the first stored value of id that the server does
// not write, and the stored role string when that value is a role: the key's role and scope
// must be ones key creation accepts together, and the creator's role one of the four roles.
// It returns "" when every value is valid.
func invalidStoredIdentity(id *apiKeyIdentity) (name, role string) {
	if detail := apiKeyRoleScopeError(id.KeyRole, id.KeyScope); detail != nil {
		if detail.Location == "body.scope" {
			return "key_scope", ""
		}
		return "key_role", id.KeyRole
	}
	if _, ok := parseRoleStrict(id.MemberRole); !ok {
		return "member_role", id.MemberRole
	}
	return "", ""
}

// mcpMessageClass is what the endpoint makes of a request body before the SDK sees it.
type mcpMessageClass int

const (
	// mcpToolCall is a single tools/call request: its inner API requests are charged as on
	// REST, and it spends one token itself only when it sent none (toolCallCharge).
	mcpToolCall mcpMessageClass = iota
	// mcpOtherMessage is any other single request or notification, dispatched to the SDK.
	mcpOtherMessage
	// The rest are refused after their token is spent.
	mcpBatch
	mcpResponse
	mcpNotAMessage
	mcpToolCallNotification
	mcpSubscriptionsListen
)

// cost is the number of org rate limit tokens the class spends before it is dispatched or
// refused. What a tool call spends is known only once it has run.
func (c mcpMessageClass) cost() int {
	if c == mcpToolCall {
		return 0
	}
	return 1
}

// classifyMCPMessage classifies a request body. A JSON array is a batch whatever it holds. A
// body the SDK's decoder reads is a request only when the decoder returns one: a response
// decodes too.
func classifyMCPMessage(body []byte) (mcpMessageClass, *jsonrpc.Request) {
	if first := bytes.TrimLeft(body, " \t\r\n"); len(first) > 0 && first[0] == '[' {
		return mcpBatch, nil
	}
	msg, err := jsonrpc.DecodeMessage(body)
	if err != nil {
		return mcpNotAMessage, nil
	}
	req, ok := msg.(*jsonrpc.Request)
	if !ok {
		if _, isResponse := msg.(*jsonrpc.Response); isResponse {
			return mcpResponse, nil
		}
		return mcpNotAMessage, nil
	}
	switch {
	case req.Method == mcpMethodToolsCall && req.IsCall():
		return mcpToolCall, req
	case req.Method == mcpMethodToolsCall:
		return mcpToolCallNotification, req
	case req.Method == mcpMethodSubscriptionsListen:
		return mcpSubscriptionsListen, req
	default:
		return mcpOtherMessage, req
	}
}

// serveIdentified reads the body, charges the org's rate limit by its class, refuses what the
// endpoint does not serve, and dispatches the rest to the SDK with the caller's tools. A body
// over the size limit is a 413 and spends nothing.
func (ep *mcpEndpoint) serveIdentified(w http.ResponseWriter, r *http.Request, id *apiKeyIdentity, rawKey string) {
	ctx := r.Context()
	body, err := io.ReadAll(r.Body)
	if err != nil {
		if tooLarge, ok := errors.AsType[*http.MaxBytesError](err); ok {
			writeProblem(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("request body is larger than %d bytes", tooLarge.Limit))
			return
		}
		writeProblem(w, http.StatusBadRequest, "the request body could not be read")
		return
	}
	transport := newMCPTransport(ep.root, ep.dispatch, r, id.OrgID)
	client, err := apiclient.NewInProcess(transport, rawKey, mcpUserAgent)
	if err != nil {
		slog.ErrorContext(ctx, "mcp: build the in-process API client", "key_id", id.KeyID, "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}

	class, req := classifyMCPMessage(body)
	limit := orgRateLimitFromPerMinute(id.Org.RateLimit.RequestsPerMinute)
	if class.cost() > 0 && !ep.srv.allowOrgRequest(w, id.OrgID, limit) {
		return
	}
	switch class {
	case mcpBatch:
		writeProblem(w, http.StatusBadRequest, "JSON-RPC batches are not accepted on this endpoint: send one message per request")
		return
	case mcpResponse:
		writeProblem(w, http.StatusBadRequest, "this endpoint accepts JSON-RPC requests and notifications, not responses")
		return
	case mcpNotAMessage:
		writeProblem(w, http.StatusBadRequest, "the request body is not a JSON-RPC 2.0 message")
		return
	case mcpToolCallNotification:
		writeProblem(w, http.StatusBadRequest, "tools/call must be sent as a request with an id")
		return
	case mcpSubscriptionsListen:
		writeUnsupportedMCPMethod(w, r.Header.Get(mcpProtocolVersionHeader), req)
		return
	case mcpToolCall:
		// The SDK decodes a call into maps and encodes its arguments again, so neither it nor a
		// tool can see a repeated member name or a string that is not valid: which of two
		// arguments, or two tool names, a decoder keeps is then the decoder's choice. The whole
		// message is held to strict JSON here, for every tool. The answer repeats nothing of it.
		charge := &toolCallCharge{ResponseWriter: w, srv: ep.srv, orgID: id.OrgID, limit: limit, dispatched: &transport.dispatched}
		defer charge.settle()
		w = charge
		if !jsontext.Value(body).IsValid() {
			writeProblem(w, http.StatusBadRequest, "a tools/call request must be strict JSON: no repeated member name, "+
				"valid UTF-8 and valid escapes, an unpaired surrogate included")
			return
		}
	}

	call := &mcpserver.Call{
		Client: client,
		Caller: mcpserver.Caller{OrgID: id.OrgID, Role: id.Role.String(), KeyScope: id.KeyScope},
		KeyID:  id.KeyID.String(),
		// The outer request's ID, also when the server generated it, so the inner requests'
		// log lines and the tool's join.
		RequestID:  middleware.GetReqID(ctx),
		Disconnect: ctx,
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	ep.sdk.ServeHTTP(w, r.WithContext(context.WithValue(ctx, mcpCallKey{}, call)))
}

// toolCallCharge is the ResponseWriter of one tools/call request. It spends one org token for
// a call that sent no API request (an unknown tool, refused arguments, a refusal of the SDK),
// so that no call is free. The charge comes with the answer, when it is known that no request
// was sent, and an empty bucket replaces that answer with the 429 any other message gets.
// In JSON response mode the SDK writes a call's whole answer at its end, from one goroutine at
// a time, and writes nothing after ServeHTTP has returned.
type toolCallCharge struct {
	http.ResponseWriter
	srv        *Server
	orgID      uuid.UUID
	limit      orgRateLimit
	dispatched *atomic.Bool

	settled bool
	// refused is set when the 429 has been written: the call's own answer is discarded.
	refused bool
}

// settle charges the call if it has not been charged and sent no API request. It is called
// for a call that ends with no answer too, such as one whose caller has left.
func (c *toolCallCharge) settle() {
	if c.settled {
		return
	}
	c.settled = true
	if !c.dispatched.Load() {
		c.refused = !c.srv.allowOrgRequest(c.ResponseWriter, c.orgID, c.limit)
	}
}

func (c *toolCallCharge) WriteHeader(status int) {
	c.settle()
	if !c.refused {
		c.ResponseWriter.WriteHeader(status)
	}
}

func (c *toolCallCharge) Write(p []byte) (int, error) {
	c.settle()
	if c.refused {
		return len(p), nil
	}
	return c.ResponseWriter.Write(p)
}

// Unwrap gives http.ResponseController the connection's writer.
func (c *toolCallCharge) Unwrap() http.ResponseWriter { return c.ResponseWriter }

// writeUnsupportedMCPMethod refuses req as the SDK refuses a method it does not know. The SDK
// answers subscriptions/listen with an event stream even in JSON response mode, and this
// endpoint opens no stream. Under protocol revision 2026-07-28 or later a call gets HTTP 404
// with a JSON-RPC error -32601 that echoes its ID; under an older revision, HTTP 400; a
// notification gets an HTTP refusal and no JSON-RPC response, since it has no ID to answer.
func writeUnsupportedMCPMethod(w http.ResponseWriter, protocolVersion string, req *jsonrpc.Request) {
	const message = `method "subscriptions/listen" is not supported: this endpoint answers each call with one JSON object and opens no stream`
	if req.IsCall() && protocolVersion >= mcpStatelessProtocol {
		data, err := jsonrpc.EncodeMessage(&jsonrpc.Response{ID: req.ID, Error: &jsonrpc.Error{Code: jsonrpc.CodeMethodNotFound, Message: message}})
		if err != nil {
			http.Error(w, message, http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write(data) //nolint:gosec // G705: a JSON-RPC message served as application/json with nosniff
		return
	}
	http.Error(w, message, http.StatusBadRequest)
}
