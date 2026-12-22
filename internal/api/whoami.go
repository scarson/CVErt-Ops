// ABOUTME: GET /api/v1/whoami describes the calling credential: for an API key, the key, its org,
// ABOUTME: the role it acts with, the org's tier and rate limit; for a session, each org the user is active in; for both, the server's build version.
package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/google/uuid"
)

// callerIdentity describes the credential that made the request.
type callerIdentity struct {
	Principal string        `json:"principal" enum:"api_key,session" doc:"api_key for a Bearer API key, session for a browser session cookie."`
	UserID    string        `json:"user_id" format:"uuid" doc:"The user the request acts as. For an API key, the user who created it."`
	APIKey    *callerAPIKey `json:"api_key,omitempty" doc:"The calling key. Present only when principal is api_key."`
	Org       *callerOrg    `json:"org,omitempty" doc:"The org the key belongs to; a key can reach no other org. Present only when principal is api_key."`
	Orgs      []callerOrg   `json:"orgs,omitempty" doc:"Each org where the user's membership is active, by name. Present only when principal is session."`
	Server    callerServer  `json:"server" doc:"The server that answered. Present for both principals."`
}

// callerServer describes the server that answered the request.
type callerServer struct {
	Version string `json:"version" doc:"The server build's version string; dev for a build that sets none. For diagnostics only: a client must not use it to decide whether an operation is supported."`
}

// callerAPIKey is the calling key's metadata. It never includes the key or its hash.
type callerAPIKey struct {
	ID        string  `json:"id" format:"uuid" doc:"API key ID."`
	Name      string  `json:"name" doc:"The name given when the key was created."`
	Role      string  `json:"role" enum:"viewer,member,admin" doc:"The highest role the key may act with. org.role is this, lowered to the creator's current org role."`
	Scope     string  `json:"scope" enum:"full,watch" doc:"What the key may call. full: every route its role allows. watch: only watchlist upkeep and read routes; other routes answer 403 with problem type urn:cvert:error:key_scope."`
	ExpiresAt *string `json:"expires_at" format:"date-time" doc:"When the key stops working; null when it does not expire."`
}

// callerOrg is an org the caller has an active membership in, with the role, tier and rate
// limit that apply, and whether it is suspended (its routes then refuse every request).
type callerOrg struct {
	ID        string          `json:"id" format:"uuid" doc:"Organization ID, for /orgs/{org_id} paths."`
	Name      string          `json:"name" doc:"Organization name."`
	Role      string          `json:"role" enum:"viewer,member,admin,owner" doc:"The role requests act with in this org."`
	Tier      string          `json:"tier" doc:"The org's subscription tier."`
	Suspended bool            `json:"suspended" doc:"True when a site admin has suspended the org. Requests in a suspended org get 403 with problem type urn:cvert:error:org_suspended."`
	RateLimit callerRateLimit `json:"rate_limit" doc:"The API rate limit that applies to requests in this org. A request to a route under the org API rate limit, and a key's whoami call, makes an initial check that spends one request from the bucket; push ingest spends one more for each patch after the first. When the initial check finds the bucket empty, it answers 429 with problem type urn:cvert:error:rate_limited and a Retry-After header: the whole seconds until the bucket holds a request again. For a push ingest request that passes the initial check: a batch with more patches than burst is refused with 422 at body.patches, since the bucket never holds enough for it; when the bucket cannot pay for a smaller batch's other patches, the request answers 429 the same way, with a Retry-After of the whole seconds until the bucket holds a request for every patch of the batch, the first included. That wait reserves nothing: it assumes the org's rate does not change and nothing else spends from the org's bucket in the meantime, so a retry after it can still be refused, and two callers given the same wait may not both be admitted. A request that fails the initial check gets that check's 429, whatever its batch size. When requests_per_minute and burst are -1, the org's rate is unlimited: there is no bucket, and no request is refused for its rate."`
}

// callerRateLimit is a token bucket: it refills at requests_per_minute and holds at most burst.
// Both are -1 for an unlimited rate.
type callerRateLimit struct {
	Scope             string `json:"scope" enum:"org" doc:"Who shares the bucket. org: every key and session acting in the org."`
	RequestsPerMinute int    `json:"requests_per_minute" doc:"Sustained requests a minute; -1 when the org's rate is unlimited."`
	Burst             int    `json:"burst" doc:"Requests that may be sent at once when the bucket is full; -1 when the org's rate is unlimited."`
}

// apiKeyIdentity is the identity an authenticated API key acts with in its org.
type apiKeyIdentity struct {
	UserID uuid.UUID // the key's creator, whom requests with the key act as
	KeyID  uuid.UUID
	OrgID  uuid.UUID
	// KeyRole and KeyScope are the key's role and scope as API key authentication put
	// them in the request context, unaltered.
	KeyRole  string
	KeyScope string
	// MemberRole is the creator's org membership role as stored, unaltered.
	MemberRole string
	// Role is the role requests act with: MemberRole capped to KeyRole. Org.Role is its name.
	Role Role
	// Org describes the org as whoami returns it, with its suspension and rate limit.
	Org callerOrg
}

// errNoAPIKeyContext reports that the request context lacks a value API key
// authentication (tryAPIKeyAuth) sets, holds one of another type, or holds a nil ID.
var errNoAPIKeyContext = errors.New("request context holds no complete API key identity")

// errAPIKeyIdentityUnavailable reports that the key's creator has no active membership
// in the key's org, or that the org is deleted. It lasts until the membership is restored.
var errAPIKeyIdentityUnavailable = errors.New("API key creator has no active membership in a live org")

// lookupAPIKeyIdentity returns the identity the request's authenticated API key acts with:
// one membership read, one org read and the org's tier resolution. It returns
// errNoAPIKeyContext before any store read, errAPIKeyIdentityUnavailable, or any other
// error for a store read or tier resolution that failed, wrapped. A suspended org is
// found, with Org.Suspended set. The stored role strings are not judged: Role is computed
// with the parseRole and capToKeyRole fallbacks, and KeyRole and MemberRole are returned
// as they are.
func (srv *Server) lookupAPIKeyIdentity(ctx context.Context) (*apiKeyIdentity, error) {
	userID, ok := ctx.Value(ctxUserID).(uuid.UUID)
	if !ok || userID == uuid.Nil {
		return nil, errNoAPIKeyContext
	}
	keyID, ok := ctx.Value(ctxAPIKeyID).(uuid.UUID)
	if !ok || keyID == uuid.Nil {
		return nil, errNoAPIKeyContext
	}
	orgID, ok := ctx.Value(ctxAPIKeyOrgID).(uuid.UUID)
	if !ok || orgID == uuid.Nil {
		return nil, errNoAPIKeyContext
	}
	keyRole, ok := ctx.Value(ctxAPIKeyRole).(string)
	if !ok {
		return nil, errNoAPIKeyContext
	}
	keyScope, ok := ctx.Value(ctxAPIKeyScope).(string)
	if !ok {
		return nil, errNoAPIKeyContext
	}

	membership, err := srv.describeOrg(ctx, orgID, userID, keyRole)
	if err != nil {
		return nil, fmt.Errorf("describe API key org: %w", err)
	}
	if membership == nil {
		return nil, errAPIKeyIdentityUnavailable
	}
	return &apiKeyIdentity{
		UserID:     userID,
		KeyID:      keyID,
		OrgID:      orgID,
		KeyRole:    keyRole,
		KeyScope:   keyScope,
		MemberRole: membership.memberRole,
		Role:       membership.role,
		Org:        membership.org,
	}, nil
}

// whoamiHandler handles GET /api/v1/whoami. A key caller's request counts against its
// org's rate limit, as any request to an org route does. A session names no org, so its
// request counts against its user's bucket of the global CVE routes.
func (srv *Server) whoamiHandler(w http.ResponseWriter, r *http.Request) {
	userID, ok := r.Context().Value(ctxUserID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if _, ok := r.Context().Value(ctxAPIKeyID).(uuid.UUID); ok {
		srv.whoamiForAPIKey(w, r)
		return
	}
	if !allowRequest(w, srv.corpusRL, userID, orgRateLimitFromPerMinute(corpusSessionRequestsPerMinute)) {
		return
	}
	srv.whoamiForSession(w, r, userID)
}

func (srv *Server) whoamiForAPIKey(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id, err := srv.lookupAPIKeyIdentity(ctx)
	switch {
	case errors.Is(err, errNoAPIKeyContext):
		writeProblem(w, http.StatusUnauthorized, "unauthorized")
		return
	case errors.Is(err, errAPIKeyIdentityUnavailable):
		// The creator's membership is gone or deactivated, or the org is deleted: every org
		// route refuses this key.
		writeProblem(w, http.StatusForbidden, "forbidden")
		return
	case err != nil:
		// A failure comes after the context check, so the IDs are in the context.
		orgID, _ := ctx.Value(ctxAPIKeyOrgID).(uuid.UUID)
		keyID, _ := ctx.Value(ctxAPIKeyID).(uuid.UUID)
		slog.ErrorContext(ctx, "whoami: describe key org", "org_id", orgID, "key_id", keyID, "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if !srv.allowOrgRequest(w, id.OrgID, orgRateLimitFromPerMinute(id.Org.RateLimit.RequestsPerMinute)) {
		return
	}

	key, err := srv.store.GetOrgAPIKey(ctx, id.OrgID, id.KeyID)
	if err != nil || key == nil {
		slog.ErrorContext(ctx, "whoami: get api key", "key_id", id.KeyID, "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	apiKey := &callerAPIKey{ID: key.ID.String(), Name: key.Name, Role: key.Role, Scope: id.KeyScope}
	if key.ExpiresAt.Valid {
		s := key.ExpiresAt.Time.UTC().Format(time.RFC3339)
		apiKey.ExpiresAt = &s
	}
	writeJSON(w, http.StatusOK, callerIdentity{
		Principal: "api_key",
		UserID:    id.UserID.String(),
		APIKey:    apiKey,
		Org:       &id.Org,
		Server:    callerServer{Version: srv.serverVersion()},
	})
}

func (srv *Server) whoamiForSession(w http.ResponseWriter, r *http.Request, userID uuid.UUID) {
	ctx := r.Context()
	memberships, err := srv.store.ListUserOrgs(ctx, userID)
	if err != nil {
		slog.ErrorContext(ctx, "whoami: list user orgs", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	orgs := make([]callerOrg, 0, len(memberships))
	for _, m := range memberships {
		membership, err := srv.describeOrg(ctx, m.OrgID, userID, "")
		if err != nil {
			slog.ErrorContext(ctx, "whoami: describe org", "org_id", m.OrgID, "error", err)
			writeProblem(w, http.StatusInternalServerError, "internal error")
			return
		}
		if membership != nil {
			orgs = append(orgs, membership.org)
		}
	}
	writeJSON(w, http.StatusOK, callerIdentity{
		Principal: "session",
		UserID:    userID.String(),
		Orgs:      orgs,
		Server:    callerServer{Version: srv.serverVersion()},
	})
}

// serverVersion returns the build version the server was given, or dev when it was given none.
func (srv *Server) serverVersion() string {
	return versionOrDev(srv.versionInfo)
}

// versionOrDev returns v's version, or dev when it has none.
func versionOrDev(v VersionInfo) string {
	if v.Version == "" {
		return "dev"
	}
	return v.Version
}

// orgMembership is an org as a user acts in it.
type orgMembership struct {
	org        callerOrg // the org as whoami describes it; org.Role is role's name
	role       Role      // the role requests act with
	memberRole string    // the user's membership role as stored
}

// describeOrg returns the org as userID acts in it, with the role capped to keyRole
// (empty for a session). It returns nil when the org is deleted or the user's
// membership is missing or deactivated.
func (srv *Server) describeOrg(ctx context.Context, orgID, userID uuid.UUID, keyRole string) (*orgMembership, error) {
	member, err := srv.store.GetOrgMemberRoleAndStatus(ctx, orgID, userID)
	if err != nil {
		return nil, err
	}
	if member == nil || member.DeactivatedAt.Valid {
		return nil, nil
	}
	org, err := srv.store.GetOrgByID(ctx, orgID)
	if err != nil {
		return nil, err
	}
	if org == nil || org.DeletedAt.Valid {
		return nil, nil
	}
	resolver, err := srv.orgTierResolver(ctx, orgID)
	if err != nil {
		return nil, err
	}
	limit := orgRateLimitFor(resolver)
	role := capToKeyRole(parseRole(member.Role), keyRole)
	return &orgMembership{
		org: callerOrg{
			ID:        org.ID.String(),
			Name:      org.Name,
			Role:      role.String(),
			Tier:      resolver.Tier,
			Suspended: org.SuspendedAt.Valid,
			RateLimit: callerRateLimit{
				Scope:             "org",
				RequestsPerMinute: limit.perMinute,
				Burst:             limit.burst,
			},
		},
		role:       role,
		memberRole: member.Role,
	}, nil
}
