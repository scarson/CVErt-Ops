// ABOUTME: HTTP handlers for SSO connection CRUD and email domain management.
// ABOUTME: Enterprise-only, owner-only. Client secrets are encrypted at rest with AES-256-GCM.
package api

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"
	"golang.org/x/net/publicsuffix"

	"github.com/scarson/cvert-ops/internal/audit"
	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/crypto"
	"github.com/scarson/cvert-ops/internal/notify"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/tier"
)

// ── Request / response types ────────────────────────────────────────────────

type createSSOBody struct {
	DisplayName  string   `json:"display_name" maxLength:"255"`
	IssuerURL    string   `json:"issuer_url" maxLength:"2048"`
	ClientID     string   `json:"client_id" maxLength:"255"`
	ClientSecret string   `json:"client_secret" maxLength:"1024"`
	Scopes       []string `json:"scopes,omitempty" maxItems:"50" maxLength:"255" doc:"OIDC scopes to request. Omit to request openid, profile and email."`
	Enabled      *bool    `json:"enabled"`
}

type patchSSOBody struct {
	DisplayName  *string  `json:"display_name,omitempty" maxLength:"255"`
	IssuerURL    *string  `json:"issuer_url,omitempty" maxLength:"2048" doc:"The provider's issuer, exactly as its metadata and ID tokens give it. A different value, even by a trailing slash, removes every member's link to an account at the provider: members must link again before they can sign in through SSO. Changing the scheme or host needs client_secret in the same request."`
	ClientID     *string  `json:"client_id,omitempty" maxLength:"255"`
	ClientSecret *string  `json:"client_secret,omitempty" maxLength:"1024"`
	Scopes       []string `json:"scopes,omitempty" maxItems:"50" maxLength:"255"`
	Enabled      *bool    `json:"enabled,omitempty"`
}

type ssoResponse struct {
	ID           string      `json:"id"`
	OrgID        string      `json:"org_id"`
	DisplayName  string      `json:"display_name"`
	IssuerURL    string      `json:"issuer_url"`
	ClientID     string      `json:"client_id"`
	ClientSecret string      `json:"client_secret"`
	Scopes       []string    `json:"scopes"`
	Enabled      bool        `json:"enabled"`
	Domains      []ssoDomain `json:"domains"`
	CreatedAt    string      `json:"created_at"`
	UpdatedAt    string      `json:"updated_at"`
}

type putSSODomainsBody struct {
	Domains []string `json:"domains" maxLength:"253"`
}

// ssoDomain is an email domain of a connection, with the DNS record that proves its ownership
// while that is to be done.
type ssoDomain struct {
	Domain      string `json:"domain"`
	Status      string `json:"status" enum:"verified,pending,unchecked" doc:"verified: the record was found. pending: discovery does not use the domain until it is verified. unchecked: this server does not check ownership (SSO_DOMAIN_VERIFICATION=false)."`
	RecordName  string `json:"record_name,omitempty" doc:"Name of the TXT record to publish. Only while pending."`
	RecordValue string `json:"record_value,omitempty" doc:"Value of the TXT record to publish. Only while pending."`
}

type ssoDomainsResponse struct {
	Domains []ssoDomain `json:"domains"`
}

type discoverBody struct {
	Email string `json:"email" maxLength:"254"`
}

type discoverResponse struct {
	DisplayName  string `json:"display_name,omitempty"`
	ConnectionID string `json:"connection_id,omitempty"`
}

// ── Helpers ─────────────────────────────────────────────────────────────────

// ssoEncryptionKey returns the 32-byte SSO encryption key, preferring the
// hot-reloadable config holder over the startup config.
func (srv *Server) ssoEncryptionKey() ([32]byte, error) {
	if srv.configHolder != nil {
		if rc := srv.configHolder.Load(); rc != nil && rc.SSOEncryptionKey != [32]byte{} {
			return rc.SSOEncryptionKey, nil
		}
	}
	// Fallback to startup config.
	return config.DecodeEncryptionKey(srv.cfg.SSOEncryptionKey, "SSO_ENCRYPTION_KEY")
}

// ssoEncryptionKeyPrevious returns the previous SSO encryption key for rotation,
// preferring the hot-reloadable config holder. Returns the zero key, which means
// none, if it is unset or invalid.
func (srv *Server) ssoEncryptionKeyPrevious() [32]byte {
	if srv.configHolder != nil {
		if rc := srv.configHolder.Load(); rc != nil {
			return rc.SSOEncryptionKeyPrev
		}
	}
	// Fallback to startup config.
	key, err := config.DecodeEncryptionKey(srv.cfg.SSOEncryptionKeyPrevious, "SSO_ENCRYPTION_KEY_PREVIOUS")
	if err != nil {
		return [32]byte{}
	}
	return key
}

// requireEnterpriseTier checks that the request is from an enterprise-tier org.
// Returns false (and writes the HTTP error) if gating fails.
func requireEnterpriseTier(w http.ResponseWriter, r *http.Request) bool {
	resolver, ok := r.Context().Value(ctxTierResolver).(*tier.Resolver)
	if !ok {
		slog.ErrorContext(r.Context(), "sso: tier resolver missing from context")
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return false
	}
	if resolver.Tier != "enterprise" {
		writeProblemTyped(w, http.StatusForbidden, problemTypeTierLimit, "SSO requires enterprise tier")
		return false
	}
	return true
}

// validateIssuerURL checks an SSO connection's issuer URL before it is stored:
// an absolute https URL with a host, no user information and no fragment, whose
// host is not internal (isInternalHost) and that srv.ssoClient would not always refuse
// (PrivateDestinations.CheckDestination). A host the operator listed in
// SSO_PRIVATE_HOSTS may be internal and may use plain http. These are the static
// checks; srv.ssoClient checks the resolved address of every SSO request again.
func validateIssuerURL(rawURL string, private notify.PrivateDestinations) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return errors.New("issuer_url is not a valid URL")
	}
	if !u.IsAbs() {
		return errors.New("issuer_url must be an absolute URL")
	}
	host := u.Hostname()
	if host == "" {
		return errors.New("issuer_url must have a host")
	}
	if u.User != nil {
		return errors.New("issuer_url must not contain user information")
	}
	if strings.Contains(rawURL, "#") {
		return errors.New("issuer_url must not contain a fragment")
	}
	listed := private.Allows(host)
	if u.Scheme != "https" && (u.Scheme != "http" || !listed) {
		return errors.New("issuer_url must use https")
	}
	if !listed && isInternalHost(host) {
		return errors.New("issuer_url must not target private or internal addresses")
	}
	if err := private.CheckDestination(u); err != nil {
		return fmt.Errorf("issuer_url cannot be used: %w", err)
	}
	return nil
}

// errIssuerNeedsSecret refuses an edit that would send the stored client secret to a host
// other than the one it was saved for.
var errIssuerNeedsSecret = errors.New("client_secret is required when the issuer moves to another host")

// sameSchemeAndHost reports whether two URLs have the same scheme, host and port, compared
// without letter case. A port left out is the scheme's default port, as in a browser's
// URL.origin, which the SPA compares. A URL that does not parse matches none.
func sameSchemeAndHost(a, b string) bool {
	urlA, errA := url.Parse(a)
	urlB, errB := url.Parse(b)
	return errA == nil && errB == nil && strings.EqualFold(urlA.Scheme, urlB.Scheme) &&
		strings.EqualFold(urlA.Hostname(), urlB.Hostname()) && portOf(urlA) == portOf(urlB)
}

// portOf returns the port an http or https URL names, or its scheme's default port.
func portOf(u *url.URL) string {
	switch {
	case u.Port() != "":
		return u.Port()
	case strings.EqualFold(u.Scheme, "http"):
		return "80"
	default:
		return "443"
	}
}

// ── Handlers ────────────────────────────────────────────────────────────────

// scopesTooLong returns the error detail for a list of more than maxScopes scopes, or with one
// longer than maxScopeLength characters, or nil.
func scopesTooLong(scopes []string) *huma.ErrorDetail {
	if len(scopes) > maxScopes {
		return &huma.ErrorDetail{Message: fmt.Sprintf("scopes must list at most %d items", maxScopes), Location: "body.scopes"}
	}
	for _, scope := range scopes {
		if utf8.RuneCountInString(scope) > maxScopeLength {
			return &huma.ErrorDetail{Message: fmt.Sprintf("a scope must not exceed %d characters", maxScopeLength), Location: "body.scopes"}
		}
	}
	return nil
}

// changedSSOTextTooLong returns the error detail for the first text of req that is over its
// limit and is not what conn holds already, or nil.
func changedSSOTextTooLong(req patchSSOBody, conn *store.SSOConnectionRow) *huma.ErrorDetail {
	for _, field := range []struct {
		member string
		sent   *string
		stored string
		limit  int
	}{
		{"display_name", req.DisplayName, conn.DisplayName, maxNameLength},
		{"issuer_url", req.IssuerURL, conn.IssuerUrl, maxURLLength},
		{"client_id", req.ClientID, conn.ClientID, maxClientIDLength},
	} {
		if field.sent == nil || *field.sent == field.stored {
			continue
		}
		if detail := textTooLong(field.member, *field.sent, field.limit); detail != nil {
			return detail
		}
	}
	if slices.Equal(req.Scopes, conn.Scopes) {
		return nil
	}
	return scopesTooLong(req.Scopes)
}

// createSSOHandler handles POST /api/v1/orgs/{org_id}/sso.
func (srv *Server) createSSOHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}
	if !requireEnterpriseTier(w, r) {
		return
	}

	var req createSSOBody
	if !decodeJSON(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.DisplayName) == "" {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed",
			&huma.ErrorDetail{Message: "display_name is required", Location: "body.display_name"})
		return
	}
	for _, detail := range []*huma.ErrorDetail{
		textTooLong("display_name", strings.TrimSpace(req.DisplayName), maxNameLength),
		textTooLong("issuer_url", strings.TrimSpace(req.IssuerURL), maxURLLength),
		textTooLong("client_id", strings.TrimSpace(req.ClientID), maxClientIDLength),
		textTooLong("client_secret", req.ClientSecret, maxClientSecretLength),
		scopesTooLong(req.Scopes),
	} {
		if detail != nil {
			writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", detail)
			return
		}
	}
	if strings.TrimSpace(req.IssuerURL) == "" {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed",
			&huma.ErrorDetail{Message: "issuer_url is required", Location: "body.issuer_url"})
		return
	}
	if err := validateIssuerURL(strings.TrimSpace(req.IssuerURL), srv.ssoPrivateDests); err != nil {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed",
			&huma.ErrorDetail{Message: err.Error(), Location: "body.issuer_url"})
		return
	}
	if strings.TrimSpace(req.ClientID) == "" {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed",
			&huma.ErrorDetail{Message: "client_id is required", Location: "body.client_id"})
		return
	}
	if strings.TrimSpace(req.ClientSecret) == "" {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed",
			&huma.ErrorDetail{Message: "client_secret is required", Location: "body.client_secret"})
		return
	}

	// Encrypt client secret at rest.
	key, err := srv.ssoEncryptionKey()
	if err != nil {
		slog.ErrorContext(r.Context(), "sso create: encryption key", "error", err)
		writeProblem(w, http.StatusInternalServerError, "server configuration error")
		return
	}
	encSecret, err := crypto.Encrypt(key, []byte(req.ClientSecret), orgID[:])
	if err != nil {
		slog.ErrorContext(r.Context(), "sso create: encrypt secret", "error", err)
		writeProblem(w, http.StatusInternalServerError, "encryption error")
		return
	}

	enabled := false
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	row, err := srv.store.CreateSSOConnection(r.Context(), orgID,
		strings.TrimSpace(req.DisplayName),
		strings.TrimSpace(req.IssuerURL),
		strings.TrimSpace(req.ClientID),
		encSecret, req.Scopes, enabled)
	if err != nil {
		if isUniqueViolation(err) {
			writeProblem(w, http.StatusConflict, "SSO connection already exists for this org")
			return
		}
		slog.ErrorContext(r.Context(), "sso create: store", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}

	resp := ssoResponse{
		ID:           row.ID.String(),
		OrgID:        row.OrgID.String(),
		DisplayName:  row.DisplayName,
		IssuerURL:    row.IssuerUrl,
		ClientID:     row.ClientID,
		ClientSecret: "***",
		Scopes:       row.Scopes,
		Enabled:      row.Enabled,
		Domains:      []ssoDomain{},
		CreatedAt:    row.CreatedAt.Format(time.RFC3339),
		UpdatedAt:    row.UpdatedAt.Format(time.RFC3339),
	}

	srv.auditLog(r, audit.Entry{ //nolint:exhaustruct // optional fields
		OrgID:      orgID,
		Action:     "create",
		EntityType: "sso_connection",
		EntityID:   row.ID.String(),
		EntityName: row.DisplayName,
		Success:    true,
		NewState: map[string]any{
			"display_name":  row.DisplayName,
			"issuer_url":    row.IssuerUrl,
			"client_id":     row.ClientID,
			"client_secret": "[REDACTED]",
			"enabled":       row.Enabled,
		},
	})

	// An org has a single SSO connection, addressed by the collection URL itself.
	w.Header().Set("Location", strings.TrimSuffix(r.URL.Path, "/"))
	writeJSON(w, http.StatusCreated, resp)
}

// getSSOHandler handles GET /api/v1/orgs/{org_id}/sso.
func (srv *Server) getSSOHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}
	if !requireEnterpriseTier(w, r) {
		return
	}

	row, err := srv.store.GetSSOConnection(r.Context(), orgID)
	if err != nil {
		slog.ErrorContext(r.Context(), "sso get: store", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if row == nil {
		writeProblem(w, http.StatusNotFound, "no SSO connection")
		return
	}

	// Fetch associated domains.
	domains, err := srv.store.ListSSOEmailDomains(r.Context(), orgID, row.ID)
	if err != nil {
		slog.ErrorContext(r.Context(), "sso get: list domains", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}

	resp := ssoResponse{
		ID:           row.ID.String(),
		OrgID:        row.OrgID.String(),
		DisplayName:  row.DisplayName,
		IssuerURL:    row.IssuerUrl,
		ClientID:     row.ClientID,
		ClientSecret: "***",
		Scopes:       row.Scopes,
		Enabled:      row.Enabled,
		Domains:      srv.ssoDomains(domains),
		CreatedAt:    row.CreatedAt.Format(time.RFC3339),
		UpdatedAt:    row.UpdatedAt.Format(time.RFC3339),
	}

	writeJSON(w, http.StatusOK, resp)
}

// patchSSOHandler handles PATCH /api/v1/orgs/{org_id}/sso.
func (srv *Server) patchSSOHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}
	if !requireEnterpriseTier(w, r) {
		return
	}

	var req patchSSOBody
	if !decodeJSON(w, r, &req) {
		return
	}

	// Trim the fields sent, rejecting empty-after-trim values.
	for _, field := range []struct {
		name  string
		value *string
	}{
		{"display_name", req.DisplayName},
		{"issuer_url", req.IssuerURL},
		{"client_id", req.ClientID},
	} {
		if field.value == nil {
			continue
		}
		if *field.value = strings.TrimSpace(*field.value); *field.value == "" {
			writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed",
				&huma.ErrorDetail{Message: field.name + " cannot be empty", Location: "body." + field.name})
			return
		}
	}
	if req.ClientSecret != nil {
		if detail := textTooLong("client_secret", *req.ClientSecret, maxClientSecretLength); detail != nil {
			writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", detail)
			return
		}
	}
	if req.IssuerURL != nil {
		if err := validateIssuerURL(*req.IssuerURL, srv.ssoPrivateDests); err != nil {
			writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed",
				&huma.ErrorDetail{Message: err.Error(), Location: "body.issuer_url"})
			return
		}
	}
	var secretEnc []byte
	if req.ClientSecret != nil {
		if strings.TrimSpace(*req.ClientSecret) == "" {
			writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed",
				&huma.ErrorDetail{Message: "client_secret cannot be empty", Location: "body.client_secret"})
			return
		}
		key, err := srv.ssoEncryptionKey()
		if err != nil {
			slog.ErrorContext(r.Context(), "sso patch: encryption key", "error", err)
			writeProblem(w, http.StatusInternalServerError, "server configuration error")
			return
		}
		secretEnc, err = crypto.Encrypt(key, []byte(*req.ClientSecret), orgID[:])
		if err != nil {
			slog.ErrorContext(r.Context(), "sso patch: encrypt secret", "error", err)
			writeProblem(w, http.StatusInternalServerError, "encryption error")
			return
		}
	}

	current, updated, linksRemoved, err := srv.store.UpdateSSOConnection(r.Context(), orgID, func(conn *store.SSOConnectionRow) error {
		if detail := changedSSOTextTooLong(req, conn); detail != nil {
			return invalidEdit(detail)
		}
		// Sign-in sends the client secret to the issuer's token endpoint, so a stored secret
		// stays with the scheme and host it was saved for.
		if req.IssuerURL != nil && secretEnc == nil && !sameSchemeAndHost(*req.IssuerURL, conn.IssuerUrl) {
			return errIssuerNeedsSecret
		}
		if req.DisplayName != nil {
			conn.DisplayName = *req.DisplayName
		}
		if req.IssuerURL != nil {
			conn.IssuerUrl = *req.IssuerURL
		}
		if req.ClientID != nil {
			conn.ClientID = *req.ClientID
		}
		if secretEnc != nil {
			conn.ClientSecretEnc = secretEnc
		}
		if req.Scopes != nil {
			conn.Scopes = req.Scopes
		}
		if req.Enabled != nil {
			conn.Enabled = *req.Enabled
		}
		return nil
	})
	if refusal, ok := errors.AsType[*editRefusal](err); ok {
		writeProblemWithErrors(w, refusal.status, refusal.detail, refusal.fields...)
		return
	}
	if errors.Is(err, errIssuerNeedsSecret) {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed",
			&huma.ErrorDetail{Message: errIssuerNeedsSecret.Error(), Location: "body.client_secret"})
		return
	}
	if err != nil {
		slog.ErrorContext(r.Context(), "sso patch: update", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if updated == nil {
		writeProblem(w, http.StatusNotFound, "no SSO connection")
		return
	}

	// Evict stale OIDC provider if issuer URL changed.
	if updated.IssuerUrl != current.IssuerUrl {
		srv.oidcProviders.remove(current.IssuerUrl)
	}

	domains, err := srv.store.ListSSOEmailDomains(r.Context(), orgID, updated.ID)
	if err != nil {
		slog.ErrorContext(r.Context(), "sso patch: list domains", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}

	resp := ssoResponse{
		ID:           updated.ID.String(),
		OrgID:        updated.OrgID.String(),
		DisplayName:  updated.DisplayName,
		IssuerURL:    updated.IssuerUrl,
		ClientID:     updated.ClientID,
		ClientSecret: "***",
		Scopes:       updated.Scopes,
		Enabled:      updated.Enabled,
		Domains:      srv.ssoDomains(domains),
		CreatedAt:    updated.CreatedAt.Format(time.RFC3339),
		UpdatedAt:    updated.UpdatedAt.Format(time.RFC3339),
	}

	newState := map[string]any{
		"display_name": updated.DisplayName,
		"issuer_url":   updated.IssuerUrl,
		"client_id":    updated.ClientID,
		"enabled":      updated.Enabled,
	}
	if updated.IssuerUrl != current.IssuerUrl {
		newState["identity_links_removed"] = linksRemoved
	}
	srv.auditLog(r, audit.Entry{ //nolint:exhaustruct // optional fields
		OrgID:      orgID,
		Action:     "update",
		EntityType: "sso_connection",
		EntityID:   updated.ID.String(),
		EntityName: updated.DisplayName,
		Success:    true,
		OldState: map[string]any{
			"display_name": current.DisplayName,
			"issuer_url":   current.IssuerUrl,
			"client_id":    current.ClientID,
			"enabled":      current.Enabled,
		},
		NewState: newState,
	})

	writeJSON(w, http.StatusOK, resp)
}

// deleteSSOHandler handles DELETE /api/v1/orgs/{org_id}/sso.
func (srv *Server) deleteSSOHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}
	if !requireEnterpriseTier(w, r) {
		return
	}

	// Read current connection for audit trail before deleting.
	current, err := srv.store.GetSSOConnection(r.Context(), orgID)
	if err != nil {
		slog.ErrorContext(r.Context(), "sso delete: get", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if current == nil {
		writeProblem(w, http.StatusNotFound, "no SSO connection")
		return
	}

	// Block deletion if a SCIM config is linked to this SSO connection.
	scimCfg, err := srv.store.LookupSCIMConfigBySSOConnectionID(r.Context(), current.ID)
	if err != nil {
		slog.ErrorContext(r.Context(), "sso delete: check scim config", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if scimCfg != nil {
		writeProblem(w, http.StatusConflict,
			"SSO connection has active SCIM provisioning. Disable and delete the SCIM configuration before removing SSO, or update the SSO connection in place.")
		return
	}

	linksRemoved, err := srv.store.DeleteSSOConnection(r.Context(), orgID)
	if err != nil {
		slog.ErrorContext(r.Context(), "sso delete: store", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}

	srv.oidcProviders.remove(current.IssuerUrl)
	srv.auditLog(r, audit.Entry{ //nolint:exhaustruct // optional fields
		OrgID:      orgID,
		Action:     "delete",
		EntityType: "sso_connection",
		EntityID:   current.ID.String(),
		EntityName: current.DisplayName,
		Success:    true,
		NewState:   map[string]any{"identity_links_removed": linksRemoved},
	})

	w.WriteHeader(http.StatusNoContent)
}

// putSSODomainsHandler handles PUT /api/v1/orgs/{org_id}/sso/domains.
func (srv *Server) putSSODomainsHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}
	if !requireEnterpriseTier(w, r) {
		return
	}

	// Look up the connection for this org.
	conn, err := srv.store.GetSSOConnection(r.Context(), orgID)
	if err != nil {
		slog.ErrorContext(r.Context(), "sso put domains: get connection", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if conn == nil {
		writeProblem(w, http.StatusNotFound, "no SSO connection")
		return
	}

	var req putSSODomainsBody
	if !decodeJSON(w, r, &req) {
		return
	}

	// Normalize and validate domains (RFC 1035 labels).
	// Entries that are one domain after normalizing are stored once.
	domains := make([]string, 0, len(req.Domains))
	for _, d := range req.Domains {
		d = strings.ToLower(strings.TrimSpace(d))
		if err := validateDomain(d); err != nil {
			writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed",
				&huma.ErrorDetail{Message: "invalid domain: " + err.Error(), Location: "body.domains", Value: d})
			return
		}
		if !slices.Contains(domains, d) {
			domains = append(domains, d)
		}
	}

	if err := srv.store.SetSSOEmailDomains(r.Context(), conn.ID, orgID, domains); err != nil {
		slog.ErrorContext(r.Context(), "sso put domains: store", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}

	srv.auditLog(r, audit.Entry{ //nolint:exhaustruct // optional fields
		OrgID:      orgID,
		Action:     "update_domains",
		EntityType: "sso_connection",
		EntityID:   conn.ID.String(),
		EntityName: conn.DisplayName,
		Success:    true,
	})

	stored, err := srv.store.ListSSOEmailDomains(r.Context(), orgID, conn.ID)
	if err != nil {
		slog.ErrorContext(r.Context(), "sso put domains: list domains", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, ssoDomainsResponse{Domains: srv.ssoDomains(stored)})
}

// validateDomain checks that a domain name conforms to RFC 1035 label rules:
// each label 1–63 chars, alphanumeric + hyphens only, no leading/trailing hyphens,
// total length ≤ 253, at least two labels, ASCII only. It refuses a public suffix, such as
// co.uk, whose names belong to many owners.
func validateDomain(d string) error {
	if d == "" {
		return fmt.Errorf("empty")
	}
	if len(d) > 253 {
		return fmt.Errorf("%s exceeds 253 characters", d)
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return fmt.Errorf("%s has no dot", d)
	}
	for _, label := range labels {
		if len(label) == 0 {
			return fmt.Errorf("%s has empty label", d)
		}
		if len(label) > 63 {
			return fmt.Errorf("%s has label exceeding 63 characters", d)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("%s has label with leading/trailing hyphen", d)
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return fmt.Errorf("%s contains invalid character %q", d, c)
			}
		}
	}
	if suffix, icann := publicsuffix.PublicSuffix(d); icann && suffix == d {
		return fmt.Errorf("%s is a public suffix, under which anyone can register names", d)
	}
	return nil
}

// discoverHandler handles POST /api/v1/auth/discover.
// Public endpoint (no auth). Extracts domain from email and looks up SSO connection.
func (srv *Server) discoverHandler(w http.ResponseWriter, r *http.Request) {
	var req discoverBody
	if !decodeJSON(w, r, &req) {
		return
	}
	email := store.TrimEmail(req.Email)
	if email == "" {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed",
			&huma.ErrorDetail{Message: "email is required", Location: "body.email"})
		return
	}

	if detail := textTooLong("email", email, maxEmailLength); detail != nil {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", detail)
		return
	}

	// Extract domain from email.
	parts := strings.SplitN(email, "@", 2)
	if len(parts) != 2 || parts[1] == "" {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed",
			&huma.ErrorDetail{Message: "invalid email format", Location: "body.email", Value: email})
		return
	}
	domain := strings.ToLower(parts[1])

	if srv.store == nil {
		writeProblem(w, http.StatusServiceUnavailable, "service unavailable")
		return
	}
	row, err := srv.store.LookupSSOByDomain(r.Context(), domain, !srv.cfg.SSODomainVerification)
	if err != nil {
		slog.ErrorContext(r.Context(), "discover: lookup", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}

	if row == nil {
		writeJSON(w, http.StatusOK, discoverResponse{})
		return
	}

	writeJSON(w, http.StatusOK, discoverResponse{
		DisplayName:  row.DisplayName,
		ConnectionID: row.ID.String(),
	})
}
