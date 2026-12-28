// ABOUTME: Proves that an organization controls an SSO email domain, by a TXT record it publishes in DNS.
// ABOUTME: Holds the record's name, the lookup and the handler that verifies one domain.
package api

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/audit"
	"github.com/scarson/cvert-ops/internal/store"
)

// ssoDomainRecordLabel is put before the domain to name its TXT record. A label of this
// product's own shows a DNS administrator what the record authorizes, and keeps the lookup
// apart from other TXT records of the domain (draft-ietf-dnsop-domain-verification-techniques).
const ssoDomainRecordLabel = "_cvert-ops-challenge"

// ssoDomainLookupTimeout bounds the DNS lookup of one verification.
const ssoDomainLookupTimeout = 5 * time.Second

const (
	ssoDomainVerified  = "verified"
	ssoDomainPending   = "pending"
	ssoDomainUnchecked = "unchecked"
)

func ssoDomainRecordName(domain string) string {
	return ssoDomainRecordLabel + "." + domain
}

// ssoDomains returns a connection's domains as the API shows them, never nil. While the server
// does not check ownership every domain is unchecked, also one that was verified before.
func (srv *Server) ssoDomains(rows []store.SSOEmailDomain) []ssoDomain {
	domains := make([]ssoDomain, 0, len(rows))
	for _, row := range rows {
		domain := ssoDomain{Domain: row.Domain, Status: ssoDomainPending} //nolint:exhaustruct // the record is set below
		switch {
		case !srv.cfg.SSODomainVerification:
			domain.Status = ssoDomainUnchecked
		case row.VerifiedAt.Valid:
			domain.Status = ssoDomainVerified
		default:
			domain.RecordName = ssoDomainRecordName(row.Domain)
			domain.RecordValue = row.VerificationToken
		}
		domains = append(domains, domain)
	}
	return domains
}

// lookupSSODomainRecord returns the values of the TXT record of a domain, none if it has no such
// record. The final dot keeps the resolver from trying the name under the host's search domains.
func (srv *Server) lookupSSODomainRecord(ctx context.Context, domain string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, ssoDomainLookupTimeout)
	defer cancel()
	values, err := srv.dnsResolver.LookupTXT(ctx, ssoDomainRecordName(domain)+".")
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return nil, nil
	}
	return values, err
}

// verifySSODomainHandler handles POST /api/v1/orgs/{org_id}/sso/domains/{domain}/verify.
func (srv *Server) verifySSODomainHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}
	if !requireEnterpriseTier(w, r) {
		return
	}
	if !srv.cfg.SSODomainVerification {
		writeProblem(w, http.StatusConflict, "this server does not check who owns email domains")
		return
	}

	conn, err := srv.store.GetSSOConnection(r.Context(), orgID)
	if err != nil {
		slog.ErrorContext(r.Context(), "sso verify domain: get connection", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if conn == nil {
		writeProblem(w, http.StatusNotFound, "no SSO connection")
		return
	}
	rows, err := srv.store.ListSSOEmailDomains(r.Context(), orgID, conn.ID)
	if err != nil {
		slog.ErrorContext(r.Context(), "sso verify domain: list domains", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	domain := strings.ToLower(chi.URLParam(r, "domain"))
	i := slices.IndexFunc(rows, func(row store.SSOEmailDomain) bool { return row.Domain == domain })
	if i < 0 {
		writeProblem(w, http.StatusNotFound, "the SSO connection does not have this domain")
		return
	}
	verified := ssoDomain{Domain: domain, Status: ssoDomainVerified} //nolint:exhaustruct // a verified domain shows no record
	if rows[i].VerifiedAt.Valid {
		writeJSON(w, http.StatusOK, verified)
		return
	}

	recordName := ssoDomainRecordName(domain)
	values, err := srv.lookupSSODomainRecord(r.Context(), domain)
	switch {
	case err != nil:
		slog.WarnContext(r.Context(), "sso verify domain: DNS lookup failed", "record", recordName, "error", err)
		writeProblem(w, http.StatusBadGateway, "the DNS lookup of "+recordName+" failed; try again later")
		return
	case len(values) == 0:
		writeProblem(w, http.StatusUnprocessableEntity, "no TXT record found at "+recordName+"; a new record can take a while to appear")
		return
	case !slices.ContainsFunc(values, func(v string) bool { return strings.TrimSpace(v) == rows[i].VerificationToken }):
		writeProblem(w, http.StatusUnprocessableEntity, "the TXT record at "+recordName+" has another value; a changed record can take a while to appear")
		return
	}

	found, err := srv.store.MarkSSOEmailDomainVerified(r.Context(), orgID, conn.ID, domain, rows[i].VerificationToken)
	switch {
	case errors.Is(err, store.ErrSSODomainTaken):
		writeProblem(w, http.StatusConflict, "another organization on this server has verified this domain")
		return
	case err != nil:
		slog.ErrorContext(r.Context(), "sso verify domain: store", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	case !found:
		writeProblem(w, http.StatusNotFound, "the domain was removed while it was being verified")
		return
	}

	srv.auditLog(r, audit.Entry{ //nolint:exhaustruct // optional fields
		OrgID:      orgID,
		Action:     "update_domains",
		EntityType: "sso_connection",
		EntityID:   conn.ID.String(),
		EntityName: conn.DisplayName,
		Success:    true,
		NewState:   map[string]any{"verified_domain": domain},
	})
	writeJSON(w, http.StatusOK, verified)
}
