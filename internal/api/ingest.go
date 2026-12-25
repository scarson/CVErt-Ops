// ABOUTME: Inbound webhook endpoint for custom feed data ingestion.
// ABOUTME: Accepts CVE patches via POST, validates, and routes each to merge.Ingest.
package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"strings"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/audit"
	"github.com/scarson/cvert-ops/internal/feed"
	"github.com/scarson/cvert-ops/internal/ingest"
	"github.com/scarson/cvert-ops/internal/merge"
	"github.com/scarson/cvert-ops/internal/tier"
)

// maxIngestPatches is the per-request patch limit for the inbound webhook.
const maxIngestPatches = 100

// ingestCVEIDPattern validates CVE IDs in the canonical format CVE-YYYY-NNNNN+.
// Minimum 4 digits in the sequence number per the design doc.
var ingestCVEIDPattern = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

// ingestRequest is the JSON body for POST /api/v1/orgs/{org_id}/ingest.
type ingestRequest struct {
	SourceName string        `json:"source_name"`
	Patches    []ingestPatch `json:"patches"`
}

// ingestPatch represents a single CVE patch in the ingest request.
type ingestPatch struct {
	CVEID       string          `json:"cve_id"`
	Description *string         `json:"description,omitempty"`
	Severity    *string         `json:"severity,omitempty"`
	CVSSv3Score *float64        `json:"cvss_v3_score,omitempty"`
	CVSSv3Vec   *string         `json:"cvss_v3_vector,omitempty"`
	CVSSv4Score *float64        `json:"cvss_v4_score,omitempty"`
	CVSSv4Vec   *string         `json:"cvss_v4_vector,omitempty"`
	DatePub     *string         `json:"date_published,omitempty"`
	DateMod     *string         `json:"date_modified,omitempty"`
	References  []ingestRef     `json:"references,omitempty"`
	RawPayload  json.RawMessage `json:"raw_payload,omitempty"`
}

// ingestRef is a reference URL in the ingest request.
type ingestRef struct {
	URL  string   `json:"url"`
	Tags []string `json:"tags,omitempty"`
}

// ingestResponse is the JSON response for POST /api/v1/orgs/{org_id}/ingest.
type ingestResponse struct {
	Accepted int           `json:"accepted"`
	Rejected int           `json:"rejected"`
	Errors   []ingestError `json:"errors"`
}

// ingestError describes a single patch failure.
type ingestError struct {
	Index int    `json:"index"`
	CVEID string `json:"cve_id"`
	Error string `json:"error"`
}

func (srv *Server) ingestHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}

	var req ingestRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	// Validate source_name.
	if strings.TrimSpace(req.SourceName) == "" {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed",
			&huma.ErrorDetail{Message: "source_name is required", Location: "body.source_name"})
		return
	}
	// Postgres text rejects U+0000; every merge of the request would fail on it.
	if strings.ContainsRune(req.SourceName, 0) {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed",
			&huma.ErrorDetail{Message: "source_name must not contain a null character", Location: "body.source_name"})
		return
	}
	if len(req.SourceName) > merge.MaxSourceNameBytes {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed",
			&huma.ErrorDetail{Message: fmt.Sprintf("source_name must be at most %d bytes", merge.MaxSourceNameBytes), Location: "body.source_name"})
		return
	}
	if ingest.IsReservedSourceName(req.SourceName) {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed",
			&huma.ErrorDetail{Message: fmt.Sprintf("source_name %q is reserved", req.SourceName), Location: "body.source_name", Value: req.SourceName})
		return
	}

	// Validate patch count.
	if len(req.Patches) == 0 {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed",
			&huma.ErrorDetail{Message: "patches array must not be empty", Location: "body.patches"})
		return
	}
	if len(req.Patches) > maxIngestPatches {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed",
			&huma.ErrorDetail{Message: fmt.Sprintf("too many patches: %d exceeds limit of %d", len(req.Patches), maxIngestPatches), Location: "body.patches", Value: len(req.Patches)})
		return
	}

	// Rate limit accounting: each patch costs one token. The org rate limit middleware
	// spent the first before the body was read, and refuses with its own one-token
	// 429 when the bucket is empty, whatever the batch size; the rest are spent here.
	// A batch the bucket can never hold is refused outright, since no wait would admit
	// it. Otherwise a refusal's Retry-After is the wait until the bucket holds a token
	// for every patch, the first included. The wait reserves nothing: it holds only if
	// the org's rate is unchanged and nothing else spends from the org's bucket in the
	// meantime, so two callers given the same wait may not both be admitted. An org whose
	// rate is unlimited has no bucket to charge.
	limit := orgRateLimitFromPerMinute(60)
	if resolver, ok := r.Context().Value(ctxTierResolver).(*tier.Resolver); ok {
		limit = orgRateLimitFor(resolver)
	}
	if n := len(req.Patches); n > 1 && !limit.unlimited() {
		if n > limit.burst {
			writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed",
				&huma.ErrorDetail{Message: fmt.Sprintf("too many patches for this org's rate limit: a request may carry at most %d patches", limit.burst), Location: "body.patches"})
			return
		}
		if allowed, wait := srv.orgRL.AllowN(orgID, limit.rate(), limit.burst, n-1, n); !allowed {
			writeRateLimited(w, wait)
			return
		}
	}

	// Process each patch independently.
	resp := ingestResponse{Errors: make([]ingestError, 0)}
	for i, p := range req.Patches {
		// Validate CVE ID format.
		if !ingestCVEIDPattern.MatchString(p.CVEID) {
			resp.Rejected++
			resp.Errors = append(resp.Errors, ingestError{
				Index: i,
				CVEID: p.CVEID,
				Error: "cve_id must match CVE-YYYY-NNNNN format",
			})
			continue
		}

		// Convert to CanonicalPatch.
		patch := toCanonicalPatch(p)

		// Call merge.Ingest for each valid patch.
		err := merge.Ingest(r.Context(), srv.store, patch, req.SourceName)
		if errors.Is(err, merge.ErrIDTooLong) {
			resp.Rejected++
			resp.Errors = append(resp.Errors, ingestError{
				Index: i,
				CVEID: p.CVEID,
				Error: "cve_id is too long",
			})
			continue
		}
		if refused, ok := errors.AsType[*merge.RefusedError](err); ok {
			slog.WarnContext(r.Context(), "ingest: patch refused for its data",
				"cve_id", feed.CutForLog(p.CVEID), "source", req.SourceName, "error", refused)
			resp.Rejected++
			resp.Errors = append(resp.Errors, ingestError{
				Index: i,
				CVEID: p.CVEID,
				Error: "the patch holds data that cannot be stored",
			})
			continue
		}
		if err != nil {
			slog.ErrorContext(r.Context(), "ingest: merge failed",
				"cve_id", p.CVEID, "source", req.SourceName, "error", err)
			resp.Rejected++
			resp.Errors = append(resp.Errors, ingestError{
				Index: i,
				CVEID: p.CVEID,
				Error: "internal processing error",
			})
			continue
		}

		resp.Accepted++
	}

	// Status code: 400 if all rejected, 202 otherwise.
	statusCode := http.StatusAccepted
	if resp.Accepted == 0 {
		statusCode = http.StatusBadRequest
	}

	srv.auditLog(r, audit.Entry{
		OrgID:      orgID,
		Action:     "create",
		EntityType: "ingest",
		Success:    resp.Accepted > 0,
		NewState:   map[string]any{"source_name": req.SourceName, "patch_count": len(req.Patches), "accepted": resp.Accepted, "rejected": resp.Rejected},
	})

	writeJSON(w, statusCode, resp)
}

// toCanonicalPatch converts an ingest request patch to a merge-pipeline CanonicalPatch.
func toCanonicalPatch(p ingestPatch) feed.CanonicalPatch {
	cp := feed.CanonicalPatch{
		CVEID:              feed.StripNullBytes(p.CVEID),
		DescriptionPrimary: stripNullBytesPtr(p.Description),
		Severity:           stripNullBytesPtr(p.Severity),
		CVSSv3Score:        p.CVSSv3Score,
		CVSSv3Vector:       stripNullBytesPtr(p.CVSSv3Vec),
		CVSSv4Score:        p.CVSSv4Score,
		CVSSv4Vector:       stripNullBytesPtr(p.CVSSv4Vec),
		RawPayload:         p.RawPayload,
	}

	if p.DatePub != nil {
		cp.DatePublished = feed.ParseTimePtr(*p.DatePub)
	}
	if p.DateMod != nil {
		cp.DateModified = feed.ParseTimePtr(*p.DateMod)
	}

	for _, ref := range p.References {
		u := feed.StripNullBytes(ref.URL)
		if u != "" {
			cp.References = append(cp.References, feed.ReferenceEntry{
				URL:  u,
				Tags: ref.Tags,
			})
		}
	}

	return cp
}

// stripNullBytesPtr sanitizes a string pointer, returning nil for nil input.
func stripNullBytesPtr(s *string) *string {
	if s == nil {
		return nil
	}
	v := feed.StripNullBytes(*s)
	return &v
}
