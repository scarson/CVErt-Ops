// ABOUTME: HTTP handlers for notification channel CRUD and signing secret rotation.
// ABOUTME: signing_secret is returned only on create and rotate-secret responses — never on GET/LIST/PATCH.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/validation"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/audit"
	"github.com/scarson/cvert-ops/internal/notify"
	"github.com/scarson/cvert-ops/internal/store"
	"github.com/scarson/cvert-ops/internal/tier"
)

// ── Request / response types ──────────────────────────────────────────────────

type createChannelBody struct {
	Name   string          `json:"name" maxLength:"255"`
	Type   string          `json:"type"`
	Config json.RawMessage `json:"config" doc:"A JSON object. Webhook channels take url (required, not blank), custom_headers (an object of header names to string values) and format (json for the CVErt Ops JSON body, slack for Slack Block Kit messages, teams for Adaptive Cards posted by a Microsoft Teams workflow; required when the url's host is a Power Automate host, one that ends in .logic.azure.com or .api.powerplatform.com; when omitted for any other host, the stored config is given slack if the host is hooks.slack.com and json otherwise). A Teams workflow must accept requests from Anyone, that is without a Microsoft sign-in, and a custom Authorization header makes such a workflow fail; email channels take recipients (an array of 1 to 50 RFC 5322 addresses, no address twice). Key names are case-sensitive, and any other key is refused. A custom header name must be an HTTP token and differ from the other names by more than letter case; a value must not contain a control character other than tab. The most characters are 2048 for url, 255 for a header name, 8192 for a header value and 254 for an address. These names are reserved and refused: Host, Content-Type, Content-Length, Transfer-Encoding, Connection, Upgrade, Keep-Alive, Proxy-Connection, TE, Trailer, X-CVErt-Timestamp, X-CVErtOps-Signature, X-CVErtOps-Signature-Secondary."`
}

// patchChannelBody uses pointer fields so only supplied keys are updated.
type patchChannelBody struct {
	Name   *string          `json:"name,omitempty" maxLength:"255"`
	Config *json.RawMessage `json:"config,omitempty" doc:"Replaces the whole config, with the keys the channel's type takes: url (not blank), custom_headers and format (json, slack or teams) for webhook, recipients (1 to 50 RFC 5322 addresses, no address twice) for email. Key names are case-sensitive, and any other key is refused. A custom header name must be an HTTP token and differ from the other names by more than letter case; a value must not contain a control character other than tab. These names are reserved and refused: Host, Content-Type, Content-Length, Transfer-Encoding, Connection, Upgrade, Keep-Alive, Proxy-Connection, TE, Trailer, X-CVErt-Timestamp, X-CVErtOps-Signature, X-CVErtOps-Signature-Secondary. Masked values read from this API may be sent back to keep the stored secret while the webhook scheme and host are unchanged. A changed scheme or host needs each secret sent again. A webhook config sent without format is given one as on create: slack if the url's host is hooks.slack.com, json otherwise. For a Power Automate host, one that ends in .logic.azure.com or .api.powerplatform.com, format is required. A Teams workflow must accept requests from Anyone, that is without a Microsoft sign-in, and a custom Authorization header makes such a workflow fail."`
}

// ChannelEntry is the API shape of a notification channel. It is exported so
// huma documents its fields where channelCreateEntry embeds it.
type ChannelEntry struct {
	ID                 string          `json:"id"`
	OrgID              string          `json:"org_id"`
	Name               string          `json:"name"`
	Type               string          `json:"type" enum:"webhook,email"`
	Config             json.RawMessage `json:"config" doc:"Secrets are masked for every role. custom_headers keeps header names with each value replaced by [REDACTED]; url is reduced to scheme://host/***. A webhook format of json, slack or teams is shown unmasked; teams posts to a Microsoft Teams workflow, which must accept requests from Anyone (no Microsoft sign-in) and fails when a custom Authorization header is sent, and format is required for a Power Automate host; a webhook config stored without a format is delivered as json. The value of any field delivery does not read is replaced by [REDACTED]."`
	HasSecondarySecret bool            `json:"has_secondary_secret" doc:"True while a webhook channel's previous signing secret is still in use beside the current one: from a rotation of the secret until the previous one is cleared."`
	CreatedAt          string          `json:"created_at" format:"date-time"`
	UpdatedAt          string          `json:"updated_at" format:"date-time"`
}

// channelCreateEntry extends ChannelEntry with the signing secret, returned only at creation.
type channelCreateEntry struct {
	ChannelEntry
	SigningSecret string `json:"signing_secret,omitempty" doc:"Webhook channels only. Shown once, at creation."`
}

type rotateSecretResponse struct {
	SigningSecret string `json:"signing_secret"`
}

// channelToEntry converts a channel row to its API shape, with its secrets masked.
func channelToEntry(row store.NotificationChannelRow) ChannelEntry {
	return ChannelEntry{
		ID:                 row.ID.String(),
		OrgID:              row.OrgID.String(),
		Name:               row.Name,
		Type:               row.Type,
		Config:             channelResponseConfig(row.Config),
		HasSecondarySecret: row.HasSecondarySecret,
		CreatedAt:          row.CreatedAt.Format(time.RFC3339),
		UpdatedAt:          row.UpdatedAt.Format(time.RFC3339),
	}
}

// ── Handlers ──────────────────────────────────────────────────────────────────

// createChannelHandler handles POST /api/v1/orgs/{org_id}/channels.
// Returns 201 with the channel and its signing_secret (shown only once).
func (srv *Server) createChannelHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}

	var req createChannelBody
	if !decodeJSON(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", &huma.ErrorDetail{Message: "name is required", Location: "body.name"})
		return
	}
	if detail := nameTooLong(req.Name); detail != nil {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", detail)
		return
	}
	if req.Type == "" {
		req.Type = "webhook"
	}
	if req.Type != "webhook" && req.Type != "email" {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", &huma.ErrorDetail{Message: "type must be 'webhook' or 'email'", Location: "body.type"})
		return
	}

	// Tier gating: check channel type availability.
	resolver, ok := r.Context().Value(ctxTierResolver).(*tier.Resolver)
	if !ok {
		slog.ErrorContext(r.Context(), "tier resolver missing from context")
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if !resolver.BoolFlag("channels_"+req.Type, req.Type == "webhook", true, true) {
		srv.auditLog(r, audit.Entry{
			OrgID:      orgID,
			Action:     "create",
			EntityType: "channel",
			EntityName: req.Name,
			Success:    false,
			Metadata:   map[string]any{"reason": "tier_limit", "channel_type": req.Type},
		})
		writeProblemTyped(w, http.StatusForbidden, problemTypeTierLimit, "channel type not available for current tier")
		return
	}

	if detail := channelTextTooLong(req.Type, req.Config, nil); detail != nil {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", detail)
		return
	}
	resolved, resolveErr := resolveMaskedChannelConfig(req.Config, nil)
	if resolveErr != nil {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", &huma.ErrorDetail{Message: resolveErr.Error(), Location: "body.config"})
		return
	}
	req.Config = resolved

	if detail := srv.validateChannelConfig(req.Type, req.Config); detail != nil {
		writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", detail)
		return
	}
	withFormat, err := withChannelFormat(req.Type, req.Config)
	if err != nil {
		slog.ErrorContext(r.Context(), "set channel format", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	req.Config = withFormat

	// The ID is chosen here because a webhook channel's signing secret is
	// encrypted bound to it before the row is stored.
	channelID := uuid.New()
	var secret string
	var secretEnc []byte
	if req.Type == "webhook" {
		secret, secretEnc, ok = srv.newSigningSecret(w, r, channelID)
		if !ok {
			return
		}
	}

	row, err := srv.store.CreateNotificationChannel(r.Context(), orgID, channelID, req.Name, req.Type, req.Config, secretEnc)
	if err != nil {
		if isUniqueViolation(err) {
			writeProblem(w, http.StatusConflict, "a channel with this name already exists")
			return
		}
		slog.ErrorContext(r.Context(), "create notification channel", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}

	entry := channelToEntry(store.NotificationChannelRow(*row))
	writeLocation(w, r, row.ID.String())
	if req.Type == "webhook" {
		writeJSON(w, http.StatusCreated, channelCreateEntry{
			ChannelEntry:  entry,
			SigningSecret: secret,
		})
	} else {
		writeJSON(w, http.StatusCreated, entry)
	}

	// Build audit state with config fields at top level for proper redaction.
	newState := channelAuditState(row.Name, row.Type, row.Config)
	if req.Type == "webhook" {
		newState["signing_secret"] = secret
	}
	srv.auditLog(r, audit.Entry{
		OrgID:      orgID,
		Action:     "create",
		EntityType: "channel",
		EntityID:   row.ID.String(),
		EntityName: row.Name,
		Success:    true,
		NewState:   newState,
	})
}

// getChannelHandler handles GET /api/v1/orgs/{org_id}/channels/{id}.
func (srv *Server) getChannelHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid id")
		return
	}
	row, err := srv.store.GetNotificationChannel(r.Context(), orgID, id)
	if err != nil {
		slog.ErrorContext(r.Context(), "get notification channel", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if row == nil {
		writeProblem(w, http.StatusNotFound, "not found")
		return
	}
	writeJSON(w, http.StatusOK, channelToEntry(*row))
}

// listChannelsHandler handles GET /api/v1/orgs/{org_id}/channels.
func (srv *Server) listChannelsHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}
	rows, err := srv.store.ListNotificationChannels(r.Context(), orgID)
	if err != nil {
		slog.ErrorContext(r.Context(), "list notification channels", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	items := make([]ChannelEntry, len(rows))
	for i, row := range rows {
		items[i] = channelToEntry(store.NotificationChannelRow(row))
	}
	writeList(w, items, "")
}

// patchChannelHandler handles PATCH /api/v1/orgs/{org_id}/channels/{id}.
// Only supplied fields are updated; absent fields preserve existing values.
func (srv *Server) patchChannelHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid id")
		return
	}

	var req patchChannelBody
	if !decodeJSON(w, r, &req) {
		return
	}

	if req.Name != nil {
		if strings.TrimSpace(*req.Name) == "" {
			writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", &huma.ErrorDetail{Message: "name cannot be empty", Location: "body.name"})
			return
		}
		if detail := nameTooLong(*req.Name); detail != nil {
			writeProblemWithErrors(w, http.StatusUnprocessableEntity, "validation failed", detail)
			return
		}
	}

	current, updated, err := srv.store.UpdateNotificationChannel(r.Context(), orgID, id, func(ch *store.NotificationChannelRow) error {
		if req.Name != nil {
			ch.Name = *req.Name
		}
		if req.Config == nil {
			return nil
		}
		if detail := channelTextTooLong(ch.Type, *req.Config, ch.Config); detail != nil {
			return invalidEdit(detail)
		}
		resolved, err := resolveMaskedChannelConfig(*req.Config, ch.Config)
		if err != nil {
			return invalidEdit(&huma.ErrorDetail{Message: err.Error(), Location: "body.config"})
		}
		if detail := srv.validateChannelConfig(ch.Type, resolved); detail != nil {
			return invalidEdit(detail)
		}
		ch.Config, err = withChannelFormat(ch.Type, resolved)
		return err
	})
	if err != nil {
		writeEditError(w, r, err, "update notification channel", "", "a channel with this name already exists")
		return
	}
	if updated == nil {
		writeProblem(w, http.StatusNotFound, "not found")
		return
	}
	writeJSON(w, http.StatusOK, channelToEntry(*updated))
	srv.auditLog(r, audit.Entry{
		OrgID:      orgID,
		Action:     "update",
		EntityType: "channel",
		EntityID:   id.String(),
		EntityName: updated.Name,
		Success:    true,
		OldState:   channelAuditState(current.Name, current.Type, current.Config),
		NewState:   channelAuditState(updated.Name, updated.Type, updated.Config),
	})
}

// deleteChannelHandler handles DELETE /api/v1/orgs/{org_id}/channels/{id}.
// Returns 409, naming them, if active rules or reports are bound to the channel; 204 on success.
func (srv *Server) deleteChannelHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid id")
		return
	}

	// Fetch before delete for audit log.
	current, err := srv.store.GetNotificationChannel(r.Context(), orgID, id)
	if err != nil {
		slog.ErrorContext(r.Context(), "get channel for delete", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if current == nil {
		writeProblem(w, http.StatusNotFound, "not found")
		return
	}

	bindings, err := srv.store.GetActiveChannelBindings(r.Context(), orgID, id)
	if err != nil {
		slog.ErrorContext(r.Context(), "check channel active bindings", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if len(bindings.RuleNames)+len(bindings.ReportNames) > 0 {
		writeProblem(w, http.StatusConflict, channelInUseDetail(bindings))
		return
	}

	if err := srv.store.SoftDeleteNotificationChannel(r.Context(), orgID, id); err != nil {
		slog.ErrorContext(r.Context(), "soft delete notification channel", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	srv.auditLog(r, audit.Entry{
		OrgID:      orgID,
		Action:     "delete",
		EntityType: "channel",
		EntityID:   id.String(),
		EntityName: current.Name,
		Success:    true,
		OldState:   channelAuditState(current.Name, current.Type, current.Config),
	})
	w.WriteHeader(http.StatusNoContent)
}

// channelInUseNames is how many rules and reports the refusal to delete a channel names.
const channelInUseNames = 5

// channelInUseDetail says which rules and reports keep a channel from being deleted:
// `channel is used by alert rules "A", "B" and report "C"`. It names channelInUseNames
// of them, rules first, and then says how many more there are.
func channelInUseDetail(bindings store.ActiveChannelBindings) string {
	rules := bindings.RuleNames[:min(len(bindings.RuleNames), channelInUseNames)]
	reports := bindings.ReportNames[:min(len(bindings.ReportNames), channelInUseNames-len(rules))]

	var parts []string
	for _, group := range []struct {
		noun  string
		names []string
	}{{"alert rule", rules}, {"report", reports}} {
		if len(group.names) == 0 {
			continue
		}
		noun := group.noun
		if len(group.names) > 1 {
			noun += "s"
		}
		parts = append(parts, noun+` "`+strings.Join(group.names, `", "`)+`"`)
	}
	if more := len(bindings.RuleNames) + len(bindings.ReportNames) - len(rules) - len(reports); more > 0 {
		parts = append(parts, fmt.Sprintf("%d more", more))
	}
	return "channel is used by " + strings.Join(parts, " and ")
}

// rotateSecretHandler handles POST /api/v1/orgs/{org_id}/channels/{id}/rotate-secret.
// Promotes the current primary to secondary, generates a new primary, returns it once.
func (srv *Server) rotateSecretHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid id")
		return
	}

	ch, err := srv.store.GetNotificationChannel(r.Context(), orgID, id)
	if err != nil {
		slog.ErrorContext(r.Context(), "get channel for rotate", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if ch == nil {
		writeProblem(w, http.StatusNotFound, "not found")
		return
	}
	if ch.Type != "webhook" {
		writeProblem(w, http.StatusUnprocessableEntity, "signing secret operations are only available for webhook channels")
		return
	}

	secret, secretEnc, ok := srv.newSigningSecret(w, r, id)
	if !ok {
		return
	}
	found, err := srv.store.RotateSigningSecret(r.Context(), orgID, id, secretEnc)
	if err != nil {
		slog.ErrorContext(r.Context(), "rotate signing secret", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if !found {
		// Channel was deleted between GET and rotate (TOCTOU).
		writeProblem(w, http.StatusNotFound, "not found")
		return
	}
	// The entry says which secrets the channel has, never a secret or a hash of one.
	srv.auditLog(r, audit.Entry{
		OrgID:      orgID,
		Action:     "update",
		EntityType: "channel_signing_secret",
		EntityID:   id.String(),
		EntityName: ch.Name,
		Success:    true,
		NewState:   map[string]any{"rotated": true, "secondary_stored": true},
	})
	writeJSON(w, http.StatusOK, rotateSecretResponse{SigningSecret: secret})
}

// newSigningSecret generates a signing secret for the webhook channel channelID and
// encrypts it with the current encryption key, bound to the channel. It returns the
// plaintext, shown to the caller once, and the ciphertext to store. When the key is
// missing or encryption fails it logs the cause, writes a 500 and returns false.
func (srv *Server) newSigningSecret(w http.ResponseWriter, r *http.Request, channelID uuid.UUID) (secret string, secretEnc []byte, ok bool) {
	key, err := srv.ssoEncryptionKey()
	if err != nil {
		slog.ErrorContext(r.Context(), "webhook signing secret: encryption key", "error", err)
		writeProblem(w, http.StatusInternalServerError, "server configuration error")
		return "", nil, false
	}
	secret, secretEnc, err = notify.NewSigningSecret(key, channelID)
	if err != nil {
		slog.ErrorContext(r.Context(), "webhook signing secret: generate", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return "", nil, false
	}
	return secret, secretEnc, true
}

// signingSecretKeys returns the key source the channel test endpoint decrypts
// signing secrets with: the server's current and previous encryption keys, read
// from the reloadable configuration on each call. A missing or invalid current key
// is logged and given as the zero key. config.DecodeEncryptionKey refuses the
// all-zero key, so no secret is encrypted under it, and the test reports the
// secret as undecryptable.
func (srv *Server) signingSecretKeys() (current, previous [32]byte) {
	current, err := srv.ssoEncryptionKey()
	if err != nil {
		slog.Error("webhook signing secret: encryption key", "error", err)
		current = [32]byte{}
	}
	return current, srv.ssoEncryptionKeyPrevious()
}

// clearSecondarySecretHandler handles POST /api/v1/orgs/{org_id}/channels/{id}/clear-secondary.
// Clears the secondary signing secret once all consumers have migrated to the new primary.
func (srv *Server) clearSecondarySecretHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid id")
		return
	}

	ch, err := srv.store.GetNotificationChannel(r.Context(), orgID, id)
	if err != nil {
		slog.ErrorContext(r.Context(), "get channel for clear-secondary", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if ch == nil {
		writeProblem(w, http.StatusNotFound, "not found")
		return
	}
	if ch.Type != "webhook" {
		writeProblem(w, http.StatusUnprocessableEntity, "signing secret operations are only available for webhook channels")
		return
	}

	cleared, err := srv.store.ClearSecondarySecret(r.Context(), orgID, id)
	if err != nil {
		slog.ErrorContext(r.Context(), "clear secondary secret", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if cleared {
		srv.auditLog(r, audit.Entry{
			OrgID:      orgID,
			Action:     "delete",
			EntityType: "channel_signing_secret",
			EntityID:   id.String(),
			EntityName: ch.Name,
			Success:    true,
			OldState:   map[string]any{"secondary_stored": true},
			NewState:   map[string]any{"secondary_stored": false},
		})
	}
	w.WriteHeader(http.StatusNoContent)
}

type testChannelResult struct {
	Success bool   `json:"success"`
	Error   string `json:"error,omitempty"`
	Note    string `json:"note,omitempty" doc:"What a successful test does not prove. Set for a webhook channel with format teams: Microsoft accepts a request before the workflow posts the message, so check that the message appeared. Set for an email channel when the message reached only some of its recipients: names the others."`
}

// teamsTestNote is the note of a successful test of a Teams channel: the workflow
// answers before it posts the card, so a 2xx is not proof that the message appeared.
const teamsTestNote = "Microsoft accepted the test message. Check that it appeared in Teams: a workflow that fails after accepting a request is not reported to CVErt Ops."

// testChannelHandler handles POST /api/v1/orgs/{org_id}/channels/{id}/test.
// Sends a test notification through the channel and reports the outcome in a
// testChannelResult body: 200 with success true, and for a Teams channel or an email that
// did not reach every recipient a note, when the send succeeded, 502 with success false and the error when it failed. A webhook
// channel whose signing secret is missing or cannot be decrypted is not tested: the
// answer is a 409 problem whose detail is the reason, and nothing is sent.
func (srv *Server) testChannelHandler(w http.ResponseWriter, r *http.Request) {
	orgID, ok := r.Context().Value(ctxOrgID).(uuid.UUID)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "bad request")
		return
	}
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid id")
		return
	}

	// Verify channel exists and belongs to this org.
	ch, err := srv.store.GetNotificationChannel(r.Context(), orgID, id)
	if err != nil {
		slog.ErrorContext(r.Context(), "get channel for test", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal error")
		return
	}
	if ch == nil {
		writeProblem(w, http.StatusNotFound, "not found")
		return
	}

	var (
		note    string
		testErr error
	)
	switch ch.Type {
	case "webhook":
		note, testErr = srv.testWebhookChannel(r.Context(), orgID, id)
	case "email":
		note, testErr = srv.testEmailChannel(r.Context(), ch.Config)
	default:
		writeProblem(w, http.StatusUnprocessableEntity, "unsupported channel type")
		return
	}

	// A webhook channel whose signing secret is missing or undecryptable is not
	// tested: nothing is sent unsigned, and the problem is the channel's state, not
	// the receiver's answer.
	if notify.IsSigningSecretError(testErr) {
		writeProblem(w, http.StatusConflict, testErr.Error())
		return
	}

	resp := testChannelResult{Success: testErr == nil, Note: note}
	status := http.StatusOK
	if testErr != nil {
		resp.Error = testErr.Error()
		status = http.StatusBadGateway
	}
	writeJSON(w, status, resp)
}

// testWebhookChannel sends a test message through a webhook channel. note is what the
// caller should know about a send that succeeded, empty when there is nothing to add.
func (srv *Server) testWebhookChannel(ctx context.Context, orgID, channelID uuid.UUID) (note string, err error) {
	delivery, err := srv.store.GetNotificationChannelWithSecrets(ctx, orgID, channelID)
	if err != nil {
		slog.ErrorContext(ctx, "load channel for test", "channel_id", channelID, "error", err)
		return "", notify.ErrCauseWithheld
	}
	if delivery == nil {
		return "", errors.New("channel not found")
	}

	client, err := notify.BuildSafeClient(srv.privateDests)
	if err != nil {
		slog.ErrorContext(ctx, "build webhook client for channel test", "channel_id", channelID, "error", err)
		return "", notify.ErrCauseWithheld
	}

	// The error names the offending key, JSON pointer or header name but no
	// stored value: v2 puts the value in a parse error only for numeric and
	// boolean fields, which the webhook settings type has none of, and
	// notify.HeaderError and notify.ErrWebhookNoURL are fixed text.
	// A missing or undecryptable signing secret comes back as the bare sentinel,
	// which testChannelHandler answers with a 409.
	cfg, err := notify.ChannelWebhookConfig(delivery, srv.signingSecretKeys, slog.Default())
	if err != nil {
		return "", err
	}

	// A Slack or Teams channel gets a message in its format, so the user sees how it
	// renders. The test is one message, so it is not paced like deliveries to the same
	// URL.
	var payload []byte
	switch cfg.Format {
	case notify.WebhookFormatSlack:
		payload = notify.SlackTestMessage()
	case notify.WebhookFormatTeams:
		payload = notify.TeamsTestMessage()
		note = teamsTestNote
	default:
		payload, _ = json.Marshal(map[string]any{
			"test":      true,
			"message":   "Test notification from CVErt Ops",
			"timestamp": time.Now().UTC().Format(time.RFC3339),
		})
	}

	// The full error can carry the resolved address (from the SSRF dial check
	// or DNS), which would let an org admin map internal DNS by testing host
	// names, so the caller gets only what org members may read.
	if err := notify.Send(ctx, client, cfg, payload); err != nil {
		slog.WarnContext(ctx, "channel test webhook failed", "channel_id", channelID, "error", err)
		return "", notify.ErrorForOrg(err)
	}
	return note, nil
}

// testEmailChannel sends a test message to an email channel's recipients. note names those
// that the message did not reach when it reached others, and is empty when it reached all.
func (srv *Server) testEmailChannel(ctx context.Context, config json.RawMessage) (note string, err error) {
	smtpCfg := srv.smtpConfig()
	if smtpCfg.Host == "" {
		return "", notify.ErrNoMailServer
	}

	// The error names the problem but not the stored recipient it concerns.
	recipients, err := readEmailRecipients(config)
	if err != nil {
		reason := channelConfigParseError(err, emailConfigNotObject).Message
		if recipientErr, ok := errors.AsType[*notify.RecipientError](err); ok {
			reason = recipientErr.Problem
		}
		return "", errors.New("stored email config is invalid: " + reason)
	}

	subject := "CVErt Ops — Test Notification"
	htmlBody := "<p>This is a test notification from CVErt Ops. If you received this, your email channel is configured correctly.</p>"
	textBody := "This is a test notification from CVErt Ops. If you received this, your email channel is configured correctly."

	// The full error names the operator's mail server and quotes its answers, so the
	// caller gets only what org members may read, as for a webhook.
	outcome := notify.EmailSendToEach(ctx, smtpCfg, recipients, subject, htmlBody, textBody)
	if err := outcome.Err(); err != nil {
		slog.WarnContext(ctx, "channel test email did not reach every recipient", "error", err)
		if len(outcome.Accepted) == 0 {
			return "", notify.ErrorForOrg(err)
		}
		return fmt.Sprintf("The test message was sent, but %v.", notify.ErrorForOrg(err)), nil
	}
	return "", nil
}

// channelResponseConfig returns the config every API caller reads: secrets are
// masked for all roles, as the signing secret is. A stored value that is not a
// JSON object cannot be masked by key, so it is withheld.
func channelResponseConfig(stored json.RawMessage) json.RawMessage {
	var cfg map[string]any
	if err := json.Unmarshal(stored, &cfg); err != nil || cfg == nil {
		return json.RawMessage(`{}`)
	}
	masked, err := json.Marshal(audit.RedactChannelConfig(cfg))
	if err != nil {
		return json.RawMessage(`{}`)
	}
	return masked
}

// resolveMaskedChannelConfig returns a submitted config with masked values
// replaced by the stored secrets they stand for, so a client can send back what
// it read. Pass a nil stored config when there is no existing channel. A stored
// secret stays with its scheme and host: moving a channel elsewhere needs the
// secret sent again, or a caller could direct it to a host they control. Config
// that is not a JSON object is returned as submitted for validation to reject.
func resolveMaskedChannelConfig(submitted, stored json.RawMessage) (json.RawMessage, error) {
	sub := decodeConfigObject(submitted)
	if sub == nil {
		return submitted, nil
	}
	// A missing or unreadable stored config leaves no secrets to restore, and
	// the caller can still replace it with a complete config.
	cur := decodeConfigObject(stored)

	subURL, _ := sub["url"].(string)
	curURL, _ := cur["url"].(string)
	sameDestination := audit.RedactURL(subURL) == audit.RedactURL(curURL)
	switch {
	case curURL != "" && subURL == audit.RedactURL(curURL):
		sub["url"] = curURL
	case subURL != "" && subURL == audit.RedactURL(subURL):
		return nil, errors.New("webhook url is masked; send the full url")
	}

	if err := restoreMaskedValues(sub, cur, sameDestination); err != nil {
		return nil, err
	}
	return json.Marshal(sub)
}

// decodeConfigObject decodes a JSON object with its numbers kept exact, so a
// restored value is stored unchanged. It returns nil if raw is not an object.
func decodeConfigObject(raw json.RawMessage) map[string]any {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var object map[string]any
	if err := decoder.Decode(&object); err != nil {
		return nil
	}
	return object
}

// restoreMaskedValues replaces each masked value in submitted with the value at
// the same key in stored, following nested objects such as header maps. A masked
// value inside a list has no key to restore from, so it is rejected.
func restoreMaskedValues(submitted, stored map[string]any, sameDestination bool) error {
	for key, value := range submitted {
		switch v := value.(type) {
		case string:
			if v != audit.RedactedValue {
				continue
			}
			storedValue, ok := stored[key]
			if !ok {
				return fmt.Errorf("%q has a masked value and no stored value; send the real value", key)
			}
			if !sameDestination {
				return fmt.Errorf("%q must be sent again when the webhook scheme or host changes", key)
			}
			submitted[key] = storedValue
		case map[string]any:
			nested, _ := stored[key].(map[string]any)
			if err := restoreMaskedValues(v, nested, sameDestination); err != nil {
				return err
			}
		case []any:
			if containsMaskedValue(v) {
				return fmt.Errorf("%q has a masked value inside a list; send the real value", key)
			}
		}
	}
	return nil
}

// containsMaskedValue reports whether value holds the masked placeholder at any depth.
func containsMaskedValue(value any) bool {
	switch v := value.(type) {
	case string:
		return v == audit.RedactedValue
	case []any:
		for _, element := range v {
			if containsMaskedValue(element) {
				return true
			}
		}
	case map[string]any:
		for _, element := range v {
			if containsMaskedValue(element) {
				return true
			}
		}
	}
	return false
}

// channelAuditState builds a flat map for audit log state, merging the masked
// config fields at the top level. The channel's own name and type take
// precedence over config keys of the same name.
func channelAuditState(name, chType string, config json.RawMessage) map[string]any {
	state := map[string]any{}
	var cfgMap map[string]any
	if err := json.Unmarshal(config, &cfgMap); err == nil {
		for k, v := range audit.RedactChannelConfig(cfgMap) {
			state[k] = v
		}
	}
	state["name"] = name
	state["type"] = chType
	return state
}

// channelTextTooLong returns the error detail for the first text of the config sent for a
// channel of type chType that is over its limit and is not in the stored config already, or
// nil. A config that does not parse is validateChannelConfig's to report.
func channelTextTooLong(chType string, sent, stored json.RawMessage) *huma.ErrorDetail {
	if chType == "email" {
		settings, _ := notify.ParseEmailSettings(sent)
		current, _ := notify.ParseEmailSettings(stored)
		for _, recipient := range settings.Recipients {
			if utf8.RuneCountInString(recipient) > maxEmailLength && !slices.Contains(current.Recipients, recipient) {
				return &huma.ErrorDetail{Message: fmt.Sprintf("a recipient must not exceed %d characters", maxEmailLength), Location: "body.config.recipients"}
			}
		}
		return nil
	}
	settings, _ := notify.ParseWebhookSettings(sent)
	current, _ := notify.ParseWebhookSettings(stored)
	if settings.URL != current.URL {
		if detail := textTooLong("config.url", settings.URL, maxURLLength); detail != nil {
			return detail
		}
	}
	for _, name := range slices.Sorted(maps.Keys(settings.CustomHeaders)) {
		value := settings.CustomHeaders[name]
		held, holds := current.CustomHeaders[name]
		if !holds && utf8.RuneCountInString(name) > maxHeaderNameLength {
			return &huma.ErrorDetail{Message: fmt.Sprintf("a header name must not exceed %d characters", maxHeaderNameLength), Location: "body.config.custom_headers"}
		}
		if value != held && utf8.RuneCountInString(value) > maxHeaderValueLength {
			return &huma.ErrorDetail{Message: fmt.Sprintf("a header value must not exceed %d characters", maxHeaderValueLength),
				Location: jsonLocation("body.config", jsontext.Pointer("/custom_headers").AppendToken(name))}
		}
	}
	return nil
}

// validateChannelConfig checks a channel's config with the parser delivery uses
// for its type and returns the error detail to report, or nil if it is valid.
// A type with no parser is refused.
func (srv *Server) validateChannelConfig(chType string, config json.RawMessage) *huma.ErrorDetail {
	switch chType {
	case "webhook":
		return validateWebhookConfig(config, srv.privateDests)
	case "email":
		return validateEmailConfig(config)
	default:
		return &huma.ErrorDetail{Message: "type must be 'webhook' or 'email'", Location: "body.type"}
	}
}

// emailConfigNotObject is the message for email config that is not a JSON object.
const emailConfigNotObject = "email config must include a recipients array"

// slackWebhookHost is the host of Slack incoming webhook URLs. A webhook config
// sent without a format is given the slack format when its url has this host.
const slackWebhookHost = "hooks.slack.com"

// powerAutomateFormatRequired is the message for a webhook config that sends a Power
// Automate url and no format.
const powerAutomateFormatRequired = "format is required for a Power Automate URL: use 'teams' for a Teams workflow, or 'json' for a flow that reads the CVErt Ops JSON body"

// isPowerAutomateHost reports whether host (as url.URL.Hostname returns it) is one
// Power Automate serves flow triggers from. Both a Teams workflow and a flow that reads
// the CVErt Ops JSON body have such a url, so the url does not tell which format fits.
func isPowerAutomateHost(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	return strings.HasSuffix(h, ".logic.azure.com") || strings.HasSuffix(h, ".api.powerplatform.com")
}

// withChannelFormat returns the config to store for a channel of type chType.
// Config of a type other than webhook, and webhook config with a format, is
// returned unchanged. Webhook config without a format is given
// notify.WebhookFormatSlack when its url's host is exactly slackWebhookHost,
// ignoring letter case, and notify.WebhookFormatJSON otherwise, so the stored
// config shows what the channel sends; its url and header values are kept.
// Call it on config that passed validateChannelConfig.
func withChannelFormat(chType string, config json.RawMessage) (json.RawMessage, error) {
	if chType != "webhook" {
		return config, nil
	}
	settings, err := notify.ParseWebhookSettings(config)
	if err != nil {
		return nil, err
	}
	if settings.Format != "" {
		return config, nil
	}
	settings.Format = notify.WebhookFormatJSON
	if u, err := url.Parse(settings.URL); err == nil && strings.EqualFold(u.Hostname(), slackWebhookHost) {
		settings.Format = notify.WebhookFormatSlack
	}
	return jsonv2.Marshal(settings)
}

// validateWebhookConfig validates webhook channel config: it must decode with
// notify.ParseWebhookSettings, pass notify.CheckWebhookSettings (non-empty url,
// a known format, sendable custom headers), and hold an SSRF-safe url. A format
// key sent with an empty string is refused: CheckWebhookSettings reads an empty
// format as an omitted one, which withChannelFormat would replace with the format
// the url implies, while only the format names may be sent. An omitted format is
// refused for a Power Automate url (isPowerAutomateHost): the default, json, would be
// accepted by a Teams workflow, which would then post nothing.
func validateWebhookConfig(config json.RawMessage, private notify.PrivateDestinations) *huma.ErrorDetail {
	settings, err := notify.ParseWebhookSettings(config)
	if err != nil {
		return channelConfigParseError(err, "webhook config must be valid JSON with a url field")
	}
	if err := notify.CheckWebhookSettings(settings); err != nil {
		if headerErr, ok := errors.AsType[*notify.HeaderError](err); ok {
			location := "body.config.custom_headers"
			if headerErr.Name != "" {
				location = jsonLocation("body.config", jsontext.Pointer("/custom_headers").AppendToken(headerErr.Name))
			}
			return &huma.ErrorDetail{Message: headerErr.Message, Location: location}
		}
		if errors.Is(err, notify.ErrWebhookNoURL) {
			return &huma.ErrorDetail{Message: notify.ErrWebhookNoURL.Error(), Location: "body.config.url"}
		}
		if errors.Is(err, notify.ErrWebhookFormat) {
			return &huma.ErrorDetail{Message: notify.ErrWebhookFormat.Error(), Location: "body.config.format"}
		}
		return &huma.ErrorDetail{Message: "webhook config is invalid", Location: "body.config"}
	}
	if settings.Format == "" {
		if _, sent := decodeConfigObject(config)["format"]; sent {
			return &huma.ErrorDetail{Message: notify.ErrWebhookFormat.Error(), Location: "body.config.format"}
		}
		if u, err := url.Parse(settings.URL); err == nil && isPowerAutomateHost(u.Hostname()) {
			return &huma.ErrorDetail{Message: powerAutomateFormatRequired, Location: "body.config.format"}
		}
	}
	if err := validateWebhookURL(settings.URL, private); err != nil {
		return &huma.ErrorDetail{Message: err.Error(), Location: "body.config.url"}
	}
	return nil
}

// validateEmailConfig validates email channel config with readEmailRecipients.
// Recipient errors are reported at body.config.recipients with the recipient
// named, since the caller just sent it.
func validateEmailConfig(config json.RawMessage) *huma.ErrorDetail {
	_, err := readEmailRecipients(config)
	if err == nil {
		return nil
	}
	if recipientErr, ok := errors.AsType[*notify.RecipientError](err); ok {
		return &huma.ErrorDetail{Message: recipientErr.Detail(), Location: "body.config.recipients"}
	}
	return channelConfigParseError(err, emailConfigNotObject)
}

// readEmailRecipients decodes email config with notify.ParseEmailSettings and
// checks its recipients with notify.CheckEmailRecipients, as delivery does.
func readEmailRecipients(config json.RawMessage) ([]string, error) {
	settings, err := notify.ParseEmailSettings(config)
	if err != nil {
		return nil, err
	}
	if err := notify.CheckEmailRecipients(settings.Recipients); err != nil {
		return nil, err
	}
	return settings.Recipients, nil
}

// channelConfigParseError maps an error from notify.ParseWebhookSettings or
// notify.ParseEmailSettings to the error detail for the config member it names.
// Any other error, such as config that is not a JSON object, is reported at
// body.config with the fallback message.
func channelConfigParseError(err error, fallback string) *huma.ErrorDetail {
	semErr, ok := errors.AsType[*jsonv2.SemanticError](err)
	if !ok {
		return &huma.ErrorDetail{Message: fallback, Location: "body.config"}
	}
	ptr := semErr.JSONPointer
	switch {
	case errors.Is(semErr.Err, jsonv2.ErrUnknownName):
		return &huma.ErrorDetail{Message: validation.MsgUnexpectedProperty, Location: jsonLocation("body.config", ptr)}
	case ptr == "/url":
		return &huma.ErrorDetail{Message: notify.ErrWebhookNoURL.Error(), Location: "body.config.url"}
	case ptr == "/format":
		return &huma.ErrorDetail{Message: notify.ErrWebhookFormat.Error(), Location: "body.config.format"}
	case ptr == "/custom_headers":
		return &huma.ErrorDetail{Message: "custom_headers must be an object of header names to strings", Location: "body.config.custom_headers"}
	case strings.HasPrefix(string(ptr), "/custom_headers/"):
		return &huma.ErrorDetail{Message: "custom_headers values must be strings", Location: jsonLocation("body.config", ptr)}
	case ptr == "/recipients" || strings.HasPrefix(string(ptr), "/recipients/"):
		return &huma.ErrorDetail{Message: "email config must include a recipients array", Location: "body.config.recipients"}
	}
	return &huma.ErrorDetail{Message: fallback, Location: "body.config"}
}

// validateWebhookURL performs SSRF-safe static validation of a webhook URL at registration time.
// It refuses internal hosts (isInternalHost) and any URL that the delivery client would always
// refuse (PrivateDestinations.CheckDestination), without a name lookup. Dynamic validation
// occurs again at delivery time via the safeurl-wrapped client.
func validateWebhookURL(rawURL string, private notify.PrivateDestinations) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return errors.New("webhook url is not a valid URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("webhook url must use http or https scheme")
	}
	host := u.Hostname()
	if host == "" {
		return errors.New("webhook url must have a host")
	}
	// Hosts the operator listed in WEBHOOK_PRIVATE_HOSTS may be private. The
	// delivery client still confines them to WEBHOOK_PRIVATE_CIDRS.
	if !private.Allows(host) && isInternalHost(host) {
		return errors.New("webhook url must not target private or internal addresses")
	}
	if err := private.CheckDestination(u); err != nil {
		return fmt.Errorf("webhook url: %w", err)
	}
	return nil
}

// isInternalHost reports whether host (as url.URL.Hostname returns it) is a
// known-internal host name (localhost, *.local, *.internal) or a loopback,
// private, link-local or unspecified IP literal. It is the static check at
// registration; the safeurl dialer checks the resolved address on every request.
func isInternalHost(host string) bool {
	// Reject known-internal hostnames.
	lh := strings.ToLower(host)
	if lh == "localhost" || strings.HasSuffix(lh, ".local") || strings.HasSuffix(lh, ".internal") {
		return true
	}
	// Reject private/loopback/link-local IP addresses.
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified()
	}
	return false
}
