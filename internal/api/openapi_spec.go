// ABOUTME: Spec-only Huma operation declarations for Chi-backed routes.
// ABOUTME: Generates OpenAPI specs without affecting production routing or middleware.
package api

import (
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"reflect"
	"strings"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humachi"
	"github.com/go-chi/chi/v5"

	"github.com/scarson/cvert-ops/internal/store"
)

// noopHandler returns a huma handler that does nothing. Used for spec-only
// operation declarations where no request will ever be routed.
func noopHandler[I, O any]() func(context.Context, *I) (*O, error) {
	return func(context.Context, *I) (*O, error) {
		return nil, nil
	}
}

// huma's schema validation and the request body decoder must agree on member
// names. The decoder (newHumaConfig's request format) matches names exactly and
// ignores a name the schema does not define, so validation must match exactly
// too. Otherwise a case-variant name such as "Password" passes validation in
// place of "password" and the decoder drops it, handing the operation an empty
// value that validation never checked. ValidateStrictCasing is a huma package
// variable read on every request, so it is set once for the process here rather
// than in a constructor.
//
// Responses encode nil slices as [] (responseJSONOptions and writeJSON), so the
// spec documents arrays as non-nullable and generated clients type them without
// null. DefaultArrayNullable is read while huma builds schemas, so it must be
// set before any operation is registered.
//
// huma.NewError builds every problem response huma writes, and is wrapped by
// problemWithoutValues so that no response echoes request data.
func init() {
	huma.ValidateStrictCasing = true
	huma.DefaultArrayNullable = false
	huma.NewError = problemWithoutValues(huma.NewError)
}

// problemWithoutValues wraps a huma error constructor so that the problem it
// returns has no errors[].value. huma fills that member with the request data it
// refused: the raw body when the body does not decode, the refused object or
// member when schema validation fails, and the parameter value for a refused
// path, query or header parameter. For auth bodies and invitation paths that is
// a password or token, which any proxy, APM agent or log that captures problem
// responses would then store. Each error keeps its location and message, which
// name the defect; the sender already has the data it sent.
func problemWithoutValues(newError func(int, string, ...error) huma.StatusError) func(int, string, ...error) huma.StatusError {
	return func(status int, msg string, errs ...error) huma.StatusError {
		err := newError(status, msg, errs...)
		if model, ok := err.(*huma.ErrorModel); ok {
			for _, detail := range model.Errors {
				if detail != nil {
					detail.Value = nil
				}
			}
		}
		return err
	}
}

// serverProblemWithoutErrorText is a huma response transformer. It returns a
// 5xx problem without its errors[] entries and logs their text, once, with the
// request's context, which carries its request ID. huma fills errors[] of a 5xx
// with error text: a handler's plain error becomes an entry whose message is the
// error's text (huma.go:1347), which can name tables, columns and constraints.
// Every problem huma writes passes through its transformers with the request's
// context (writeResponse, huma.go:771), including a StatusError the handler
// built and returned itself, so this is where each one is seen exactly once.
//
// The model is copied, not changed: a handler may return the same StatusError
// value again. An entry's value can hold request data, so it is not logged
// (problemWithoutValues). huma keeps a nil slot for each nil error, so the
// entries are removed even when there is no text to log.
func serverProblemWithoutErrorText(ctx huma.Context, _ string, v any) (any, error) {
	model, ok := v.(*huma.ErrorModel)
	if !ok || model.Status < http.StatusInternalServerError || len(model.Errors) == 0 {
		return v, nil
	}
	var texts []string
	for _, detail := range model.Errors {
		if detail == nil {
			continue
		}
		text := detail.Message
		if detail.Location != "" {
			text += " (" + detail.Location + ")"
		}
		texts = append(texts, text)
	}
	if len(texts) > 0 {
		slog.ErrorContext(ctx.Context(), "server error problem; the error text is left out of the response",
			"status", model.Status, "detail", model.Detail, "error", strings.Join(texts, "; "))
	}
	withoutErrors := *model
	withoutErrors.Errors = nil
	return &withoutErrors, nil
}

// newHumaConfig returns the configuration shared by the production and spec-only
// Huma APIs. Huma derives schema examples from it, so mergeSpecPaths would see
// differing schemas if the two APIs were configured differently.
func newHumaConfig() huma.Config {
	cfg := huma.DefaultConfig("CVErt Ops API", "0.1.0")
	// First, so it sees the problem model before the schema-link transformer,
	// which DefaultConfig's create hook appends when the API is created.
	cfg.Transformers = append([]huma.Transformer{serverProblemWithoutErrorText}, cfg.Transformers...)
	cfg.Info.Description = "Vulnerability intelligence and alerting API. An AI agent that calls this API with an API key " +
		"reads the agent guide at /api/v1/agents.md first: it says what each key can call, how to read check verdicts, " +
		"poll alert events and keep a watchlist in step with a scanner, and how to recover from each error."
	// Spec paths are relative to where the API router is mounted. Clients and the
	// documentation page read the prefix from here.
	cfg.Servers = []*huma.Server{{URL: "/api/v1"}}
	// Request bodies decode with encoding/json/v2's defaults, as chi bodies do in
	// decodeJSON: duplicate names and invalid UTF-8 are refused, and names match
	// exactly. Unknown members, case variants of a defined name among them, are
	// left to huma's schema validation, which matches names exactly because init
	// sets huma.ValidateStrictCasing, and reports them with huma's locations.
	// Responses encode with responseJSONOptions, as writeJSON does: nil slices
	// and maps as [] and {}, sorted map keys, invalid UTF-8 replaced, and a
	// trailing newline. The value is encoded in full before any byte is written,
	// so a failed encoding writes nothing and the body holds only huma's error
	// text. huma has already sent the operation's status by then.
	// huma looks a format up by its media type, or by the suffix of a "+json"
	// media type, so these two keys cover every JSON body huma reads or writes.
	jsonFormat := huma.Format{
		Marshal: func(w io.Writer, v any) error {
			body, err := jsonv2.Marshal(v, responseJSONOptions)
			if err != nil {
				return err
			}
			_, err = w.Write(append(body, '\n'))
			return err
		},
		// huma answers with the error's text.
		Unmarshal: func(data []byte, v any) error {
			if err := jsonv2.Unmarshal(data, v); err != nil {
				return errors.New(decodeErrorText(err))
			}
			return nil
		},
	}
	cfg.Formats = map[string]huma.Format{"application/json": jsonFormat, "json": jsonFormat}
	return cfg
}

// newSpecOnlyAPI creates a throwaway Huma API instance for spec generation.
func newSpecOnlyAPI() huma.API {
	r := chi.NewMux()
	return humachi.New(r, newHumaConfig())
}

// registerAllSpecOps registers spec-only declarations for all Chi-backed
// route families, which Handler merges into the served spec.
func registerAllSpecOps(api huma.API) {
	registerGroupsSpecOps(api)
	registerOrgsSpecOps(api)
	registerOrgMFASpecOps(api)
	registerAPIKeysSpecOps(api)
	registerWatchlistsSpecOps(api)
	registerAlertRulesSpecOps(api)
	registerAlertEventsSpecOps(api)
	registerChannelsSpecOps(api)
	registerDeliveriesSpecOps(api)
	registerReportsSpecOps(api)
	registerSavedSearchesSpecOps(api)
	registerSSOSpecOps(api)
	registerSCIMConfigSpecOps(api)
	registerAuditLogSpecOps(api)
	registerAISpecOps(api)
	registerIngestSpecOps(api)
	registerCheckSpecOps(api)
	registerOrgTierSpecOps(api)
	registerWhoamiSpecOps(api)
	registerAgentGuideSpecOps(api)
	registerAdminFeedsSpecOps(api)
	registerAdminSystemSpecOps(api)
	registerAdminReloadSpecOps(api)
	registerAdminOrgsSpecOps(api)
	registerAdminUsersSpecOps(api)
	registerAdminDeliveriesSpecOps(api)
	registerAdminSecurityEventsSpecOps(api)
}

// mergeSpecPaths copies paths and component schemas from a spec-only API
// into the production OpenAPI document.
//
// Collision rules:
// - Path collision: panics (spec-only path exists in production = bug).
// - Schema collision: compares JSON. Identical = safe dedup. Different = panic.
func mergeSpecPaths(prod, specOnly huma.API) {
	prodSpec := prod.OpenAPI()
	soSpec := specOnly.OpenAPI()

	if prodSpec.Paths == nil {
		prodSpec.Paths = map[string]*huma.PathItem{}
	}
	for path, item := range soSpec.Paths {
		if _, exists := prodSpec.Paths[path]; exists {
			panic(fmt.Sprintf("mergeSpecPaths: path collision on %q", path))
		}
		prodSpec.Paths[path] = item
	}

	if prodSpec.Components == nil {
		prodSpec.Components = &huma.Components{}
	}
	if prodSpec.Components.Schemas == nil {
		prodSpec.Components.Schemas = huma.NewMapRegistry("#/components/schemas/", huma.DefaultSchemaNamer)
	}
	if soSpec.Components != nil && soSpec.Components.Schemas != nil {
		soSchemas := soSpec.Components.Schemas.Map()
		existing := prodSpec.Components.Schemas.Map()
		for name, schema := range soSchemas {
			if existingSchema, exists := existing[name]; exists {
				existingJSON, _ := json.Marshal(existingSchema)
				newJSON, _ := json.Marshal(schema)
				if string(existingJSON) != string(newJSON) {
					panic(fmt.Sprintf("mergeSpecPaths: schema collision on %q", name))
				}
				continue
			}
			existing[name] = schema
		}
	}
}

// ── Groups spec-only declarations ──────────────────────────────────────────

// Huma input/output wrapper types for groups routes.
// These embed existing Chi DTO types so spec and runtime share field definitions.

type specCreateGroupInput struct {
	OrgID string          `path:"org_id" format:"uuid" doc:"Organization ID"`
	Body  createGroupBody `json:"body"`
}
type specCreateGroupOutput struct {
	Location string `header:"Location"`
	Body     groupEntry
}

type specListGroupsInput struct {
	OrgID string `path:"org_id" format:"uuid" doc:"Organization ID"`
}
type specListGroupsOutput struct {
	Body struct {
		Items []groupEntry `json:"items"`
	}
}

type specGetGroupInput struct {
	OrgID   string `path:"org_id" format:"uuid" doc:"Organization ID"`
	GroupID string `path:"group_id" format:"uuid" doc:"Group ID"`
}
type specGetGroupOutput struct {
	Body groupEntry
}

type specUpdateGroupInput struct {
	OrgID   string          `path:"org_id" format:"uuid" doc:"Organization ID"`
	GroupID string          `path:"group_id" format:"uuid" doc:"Group ID"`
	Body    updateGroupBody `json:"body"`
}
type specUpdateGroupOutput struct {
	Body groupEntry
}

type specDeleteGroupInput struct {
	OrgID   string `path:"org_id" format:"uuid" doc:"Organization ID"`
	GroupID string `path:"group_id" format:"uuid" doc:"Group ID"`
}

type specListGroupMembersInput struct {
	OrgID   string `path:"org_id" format:"uuid" doc:"Organization ID"`
	GroupID string `path:"group_id" format:"uuid" doc:"Group ID"`
}
type specListGroupMembersOutput struct {
	Body struct {
		Items []groupMemberEntry `json:"items"`
	}
}

type specAddGroupMemberInput struct {
	OrgID   string             `path:"org_id" format:"uuid" doc:"Organization ID"`
	GroupID string             `path:"group_id" format:"uuid" doc:"Group ID"`
	Body    addGroupMemberBody `json:"body"`
}

type specRemoveGroupMemberInput struct {
	OrgID   string `path:"org_id" format:"uuid" doc:"Organization ID"`
	GroupID string `path:"group_id" format:"uuid" doc:"Group ID"`
	UserID  string `path:"user_id" format:"uuid" doc:"User ID to remove"`
}

func registerGroupsSpecOps(api huma.API) {
	huma.Register(api, huma.Operation{
		OperationID:   "create-group",
		Method:        http.MethodPost,
		Path:          "/orgs/{org_id}/groups",
		Summary:       "Create a group",
		Tags:          []string{"Groups"},
		DefaultStatus: http.StatusCreated,
	}, noopHandler[specCreateGroupInput, specCreateGroupOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "list-groups",
		Method:      http.MethodGet,
		Path:        "/orgs/{org_id}/groups",
		Summary:     "List groups",
		Tags:        []string{"Groups"},
	}, noopHandler[specListGroupsInput, specListGroupsOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "get-group",
		Method:      http.MethodGet,
		Path:        "/orgs/{org_id}/groups/{group_id}",
		Summary:     "Get a group",
		Tags:        []string{"Groups"},
	}, noopHandler[specGetGroupInput, specGetGroupOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "update-group",
		Method:      http.MethodPatch,
		Path:        "/orgs/{org_id}/groups/{group_id}",
		Summary:     "Update a group",
		Tags:        []string{"Groups"},
	}, noopHandler[specUpdateGroupInput, specUpdateGroupOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "delete-group",
		Method:      http.MethodDelete,
		Path:        "/orgs/{org_id}/groups/{group_id}",
		Summary:     "Delete a group",
		Tags:        []string{"Groups"},
	}, noopHandler[specDeleteGroupInput, struct{}]())

	huma.Register(api, huma.Operation{
		OperationID: "list-group-members",
		Method:      http.MethodGet,
		Path:        "/orgs/{org_id}/groups/{group_id}/members",
		Summary:     "List group members",
		Tags:        []string{"Groups"},
	}, noopHandler[specListGroupMembersInput, specListGroupMembersOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "add-group-member",
		Method:      http.MethodPost,
		Path:        "/orgs/{org_id}/groups/{group_id}/members",
		Summary:     "Add a member to a group",
		Tags:        []string{"Groups"},
	}, noopHandler[specAddGroupMemberInput, struct{}]())

	huma.Register(api, huma.Operation{
		OperationID: "remove-group-member",
		Method:      http.MethodDelete,
		Path:        "/orgs/{org_id}/groups/{group_id}/members/{user_id}",
		Summary:     "Remove a member from a group",
		Tags:        []string{"Groups"},
	}, noopHandler[specRemoveGroupMemberInput, struct{}]())
}

// ── Orgs spec-only declarations ───────────────────────────────────────────

type specCreateOrgInput struct {
	Body createOrgBody `json:"body"`
}
type specCreateOrgOutput struct {
	Location string `header:"Location"`
	Body     createOrgResponseBody
}

type specGetOrgInput struct {
	OrgID string `path:"org_id" format:"uuid" doc:"Organization ID"`
}
type specGetOrgOutput struct {
	Body orgResponseBody
}

type specUpdateOrgInput struct {
	OrgID string        `path:"org_id" format:"uuid" doc:"Organization ID"`
	Body  updateOrgBody `json:"body"`
}
type specUpdateOrgOutput struct {
	Body orgResponseBody
}

type specListMembersInput struct {
	OrgID string `path:"org_id" format:"uuid" doc:"Organization ID"`
}
type specListMembersOutput struct {
	Body struct {
		Items []memberEntry `json:"items"`
	}
}

type specUpdateMemberRoleInput struct {
	OrgID  string          `path:"org_id" format:"uuid" doc:"Organization ID"`
	UserID string          `path:"user_id" format:"uuid" doc:"User ID"`
	Body   patchMemberBody `json:"body"`
}
type specUpdateMemberRoleOutput struct {
	Body patchMemberResponseBody
}

type specRemoveMemberInput struct {
	OrgID  string `path:"org_id" format:"uuid" doc:"Organization ID"`
	UserID string `path:"user_id" format:"uuid" doc:"User ID"`
}

// invitationEmailErrorDoc says how the answers of both operations that mail an invitation
// report an email that did not go out.
const invitationEmailErrorDoc = "The answer is a success also if no email went out; `email_error` then says why. " +
	"No answer holds the invitation's link: accepting it proves that the address is the user's. "

// invitationMailLimitDoc describes the refusal both operations that mail an invitation share.
const invitationMailLimitDoc = "The number of invitation emails in an hour is limited; a request over a limit " +
	"answers 429 with Retry-After, and nothing is stored or sent."

type specCreateInvitationInput struct {
	OrgID string               `path:"org_id" format:"uuid" doc:"Organization ID"`
	Body  createInvitationBody `json:"body"`
}
type specCreateInvitationOutput struct {
	Location string `header:"Location"`
	Body     mailedInvitation
}

type specListInvitationsInput struct {
	OrgID string `path:"org_id" format:"uuid" doc:"Organization ID"`
}
type specListInvitationsOutput struct {
	Body struct {
		Items []InvitationEntry `json:"items"`
	}
}

type specCancelInvitationInput struct {
	OrgID string `path:"org_id" format:"uuid" doc:"Organization ID"`
	ID    string `path:"id" format:"uuid" doc:"Invitation ID"`
}

type specResendInvitationInput struct {
	OrgID string `path:"org_id" format:"uuid" doc:"Organization ID"`
	ID    string `path:"id" format:"uuid" doc:"Invitation ID"`
}
type specResendInvitationOutput struct {
	Body mailedInvitation
}

func registerOrgsSpecOps(api huma.API) {
	huma.Register(api, huma.Operation{
		OperationID: "create-org",
		Method:      http.MethodPost,
		Path:        "/orgs",
		Summary:     "Create an organization",
		Description: "The caller becomes the org's owner. Each user may create five orgs at once and then one every three " +
			"minutes; a request over the limit answers 429 with problem type urn:cvert:error:rate_limited and Retry-After.",
		Tags:          []string{"Organizations"},
		DefaultStatus: http.StatusCreated,
	}, noopHandler[specCreateOrgInput, specCreateOrgOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "get-org",
		Method:      http.MethodGet,
		Path:        "/orgs/{org_id}",
		Summary:     "Get an organization",
		Tags:        []string{"Organizations"},
	}, noopHandler[specGetOrgInput, specGetOrgOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "update-org",
		Method:      http.MethodPatch,
		Path:        "/orgs/{org_id}",
		Summary:     "Update an organization",
		Tags:        []string{"Organizations"},
	}, noopHandler[specUpdateOrgInput, specUpdateOrgOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "list-members",
		Method:      http.MethodGet,
		Path:        "/orgs/{org_id}/members",
		Summary:     "List organization members",
		Tags:        []string{"Members"},
	}, noopHandler[specListMembersInput, specListMembersOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "update-member-role",
		Method:      http.MethodPatch,
		Path:        "/orgs/{org_id}/members/{user_id}",
		Summary:     "Update a member's role",
		Description: "Changes the member's role, active state and SCIM exemption; a field left out stays as it is. Needs the " +
			"admin role, and the owner role when the member is an owner. An owner's role cannot be changed, and the " +
			"owner role cannot be assigned.",
		Tags: []string{"Members"},
	}, noopHandler[specUpdateMemberRoleInput, specUpdateMemberRoleOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "remove-member",
		Method:      http.MethodDelete,
		Path:        "/orgs/{org_id}/members/{user_id}",
		Summary:     "Remove a member from the organization",
		Description: "Also removes the member's group memberships in the organization and their links to its SSO connection.",
		Tags:        []string{"Members"},
	}, noopHandler[specRemoveMemberInput, struct{}]())

	huma.Register(api, huma.Operation{
		OperationID: "create-invitation",
		Method:      http.MethodPost,
		Path:        "/orgs/{org_id}/invitations",
		Summary:     "Create an invitation",
		Description: "Stores an invitation to one email address and mails it. " + invitationEmailErrorDoc +
			invitationMailLimitDoc,
		Tags:          []string{"Invitations"},
		DefaultStatus: http.StatusAccepted,
	}, noopHandler[specCreateInvitationInput, specCreateInvitationOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "list-invitations",
		Method:      http.MethodGet,
		Path:        "/orgs/{org_id}/invitations",
		Summary:     "List pending invitations",
		Tags:        []string{"Invitations"},
	}, noopHandler[specListInvitationsInput, specListInvitationsOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "cancel-invitation",
		Method:      http.MethodDelete,
		Path:        "/orgs/{org_id}/invitations/{id}",
		Summary:     "Cancel an invitation",
		Tags:        []string{"Invitations"},
	}, noopHandler[specCancelInvitationInput, struct{}]())

	huma.Register(api, huma.Operation{
		OperationID: "resend-invitation",
		Method:      http.MethodPost,
		Path:        "/orgs/{org_id}/invitations/{id}/resend",
		Summary:     "Resend an invitation email",
		Description: "Mails a pending invitation again. " + invitationEmailErrorDoc +
			invitationMailLimitDoc,
		Tags: []string{"Invitations"},
	}, noopHandler[specResendInvitationInput, specResendInvitationOutput]())
}

// ── Org MFA administration spec-only declarations ────────────────────────────

type specMemberActionInput struct {
	OrgID  string `path:"org_id" format:"uuid" doc:"Organization ID"`
	UserID string `path:"user_id" format:"uuid" doc:"Target member's user ID"`
}
type specMemberActionOutput struct {
	Body struct {
		Status string `json:"status"`
		UserID string `json:"user_id"`
	}
}

type specUpdateOrgMFASettingsInput struct {
	OrgID string                   `path:"org_id" format:"uuid" doc:"Organization ID"`
	Body  updateOrgMFASettingsBody `json:"body"`
}
type specUpdateOrgMFASettingsOutput struct {
	Body struct {
		MFARequiredAll           bool  `json:"mfa_required_all"`
		MFARememberDeviceAllowed bool  `json:"mfa_remember_device_allowed"`
		MFARememberDeviceDays    int32 `json:"mfa_remember_device_days"`
	}
}

func registerOrgMFASpecOps(api huma.API) {
	huma.Register(api, huma.Operation{
		OperationID: "reset-member-mfa",
		Method:      http.MethodPost,
		Path:        "/orgs/{org_id}/members/{user_id}/reset-mfa",
		Summary:     "Reset a member's MFA",
		Tags:        []string{"Members"},
	}, noopHandler[specMemberActionInput, specMemberActionOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "force-member-password-reset",
		Method:      http.MethodPost,
		Path:        "/orgs/{org_id}/members/{user_id}/force-password-reset",
		Summary:     "Force a member to reset their password",
		Tags:        []string{"Members"},
	}, noopHandler[specMemberActionInput, specMemberActionOutput]())

	huma.Register(api, huma.Operation{
		OperationID:   "require-member-mfa",
		Method:        http.MethodPost,
		Path:          "/orgs/{org_id}/members/{user_id}/require-mfa",
		Summary:       "Require MFA for a member",
		Tags:          []string{"Members"},
		DefaultStatus: http.StatusCreated,
	}, noopHandler[specMemberActionInput, specMemberActionOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "unrequire-member-mfa",
		Method:      http.MethodDelete,
		Path:        "/orgs/{org_id}/members/{user_id}/require-mfa",
		Summary:     "Remove a member's MFA requirement",
		Tags:        []string{"Members"},
	}, noopHandler[specMemberActionInput, struct{}]())

	huma.Register(api, huma.Operation{
		OperationID: "update-org-mfa-settings",
		Method:      http.MethodPatch,
		Path:        "/orgs/{org_id}/mfa-settings",
		Summary:     "Update organization MFA settings",
		Tags:        []string{"Organizations"},
	}, noopHandler[specUpdateOrgMFASettingsInput, specUpdateOrgMFASettingsOutput]())
}

// ── API Keys spec-only declarations ───────────────────────────────────────

type specCreateAPIKeyInput struct {
	OrgID string           `path:"org_id" format:"uuid" doc:"Organization ID"`
	Body  createAPIKeyBody `json:"body"`
}
type specCreateAPIKeyOutput struct {
	Location string `header:"Location"`
	Body     createAPIKeyResponse
}

type specListAPIKeysInput struct {
	OrgID string `path:"org_id" format:"uuid" doc:"Organization ID"`
}
type specListAPIKeysOutput struct {
	Body struct {
		Items []apiKeyEntry `json:"items"`
	}
}

type specRevokeAPIKeyInput struct {
	OrgID string `path:"org_id" format:"uuid" doc:"Organization ID"`
	ID    string `path:"id" format:"uuid" doc:"API Key ID"`
}

func registerAPIKeysSpecOps(api huma.API) {
	huma.Register(api, huma.Operation{
		OperationID:   "create-api-key",
		Method:        http.MethodPost,
		Path:          "/orgs/{org_id}/api-keys",
		Summary:       "Create an API key",
		Tags:          []string{"API Keys"},
		DefaultStatus: http.StatusCreated,
	}, noopHandler[specCreateAPIKeyInput, specCreateAPIKeyOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "list-api-keys",
		Method:      http.MethodGet,
		Path:        "/orgs/{org_id}/api-keys",
		Summary:     "List API keys",
		Tags:        []string{"API Keys"},
	}, noopHandler[specListAPIKeysInput, specListAPIKeysOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "revoke-api-key",
		Method:      http.MethodDelete,
		Path:        "/orgs/{org_id}/api-keys/{id}",
		Summary:     "Revoke an API key",
		Tags:        []string{"API Keys"},
	}, noopHandler[specRevokeAPIKeyInput, struct{}]())
}

// ── Watchlists spec-only declarations ────────────────────────────────────────

type specCreateWatchlistInput struct {
	OrgID string              `path:"org_id" format:"uuid" doc:"Organization ID"`
	Body  createWatchlistBody `json:"body"`
}
type specCreateWatchlistOutput struct {
	Location string `header:"Location"`
	Body     watchlistEntry
}

type specGetWatchlistInput struct {
	OrgID string `path:"org_id" format:"uuid" doc:"Organization ID"`
	ID    string `path:"id" format:"uuid" doc:"Watchlist ID"`
}
type specGetWatchlistOutput struct {
	Body watchlistEntry
}

type specListWatchlistsInput struct {
	OrgID  string `path:"org_id" format:"uuid" doc:"Organization ID"`
	Cursor string `query:"cursor" doc:"Pagination cursor: the next_cursor of the previous page. A value the server cannot decode answers 400 with problem type urn:cvert:error:invalid_cursor; list again from the first page."`
	Limit  int    `query:"limit" minimum:"1" maximum:"20" default:"20" doc:"Watchlists per page, from 1 to 20. Absent, or given once with an empty value (?limit=), it is the largest size. A value outside that range, one that is not an integer, or a repeated limit answers 422 at query.limit. next_cursor is present only when another entry follows the page."`
}
type specListWatchlistsOutput struct {
	Body struct {
		Items      []watchlistEntry `json:"items"`
		NextCursor string           `json:"next_cursor,omitempty"`
	}
}

type specUpdateWatchlistInput struct {
	OrgID string             `path:"org_id" format:"uuid" doc:"Organization ID"`
	ID    string             `path:"id" format:"uuid" doc:"Watchlist ID"`
	Body  patchWatchlistBody `json:"body"`
}
type specUpdateWatchlistOutput struct {
	Body watchlistEntry
}

type specDeleteWatchlistInput struct {
	OrgID string `path:"org_id" format:"uuid" doc:"Organization ID"`
	ID    string `path:"id" format:"uuid" doc:"Watchlist ID"`
}

type specCreateWatchlistItemInput struct {
	OrgID       string                  `path:"org_id" format:"uuid" doc:"Organization ID"`
	WatchlistID string                  `path:"id" format:"uuid" doc:"Watchlist ID"`
	Body        createWatchlistItemBody `json:"body"`
}
type specCreateWatchlistItemOutput struct {
	Location string `header:"Location"`
	Body     watchlistItemEntry
}

type specListWatchlistItemsInput struct {
	OrgID       string `path:"org_id" format:"uuid" doc:"Organization ID"`
	WatchlistID string `path:"id" format:"uuid" doc:"Watchlist ID"`
	ItemType    string `query:"item_type" enum:"package,cpe,cve" doc:"List only items of this type. Give it at most once: an empty, repeated or unknown value is refused with 400."`
	Cursor      string `query:"cursor" doc:"Pagination cursor: the next_cursor of the previous page. A value the server cannot decode answers 400 with problem type urn:cvert:error:invalid_cursor; list again from the first page."`
	Limit       int    `query:"limit" minimum:"1" maximum:"50" default:"50" doc:"Items per page, from 1 to 50. Absent, or given once with an empty value (?limit=), it is the largest size. A value outside that range, one that is not an integer, or a repeated limit answers 422 at query.limit. next_cursor is present only when another entry follows the page."`
}
type specListWatchlistItemsOutput struct {
	Body struct {
		Items      []watchlistItemEntry `json:"items"`
		NextCursor string               `json:"next_cursor,omitempty"`
	}
}

type specReplaceWatchlistItemsInput struct {
	OrgID       string                    `path:"org_id" format:"uuid" doc:"Organization ID"`
	WatchlistID string                    `path:"id" format:"uuid" doc:"Watchlist ID"`
	Body        replaceWatchlistItemsBody `json:"body"`
}
type specReplaceWatchlistItemsOutput struct {
	Body watchlistItemsReplaced
}

type specReplaceWatchlistCVEItemsInput struct {
	OrgID       string                       `path:"org_id" format:"uuid" doc:"Organization ID"`
	WatchlistID string                       `path:"id" format:"uuid" doc:"Watchlist ID"`
	Body        replaceWatchlistCVEItemsBody `json:"body"`
}

type specDeleteWatchlistItemInput struct {
	OrgID       string `path:"org_id" format:"uuid" doc:"Organization ID"`
	WatchlistID string `path:"id" format:"uuid" doc:"Watchlist ID"`
	ItemID      string `path:"item_id" format:"uuid" doc:"Watchlist Item ID"`
}

// watchlistCVEItemChangeText says what a change of a watchlist's CVE items does to the rules bound to it.
const watchlistCVEItemChangeText = "Rules bound to the watchlist stay active and " +
	"are not re-activated: they consider added CVE items at their next evaluation run, under the ordinary event " +
	"deduplication and delivery rules: a CVE that already has an open event for a rule at the same material hash " +
	"does not fire again; once its material hash changes, a CVE that still matches gets another event while the first stays open. " +
	"Add CVEs only once every bound rule has the status active: while a rule is activating, its first scan records the CVEs that " +
	"match, those added meanwhile included, and sends no alert for them."

// watchlistPackageItemChangeText says what a change of a watchlist's package or CPE items does to the rules bound to it.
const watchlistPackageItemChangeText = "Package items with a version are considered at the next evaluation run too: an added one " +
	"alerts on the vulnerabilities its version already has, and a version that is removed or changed resolves the events that no longer apply. " +
	"Adding or removing a package item without a version, or a CPE item, starts no scan of the CVEs already in " +
	"the corpus and resolves no event at once: an existing CVE is evaluated against the changed list only when some other " +
	"path selects it (the CVE changes, or it falls inside the two-minute window the batch and EPSS scans re-read behind their cursors)."

func registerWatchlistsSpecOps(api huma.API) {
	huma.Register(api, huma.Operation{
		OperationID:   "create-watchlist",
		Method:        http.MethodPost,
		Path:          "/orgs/{org_id}/watchlists",
		Summary:       "Create a watchlist",
		Tags:          []string{"Watchlists"},
		DefaultStatus: http.StatusCreated,
	}, noopHandler[specCreateWatchlistInput, specCreateWatchlistOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "get-watchlist",
		Method:      http.MethodGet,
		Path:        "/orgs/{org_id}/watchlists/{id}",
		Summary:     "Get a watchlist",
		Tags:        []string{"Watchlists"},
	}, noopHandler[specGetWatchlistInput, specGetWatchlistOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "list-watchlists",
		Method:      http.MethodGet,
		Path:        "/orgs/{org_id}/watchlists",
		Summary:     "List watchlists",
		Tags:        []string{"Watchlists"},
	}, noopHandler[specListWatchlistsInput, specListWatchlistsOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "update-watchlist",
		Method:      http.MethodPatch,
		Path:        "/orgs/{org_id}/watchlists/{id}",
		Summary:     "Update a watchlist",
		Tags:        []string{"Watchlists"},
	}, noopHandler[specUpdateWatchlistInput, specUpdateWatchlistOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "delete-watchlist",
		Method:      http.MethodDelete,
		Path:        "/orgs/{org_id}/watchlists/{id}",
		Summary:     "Delete a watchlist",
		Tags:        []string{"Watchlists"},
	}, noopHandler[specDeleteWatchlistInput, struct{}]())

	huma.Register(api, huma.Operation{
		OperationID: "create-watchlist-item",
		Method:      http.MethodPost,
		Path:        "/orgs/{org_id}/watchlists/{id}/items",
		Summary:     "Add an item to a watchlist",
		Description: "Adds one item to the watchlist. Answers 409 with problem type urn:cvert:error:watchlist_item_exists " +
			"when an identical item is already on the watchlist, so the caller can treat the item as present. " +
			"A package already listed with a different namespace is a 409 without that type: the stored item is not the one requested. " +
			"A field that applies to another item type (ecosystem, package_name, namespace, version and purl to package, cpe_normalized to cpe, " +
			"cve_id to cve) is refused with 422 at that field, such as body.package_name on a cve item. " +
			"A field sent as JSON null counts as absent and is accepted; a field sent as any string, the empty string included, counts as sent. " +
			"Fields by item_type, refused with 422 when missing or invalid: package needs ecosystem (an OSV ecosystem name) and " +
			"package_name (1 to 255 characters, not blank), and takes namespace (at most 255 characters; the empty string means none, and one of only whitespace is refused); " +
			"it also takes version (1 to 256 characters), for the ecosystems that field names, or purl in place of the other four; " +
			"cpe needs cpe_normalized (starting with cpe:2.3:, at most 512 characters, stored in lower case); cve needs cve_id (a CVE identifier " +
			"such as CVE-2024-3094, at most 32 characters, stored in upper case). No text field may hold a NUL character. " +
			"A package is unique on a watchlist by ecosystem, package_name and version, so two versions of one package are two items, while an item's identity also includes the " +
			"namespace: that is why the same package with another namespace is the 409 without a type. " +
			watchlistCVEItemChangeText + " " + watchlistPackageItemChangeText,
		Tags:          []string{"Watchlists"},
		DefaultStatus: http.StatusCreated,
	}, noopHandler[specCreateWatchlistItemInput, specCreateWatchlistItemOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "list-watchlist-items",
		Method:      http.MethodGet,
		Path:        "/orgs/{org_id}/watchlists/{id}/items",
		Summary:     "List watchlist items",
		Description: "Lists the watchlist's items, limit to a page (default and at most 50), ordered by item ID ascending. Pass next_cursor as cursor for the next page. " +
			"A watchlist that does not exist in the org, or has been deleted, answers 404.",
		Tags: []string{"Watchlists"},
	}, noopHandler[specListWatchlistItemsInput, specListWatchlistItemsOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "replace-watchlist-items",
		Method:      http.MethodPut,
		Path:        "/orgs/{org_id}/watchlists/{id}/items",
		Summary:     "Replace all items in a watchlist",
		Description: "Makes the watchlist hold exactly the items in the request, in one transaction, " +
			"and returns how many were added, removed and left unchanged. Repeating a request changes nothing. " +
			"Each item is validated as a single add validates it, and one invalid item refuses the whole request: " +
			"a field that applies to another item type is refused with 422 at that field of the item, such as body.items[2].package_name on a cve item; " +
			"JSON null counts as absent, while any string, the empty string included, counts as sent. " +
			"Takes at most 10000 items within the 1 MiB request limit. " +
			watchlistCVEItemChangeText + " " + watchlistPackageItemChangeText,
		Tags: []string{"Watchlists"},
	}, noopHandler[specReplaceWatchlistItemsInput, specReplaceWatchlistItemsOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "replace-watchlist-cve-items",
		Method:      http.MethodPut,
		Path:        "/orgs/{org_id}/watchlists/{id}/cve-items",
		Summary:     "Replace the CVE items in a watchlist",
		Description: "Makes the watchlist's CVE items exactly the CVE IDs in the request, in one transaction, and returns " +
			"how many CVE items were added, removed and left unchanged. It replaces every CVE item on the watchlist, " +
			"including ones added by hand or by another writer. Package and CPE items are not changed. " +
			"An empty cve_ids array removes every CVE item; a missing or null cve_ids is refused. " +
			"IDs are validated as for a single cve item and stored in upper case; an ID that appears more than once counts once, " +
			"and one invalid ID refuses the whole request. Repeating a request converges on the same list, and the counts " +
			"describe only that request: a second run of the same request reports every item unchanged. " +
			"Takes at most 10000 IDs within the 1 MiB request limit. " +
			watchlistCVEItemChangeText + " " + watchlistPackageItemChangeText,
		Tags: []string{"Watchlists"},
	}, noopHandler[specReplaceWatchlistCVEItemsInput, specReplaceWatchlistItemsOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "delete-watchlist-item",
		Method:      http.MethodDelete,
		Path:        "/orgs/{org_id}/watchlists/{id}/items/{item_id}",
		Summary:     "Remove an item from a watchlist",
		Tags:        []string{"Watchlists"},
	}, noopHandler[specDeleteWatchlistItemInput, struct{}]())
}

// ── Alert Rules spec-only declarations ───────────────────────────────────────

type specCreateAlertRuleInput struct {
	OrgID string              `path:"org_id" format:"uuid" doc:"Organization ID"`
	Body  createAlertRuleBody `json:"body"`
}
type specCreateAlertRuleOutput struct {
	Location string `header:"Location"`
	Body     alertRuleEntry
}

type specListAlertRulesInput struct {
	OrgID  string `path:"org_id" format:"uuid" doc:"Organization ID"`
	Status string `query:"status" enum:"draft,activating,active,error,disabled" doc:"Only rules with this status. Any other value, an empty one or a repeated parameter answers 400."`
	Cursor string `query:"cursor" doc:"Pagination cursor: the next_cursor of the previous page. A value the server cannot decode answers 400 with problem type urn:cvert:error:invalid_cursor; list again from the first page."`
	Limit  int    `query:"limit" minimum:"1" maximum:"20" default:"20" doc:"Rules per page, from 1 to 20. Absent, or given once with an empty value (?limit=), it is the largest size. A value outside that range, one that is not an integer, or a repeated limit answers 422 at query.limit. next_cursor is present only when another entry follows the page."`
}
type specListAlertRulesOutput struct {
	Body struct {
		Items      []alertRuleEntry `json:"items"`
		NextCursor string           `json:"next_cursor,omitempty"`
	}
}

type specGetAlertRuleInput struct {
	OrgID string `path:"org_id" format:"uuid" doc:"Organization ID"`
	ID    string `path:"id" format:"uuid" doc:"Alert Rule ID"`
}
type specGetAlertRuleOutput struct {
	Body alertRuleEntry
}

type specUpdateAlertRuleInput struct {
	OrgID string             `path:"org_id" format:"uuid" doc:"Organization ID"`
	ID    string             `path:"id" format:"uuid" doc:"Alert Rule ID"`
	Body  patchAlertRuleBody `json:"body"`
}
type specUpdateAlertRuleOutput struct {
	Body alertRuleEntry
}

type specDeleteAlertRuleInput struct {
	OrgID string `path:"org_id" format:"uuid" doc:"Organization ID"`
	ID    string `path:"id" format:"uuid" doc:"Alert Rule ID"`
}

type specValidateAlertRuleInput struct {
	OrgID string           `path:"org_id" format:"uuid" doc:"Organization ID"`
	Body  validateRuleBody `json:"body"`
}
type specValidateAlertRuleOutput struct {
	Body validateRuleResponse
}

type specDryRunAlertRuleInput struct {
	OrgID string             `path:"org_id" format:"uuid" doc:"Organization ID"`
	ID    string             `path:"id" format:"uuid" doc:"Alert Rule ID"`
	Body  *dryRunOptionsBody `json:"body"`
}

// dryRunDescription describes what both dry-run operations answer.
const dryRunDescription = "Evaluates the rule against the current CVE corpus without writing alert events, " +
	"and returns the number of matching CVEs and up to 10 of their IDs. The counts are matches, not notifications: " +
	"delivery batches matches (debounce), so the number of notifications sent would differ.\n\n" +
	"With lookback_days, the response adds a lookback block. It counts the CVEs that match the rule on current data " +
	"and whose date_published is in [since, time of the request], where since is lookback_days times 24 hours " +
	"before the request, in whole seconds. CVEs with no date_published are not counted, and their number is not reported. " +
	"Its basis, current_data_published_in_window, marks it as an estimate from current data, not a replay: " +
	"no history of past field values is kept, so a CVE counts by its current fields, and one that matched in the past " +
	"but no longer does is not counted. per_week has one entry per ISO week (Monday, UTC) from the week containing since " +
	"through the current week, weeks with no matches included. When the look-back query reads more than 5,000 candidate " +
	"CVEs, the block has partial true and no counts.\n\n" +
	"Each dry-run query has a 10-second limit; a dry-run that runs past it answers 503 with problem type " +
	"urn:cvert:error:dry_run_time_limit: narrow the rule or the look-back. At most 2 dry-runs, of saved and unsaved rules " +
	"together, run at once on a server; a dry-run that finds none free answers 503 with problem type " +
	"urn:cvert:error:dry_run_busy and Retry-After: 1: retry after that many seconds."

type specDryRunUnsavedAlertRuleInput struct {
	OrgID string         `path:"org_id" format:"uuid" doc:"Organization ID"`
	Body  dryRunRuleBody `json:"body"`
}

type specDryRunAlertRuleOutput struct {
	Body dryRunResponse
}

type specListRuleChannelsInput struct {
	OrgID string `path:"org_id" format:"uuid" doc:"Organization ID"`
	ID    string `path:"id" format:"uuid" doc:"Alert Rule ID"`
}
type specListRuleChannelsOutput struct {
	Body struct {
		Items []ChannelEntry `json:"items"`
	}
}

type specBindRuleChannelInput struct {
	OrgID     string `path:"org_id" format:"uuid" doc:"Organization ID"`
	ID        string `path:"id" format:"uuid" doc:"Alert Rule ID"`
	ChannelID string `path:"channel_id" format:"uuid" doc:"Notification Channel ID"`
}

type specUnbindRuleChannelInput struct {
	OrgID     string `path:"org_id" format:"uuid" doc:"Organization ID"`
	ID        string `path:"id" format:"uuid" doc:"Alert Rule ID"`
	ChannelID string `path:"channel_id" format:"uuid" doc:"Notification Channel ID"`
}

func registerAlertRulesSpecOps(api huma.API) {
	// The handler answers 201 for a rule that is ready at creation and 202 for
	// one that needs an activation scan first; both carry the rule and Location.
	// huma adds its default error response only to operations with a single
	// response, so this operation declares it explicitly.
	schemas := api.OpenAPI().Components.Schemas
	ruleSchema := schemas.Schema(reflect.TypeFor[alertRuleEntry](), true, "")
	errSchema := schemas.Schema(reflect.TypeFor[huma.ErrorModel](), true, "")
	huma.Register(api, huma.Operation{
		OperationID:   "create-alert-rule",
		Method:        http.MethodPost,
		Path:          "/orgs/{org_id}/alert-rules",
		Summary:       "Create an alert rule",
		Description:   "A name that another rule of the organization has answers 409 with problem type " + problemTypeAlertRuleNameTaken + ".",
		Tags:          []string{"Alert Rules"},
		DefaultStatus: http.StatusCreated,
		Responses: map[string]*huma.Response{
			"202": {
				Description: "Accepted: the rule is activating while its initial scan runs",
				Headers:     map[string]*huma.Param{"Location": {Schema: &huma.Schema{Type: huma.TypeString}}},
				Content:     map[string]*huma.MediaType{"application/json": {Schema: ruleSchema}},
			},
			"default": {
				Description: "Error",
				Content:     map[string]*huma.MediaType{"application/problem+json": {Schema: errSchema}},
			},
		},
	}, noopHandler[specCreateAlertRuleInput, specCreateAlertRuleOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "list-alert-rules",
		Method:      http.MethodGet,
		Path:        "/orgs/{org_id}/alert-rules",
		Summary:     "List alert rules",
		Description: "Newest first by creation, limit rules per page (default and at most 20); pass next_cursor as cursor for the next page. " +
			"A query string that does not parse (a semicolon separator, a bad percent escape) answers 400.",
		Tags: []string{"Alert Rules"},
	}, noopHandler[specListAlertRulesInput, specListAlertRulesOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "get-alert-rule",
		Method:      http.MethodGet,
		Path:        "/orgs/{org_id}/alert-rules/{id}",
		Summary:     "Get an alert rule",
		Tags:        []string{"Alert Rules"},
	}, noopHandler[specGetAlertRuleInput, specGetAlertRuleOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "update-alert-rule",
		Method:      http.MethodPatch,
		Path:        "/orgs/{org_id}/alert-rules/{id}",
		Summary:     "Update an alert rule",
		Description: "Two problem types tell the 409s apart. " + problemTypeAlertRuleNameTaken + ": another rule of the organization has the name. " +
			problemTypeAlertRuleActivating + ": the rule is activating, and logic, conditions and watchlist_ids can change only when its scan has finished.\n\n" +
			"enabled true on a rule that is not running and cannot be evaluated as it is stored answers 422 with the errors that its dry-run gives, " +
			"at rule.conditions[i] or rule.conditions; conditions sent in the same request replace the stored ones, and their errors are at body.conditions[i].",
		Tags: []string{"Alert Rules"},
	}, noopHandler[specUpdateAlertRuleInput, specUpdateAlertRuleOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "delete-alert-rule",
		Method:      http.MethodDelete,
		Path:        "/orgs/{org_id}/alert-rules/{id}",
		Summary:     "Delete an alert rule",
		Tags:        []string{"Alert Rules"},
	}, noopHandler[specDeleteAlertRuleInput, struct{}]())

	huma.Register(api, huma.Operation{
		OperationID: "validate-alert-rule",
		Method:      http.MethodPost,
		Path:        "/orgs/{org_id}/alert-rules/validate",
		Summary:     "Validate alert rule DSL",
		Description: "Checks a rule's logic and conditions as create and update check them, and stores nothing. It does not check that watchlist_ids name watchlists of the organization. valid is false when errors holds an entry; index -1 is an error of the rule as a whole. " +
			"A rule may hold at most 10 text search conditions: fts_query, and contains, starts_with and ends_with on description_primary and affected.package. " +
			"The same limit holds for a saved search.",
		Tags: []string{"Alert Rules"},
	}, noopHandler[specValidateAlertRuleInput, specValidateAlertRuleOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "dry-run-unsaved-alert-rule",
		Method:      http.MethodPost,
		Path:        "/orgs/{org_id}/alert-rules/dry-run",
		Summary:     "Dry-run an alert rule that is not saved",
		Description: dryRunDescription + "\n\n" +
			"The rule is validated as create validates it, compiled for this org, and evaluated; nothing is stored. " +
			"The first check that fails answers 422 with errors at: body.lookback_days (outside 1-365); " +
			"body.watchlist_ids[i] for each watchlist ID that is not a UUID, the first 10 by index at most; " +
			"body.logic (not \"and\" or \"or\"); " +
			"body.conditions[i], with the condition's field or the key at fault appended (.<field> or .<key>), or body.conditions, for DSL errors " +
			"(warnings do not block); body.watchlist_ids when a watchlist is not in this org. " +
			"An API key with the watch scope is refused (403, urn:cvert:error:key_scope).",
		Tags: []string{"Alert Rules"},
	}, noopHandler[specDryRunUnsavedAlertRuleInput, specDryRunAlertRuleOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "dry-run-alert-rule",
		Method:      http.MethodPost,
		Path:        "/orgs/{org_id}/alert-rules/{id}/dry-run",
		Summary:     "Dry-run an alert rule",
		Description: dryRunDescription + "\n\nThe request body is optional; with none, the response has no lookback block.\n\n" +
			"A saved rule that cannot be evaluated as it is stored answers 422 with errors at rule.conditions[i], " +
			"with the condition's field or the key at fault appended, or at rule.conditions. " +
			"Create and update refuse such a rule, so only one stored before a check existed, or written in the database, can be one.",
		Tags: []string{"Alert Rules"},
	}, noopHandler[specDryRunAlertRuleInput, specDryRunAlertRuleOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "list-rule-channels",
		Method:      http.MethodGet,
		Path:        "/orgs/{org_id}/alert-rules/{id}/channels",
		Summary:     "List channels bound to a rule",
		Tags:        []string{"Alert Rules"},
	}, noopHandler[specListRuleChannelsInput, specListRuleChannelsOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "bind-rule-channel",
		Method:      http.MethodPut,
		Path:        "/orgs/{org_id}/alert-rules/{id}/channels/{channel_id}",
		Summary:     "Bind a channel to a rule",
		Tags:        []string{"Alert Rules"},
	}, noopHandler[specBindRuleChannelInput, struct{}]())

	huma.Register(api, huma.Operation{
		OperationID: "unbind-rule-channel",
		Method:      http.MethodDelete,
		Path:        "/orgs/{org_id}/alert-rules/{id}/channels/{channel_id}",
		Summary:     "Unbind a channel from a rule",
		Tags:        []string{"Alert Rules"},
	}, noopHandler[specUnbindRuleChannelInput, struct{}]())
}

// ── Alert Events spec-only declarations ──────────────────────────────────────

type specListAlertEventsInput struct {
	OrgID          string `path:"org_id" format:"uuid" doc:"Organization ID"`
	RuleID         string `query:"rule_id" doc:"Filter by rule ID"`
	CveID          string `query:"cve_id" doc:"Filter by CVE ID"`
	LastMatchState string `query:"last_match_state" enum:"true,false" doc:"true: only open events; false: only resolved ones. Any other value, an empty one or a repeated parameter answers 400. In the feed, a poller that must see resolves does not set it."`
	Since          string `query:"since" format:"date-time" doc:"RFC3339 time: only events whose last fire (last_fired_at) is at or after it. A resolve does not change last_fired_at, so in the feed since can hide a recent resolve of an event that last fired before it."`
	Cursor         string `query:"cursor" doc:"Pagination cursor for the default, descending order: the next_cursor of the previous page. An empty value is treated as absent. Only a non-empty value the server cannot decode answers 400 with problem type urn:cvert:error:invalid_cursor."`
	Order          string `query:"order" enum:"desc,asc" default:"desc" doc:"desc (default): newest first by first fire, paged with cursor. asc: feed order, for polling, paged with after."`
	After          string `query:"after" doc:"With order=asc: the next_cursor of the previous response, kept with the same filters. Omit it, or send it empty, to start from the beginning of the feed. Only a non-empty value the server cannot decode, or one of another cursor format version, answers 400 with problem type urn:cvert:error:invalid_cursor: the stored position is unusable, so start again without after and reconcile by event id."`
	Limit          int    `query:"limit" minimum:"1" maximum:"1000" default:"100" doc:"Events per page; at most 100 with expand=rule."`
	Expand         string `query:"expand" doc:"Comma-separated context to embed in each event, read in the same query: cve (severity, CVSS, KEV, EPSS, status) and rule (name and the watchlist items that match the CVE). Example: cve,rule."`
}
type specListAlertEventsOutput struct {
	Body struct {
		Items      []alertEventEntry `json:"items"`
		NextCursor string            `json:"next_cursor,omitempty"`
	}
}

func registerAlertEventsSpecOps(api huma.API) {
	huma.Register(api, huma.Operation{
		OperationID: "list-alert-events",
		Method:      http.MethodGet,
		Path:        "/orgs/{org_id}/alert-events",
		Summary:     "List alert events",
		Description: "With order=asc the list is a feed that synchronises each event's current state; it is not a history of transitions. " +
			"Each event has one entry. Each change to it (its first fire, a reopen, a resolve, or a move to a new CVE ID when an advisory is renamed) " +
			"moves that entry to a new position, so the changes made between two polls arrive as one entry showing the state now: " +
			"open, resolved and reopened again between polls arrives as one open entry. last_match_state says whether the event is open, " +
			"times_fired counts its fires.\n\n" +
			"To poll: pass the previous response's next_cursor as after. Upsert each entry by id, and commit the effects of a page before " +
			"storing its next_cursor, so that a crash does not skip a page. Resuming from the older cursor runs a new query: some events " +
			"can arrive again (the upsert by id absorbs them), and the page can differ from the one before the crash, because events " +
			"changed and moved later in the feed, or were deleted by retention, in between. A page shorter than limit means the poller " +
			"has caught up; keep the cursor for the next run. next_cursor is absent only when the request had no after (or an empty one) " +
			"and the page is empty (no events yet, or none that match the filters); poll again without after.\n\n" +
			"Filters apply to each event's current state. An entry whose current state a filter excludes is skipped when the cursor " +
			"advances past it; an empty filtered page returns the cursor it was given. The same event id comes back if the event later " +
			"changes to a state the filter admits. So a poller filtered on last_match_state=true does not see resolves, and a poller that " +
			"must see them does not filter on state. The filters are part of a polling subscription: do not change them between polls that " +
			"use one stored cursor. since compares the last fire, which a resolve does not move, so since with after can hide a recent " +
			"resolve of an older fire.\n\n" +
			"Retention deletes an event once it has been resolved for longer than the org's alert-event retention period, and an open " +
			"event only if it last fired longer ago than that and can no longer resolve: its rule was deleted or switched off that long " +
			"ago, its CVE ID no longer exists, or a later open event of the same rule and CVE took its place. A deletion has no feed " +
			"entry, however short the poller's absence. A consumer that keeps a complete local copy reconciles " +
			"periodically (reads again without after, matching events by id) instead of trusting its cursor alone.\n\n" +
			"expand fields describe the rule and the CVE as they are now, not as they were when the event fired. With expand=rule, " +
			"limit is at most 100. A query string that does not parse (a semicolon separator, a bad percent escape) answers 400.",
		Tags: []string{"Alert Events"},
	}, noopHandler[specListAlertEventsInput, specListAlertEventsOutput]())
}

// ── Channels spec-only declarations ──────────────────────────────────────────

type specCreateChannelInput struct {
	OrgID string            `path:"org_id" format:"uuid" doc:"Organization ID"`
	Body  createChannelBody `json:"body"`
}
type specCreateChannelOutput struct {
	Location string `header:"Location"`
	Body     channelCreateEntry
}

type specListChannelsInput struct {
	OrgID string `path:"org_id" format:"uuid" doc:"Organization ID"`
}
type specListChannelsOutput struct {
	Body struct {
		Items []ChannelEntry `json:"items"`
	}
}

type specGetChannelInput struct {
	OrgID string `path:"org_id" format:"uuid" doc:"Organization ID"`
	ID    string `path:"id" format:"uuid" doc:"Channel ID"`
}
type specGetChannelOutput struct {
	Body ChannelEntry
}

type specUpdateChannelInput struct {
	OrgID string           `path:"org_id" format:"uuid" doc:"Organization ID"`
	ID    string           `path:"id" format:"uuid" doc:"Channel ID"`
	Body  patchChannelBody `json:"body"`
}
type specUpdateChannelOutput struct {
	Body ChannelEntry
}

type specDeleteChannelInput struct {
	OrgID string `path:"org_id" format:"uuid" doc:"Organization ID"`
	ID    string `path:"id" format:"uuid" doc:"Channel ID"`
}

type specRotateSecretInput struct {
	OrgID string `path:"org_id" format:"uuid" doc:"Organization ID"`
	ID    string `path:"id" format:"uuid" doc:"Channel ID"`
}
type specRotateSecretOutput struct {
	Body rotateSecretResponse
}

type specClearSecondaryInput struct {
	OrgID string `path:"org_id" format:"uuid" doc:"Organization ID"`
	ID    string `path:"id" format:"uuid" doc:"Channel ID"`
}

type specTestChannelInput struct {
	OrgID string `path:"org_id" format:"uuid" doc:"Organization ID"`
	ID    string `path:"id" format:"uuid" doc:"Channel ID"`
}
type specTestChannelOutput struct {
	Body testChannelResult
}

func registerChannelsSpecOps(api huma.API) {
	huma.Register(api, huma.Operation{
		OperationID:   "create-channel",
		Method:        http.MethodPost,
		Path:          "/orgs/{org_id}/channels",
		Summary:       "Create a notification channel",
		Tags:          []string{"Channels"},
		DefaultStatus: http.StatusCreated,
	}, noopHandler[specCreateChannelInput, specCreateChannelOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "list-channels",
		Method:      http.MethodGet,
		Path:        "/orgs/{org_id}/channels",
		Summary:     "List notification channels",
		Tags:        []string{"Channels"},
	}, noopHandler[specListChannelsInput, specListChannelsOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "get-channel",
		Method:      http.MethodGet,
		Path:        "/orgs/{org_id}/channels/{id}",
		Summary:     "Get a notification channel",
		Tags:        []string{"Channels"},
	}, noopHandler[specGetChannelInput, specGetChannelOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "update-channel",
		Method:      http.MethodPatch,
		Path:        "/orgs/{org_id}/channels/{id}",
		Summary:     "Update a notification channel",
		Tags:        []string{"Channels"},
	}, noopHandler[specUpdateChannelInput, specUpdateChannelOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "delete-channel",
		Method:      http.MethodDelete,
		Path:        "/orgs/{org_id}/channels/{id}",
		Summary:     "Delete a notification channel",
		Tags:        []string{"Channels"},
	}, noopHandler[specDeleteChannelInput, struct{}]())

	huma.Register(api, huma.Operation{
		OperationID: "rotate-channel-secret",
		Method:      http.MethodPost,
		Path:        "/orgs/{org_id}/channels/{id}/rotate-secret",
		Summary:     "Rotate signing secret",
		Tags:        []string{"Channels"},
	}, noopHandler[specRotateSecretInput, specRotateSecretOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "clear-channel-secondary-secret",
		Method:      http.MethodPost,
		Path:        "/orgs/{org_id}/channels/{id}/clear-secondary",
		Summary:     "Clear secondary signing secret",
		Tags:        []string{"Channels"},
	}, noopHandler[specClearSecondaryInput, struct{}]())

	// Extra Responses entries disable huma's automatic "default" error response,
	// so it is declared here too.
	schemas := api.OpenAPI().Components.Schemas
	resultSchema := schemas.Schema(reflect.TypeFor[testChannelResult](), true, "")
	errSchema := schemas.Schema(reflect.TypeFor[huma.ErrorModel](), true, "")
	huma.Register(api, huma.Operation{
		OperationID: "test-channel",
		Method:      http.MethodPost,
		Path:        "/orgs/{org_id}/channels/{id}/test",
		Summary:     "Test a notification channel",
		Tags:        []string{"Channels"},
		Responses: map[string]*huma.Response{
			"502": {
				Description: "The test notification was not delivered; error says why",
				Content:     map[string]*huma.MediaType{"application/json": {Schema: resultSchema}},
			},
			"default": {
				Description: "Error",
				Content:     map[string]*huma.MediaType{"application/problem+json": {Schema: errSchema}},
			},
		},
	}, noopHandler[specTestChannelInput, specTestChannelOutput]())
}

// ── Deliveries spec-only declarations ────────────────────────────────────────

type specListDeliveriesInput struct {
	OrgID     string `path:"org_id" format:"uuid" doc:"Organization ID"`
	RuleID    string `query:"rule_id" doc:"Filter by rule ID"`
	ChannelID string `query:"channel_id" doc:"Filter by channel ID"`
	Status    string `query:"status" enum:"pending,processing,succeeded,failed,cancelled" doc:"Filter by status"`
	Cursor    string `query:"cursor" doc:"Pagination cursor"`
	Limit     int    `query:"limit" doc:"Max items per page (1-200, default 50)"`
}
type specListDeliveriesOutput struct {
	Body struct {
		Items      []DeliveryEntry `json:"items"`
		NextCursor string          `json:"next_cursor,omitempty"`
	}
}

type specGetDeliveryInput struct {
	OrgID string `path:"org_id" format:"uuid" doc:"Organization ID"`
	ID    string `path:"id" format:"uuid" doc:"Delivery ID"`
}
type specGetDeliveryOutput struct {
	Body deliveryDetail
}

type specReplayDeliveryInput struct {
	OrgID string `path:"org_id" format:"uuid" doc:"Organization ID"`
	ID    string `path:"id" format:"uuid" doc:"Delivery ID"`
}

func registerDeliveriesSpecOps(api huma.API) {
	huma.Register(api, huma.Operation{
		OperationID: "list-deliveries",
		Method:      http.MethodGet,
		Path:        "/orgs/{org_id}/deliveries",
		Summary:     "List deliveries",
		Tags:        []string{"Deliveries"},
	}, noopHandler[specListDeliveriesInput, specListDeliveriesOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "get-delivery",
		Method:      http.MethodGet,
		Path:        "/orgs/{org_id}/deliveries/{id}",
		Summary:     "Get a delivery",
		Tags:        []string{"Deliveries"},
	}, noopHandler[specGetDeliveryInput, specGetDeliveryOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "replay-delivery",
		Method:      http.MethodPost,
		Path:        "/orgs/{org_id}/deliveries/{id}/replay",
		Summary:     "Replay a delivery",
		Description: "Queues a failed or cancelled delivery again, from its first chunk; a delivery in another state is left as " +
			"it is. An org may replay 10 deliveries an hour; a request over the limit answers 429 with Retry-After.",
		Tags: []string{"Deliveries"},
	}, noopHandler[specReplayDeliveryInput, struct{}]())
}

// ── Reports spec-only declarations ───────────────────────────────────────────

type specCreateReportInput struct {
	OrgID string           `path:"org_id" format:"uuid" doc:"Organization ID"`
	Body  createReportBody `json:"body"`
}
type specCreateReportOutput struct {
	Location string `header:"Location"`
	Body     reportEntry
}

type specListReportsInput struct {
	OrgID string `path:"org_id" format:"uuid" doc:"Organization ID"`
}
type specListReportsOutput struct {
	Body struct {
		Items []reportEntry `json:"items"`
	}
}

type specGetReportInput struct {
	OrgID string `path:"org_id" format:"uuid" doc:"Organization ID"`
	ID    string `path:"id" format:"uuid" doc:"Report ID"`
}
type specGetReportOutput struct {
	Body reportEntry
}

type specUpdateReportInput struct {
	OrgID string          `path:"org_id" format:"uuid" doc:"Organization ID"`
	ID    string          `path:"id" format:"uuid" doc:"Report ID"`
	Body  patchReportBody `json:"body"`
}
type specUpdateReportOutput struct {
	Body reportEntry
}

type specDeleteReportInput struct {
	OrgID string `path:"org_id" format:"uuid" doc:"Organization ID"`
	ID    string `path:"id" format:"uuid" doc:"Report ID"`
}

type specListReportChannelsInput struct {
	OrgID string `path:"org_id" format:"uuid" doc:"Organization ID"`
	ID    string `path:"id" format:"uuid" doc:"Report ID"`
}
type specListReportChannelsOutput struct {
	Body struct {
		Items []ChannelEntry `json:"items"`
	}
}

type specBindReportChannelInput struct {
	OrgID     string `path:"org_id" format:"uuid" doc:"Organization ID"`
	ID        string `path:"id" format:"uuid" doc:"Report ID"`
	ChannelID string `path:"channel_id" format:"uuid" doc:"Notification Channel ID"`
}

type specUnbindReportChannelInput struct {
	OrgID     string `path:"org_id" format:"uuid" doc:"Organization ID"`
	ID        string `path:"id" format:"uuid" doc:"Report ID"`
	ChannelID string `path:"channel_id" format:"uuid" doc:"Notification Channel ID"`
}

func registerReportsSpecOps(api huma.API) {
	huma.Register(api, huma.Operation{
		OperationID: "list-reports",
		Method:      http.MethodGet,
		Path:        "/orgs/{org_id}/reports",
		Summary:     "List scheduled reports",
		Tags:        []string{"Reports"},
	}, noopHandler[specListReportsInput, specListReportsOutput]())

	huma.Register(api, huma.Operation{
		OperationID:   "create-report",
		Method:        http.MethodPost,
		Path:          "/orgs/{org_id}/reports",
		Summary:       "Create a scheduled report",
		Tags:          []string{"Reports"},
		DefaultStatus: http.StatusCreated,
	}, noopHandler[specCreateReportInput, specCreateReportOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "get-report",
		Method:      http.MethodGet,
		Path:        "/orgs/{org_id}/reports/{id}",
		Summary:     "Get a scheduled report",
		Tags:        []string{"Reports"},
	}, noopHandler[specGetReportInput, specGetReportOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "update-report",
		Method:      http.MethodPatch,
		Path:        "/orgs/{org_id}/reports/{id}",
		Summary:     "Update a scheduled report",
		Tags:        []string{"Reports"},
	}, noopHandler[specUpdateReportInput, specUpdateReportOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "delete-report",
		Method:      http.MethodDelete,
		Path:        "/orgs/{org_id}/reports/{id}",
		Summary:     "Delete a scheduled report",
		Tags:        []string{"Reports"},
	}, noopHandler[specDeleteReportInput, struct{}]())

	huma.Register(api, huma.Operation{
		OperationID: "list-report-channels",
		Method:      http.MethodGet,
		Path:        "/orgs/{org_id}/reports/{id}/channels",
		Summary:     "List channels bound to a report",
		Tags:        []string{"Reports"},
	}, noopHandler[specListReportChannelsInput, specListReportChannelsOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "bind-report-channel",
		Method:      http.MethodPut,
		Path:        "/orgs/{org_id}/reports/{id}/channels/{channel_id}",
		Summary:     "Bind a channel to a report",
		Tags:        []string{"Reports"},
	}, noopHandler[specBindReportChannelInput, struct{}]())

	huma.Register(api, huma.Operation{
		OperationID: "unbind-report-channel",
		Method:      http.MethodDelete,
		Path:        "/orgs/{org_id}/reports/{id}/channels/{channel_id}",
		Summary:     "Unbind a channel from a report",
		Tags:        []string{"Reports"},
	}, noopHandler[specUnbindReportChannelInput, struct{}]())
}

// ── Saved Searches spec-only declarations ────────────────────────────────────

type specCreateSavedSearchInput struct {
	OrgID string                   `path:"org_id" format:"uuid" doc:"Organization ID"`
	Body  createSavedSearchRequest `json:"body"`
}
type specCreateSavedSearchOutput struct {
	Location string `header:"Location"`
	Body     savedSearchEntry
}

type specListSavedSearchesInput struct {
	OrgID      string `path:"org_id" format:"uuid" doc:"Organization ID"`
	Visibility string `query:"visibility" doc:"Filter by visibility (private, shared, all)"`
	Limit      int    `query:"limit" doc:"Max items per page (1-200, default 200)"`
}
type specListSavedSearchesOutput struct {
	Body struct {
		Items []savedSearchEntry `json:"items"`
	}
}

type specGetSavedSearchInput struct {
	OrgID string `path:"org_id" format:"uuid" doc:"Organization ID"`
	ID    string `path:"id" format:"uuid" doc:"Saved Search ID"`
}
type specGetSavedSearchOutput struct {
	Body savedSearchEntry
}

type specUpdateSavedSearchInput struct {
	OrgID string                  `path:"org_id" format:"uuid" doc:"Organization ID"`
	ID    string                  `path:"id" format:"uuid" doc:"Saved Search ID"`
	Body  patchSavedSearchRequest `json:"body"`
}
type specUpdateSavedSearchOutput struct {
	Body savedSearchEntry
}

type specDeleteSavedSearchInput struct {
	OrgID string `path:"org_id" format:"uuid" doc:"Organization ID"`
	ID    string `path:"id" format:"uuid" doc:"Saved Search ID"`
}

type specExecuteSavedSearchInput struct {
	OrgID  string `path:"org_id" format:"uuid" doc:"Organization ID"`
	ID     string `path:"id" format:"uuid" doc:"Saved Search ID"`
	Cursor string `query:"cursor" doc:"Pagination cursor"`
	Limit  int    `query:"limit" doc:"Max results per page (1-100, default 25)"`
}
type specExecuteSavedSearchOutput struct {
	Body listResponse[CVEItem]
}

func registerSavedSearchesSpecOps(api huma.API) {
	huma.Register(api, huma.Operation{
		OperationID: "list-saved-searches",
		Method:      http.MethodGet,
		Path:        "/orgs/{org_id}/saved-searches",
		Summary:     "List saved searches",
		Tags:        []string{"Saved Searches"},
	}, noopHandler[specListSavedSearchesInput, specListSavedSearchesOutput]())

	huma.Register(api, huma.Operation{
		OperationID:   "create-saved-search",
		Method:        http.MethodPost,
		Path:          "/orgs/{org_id}/saved-searches",
		Summary:       "Create a saved search",
		Tags:          []string{"Saved Searches"},
		DefaultStatus: http.StatusCreated,
	}, noopHandler[specCreateSavedSearchInput, specCreateSavedSearchOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "get-saved-search",
		Method:      http.MethodGet,
		Path:        "/orgs/{org_id}/saved-searches/{id}",
		Summary:     "Get a saved search",
		Tags:        []string{"Saved Searches"},
	}, noopHandler[specGetSavedSearchInput, specGetSavedSearchOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "update-saved-search",
		Method:      http.MethodPatch,
		Path:        "/orgs/{org_id}/saved-searches/{id}",
		Summary:     "Update a saved search",
		Tags:        []string{"Saved Searches"},
	}, noopHandler[specUpdateSavedSearchInput, specUpdateSavedSearchOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "delete-saved-search",
		Method:      http.MethodDelete,
		Path:        "/orgs/{org_id}/saved-searches/{id}",
		Summary:     "Delete a saved search",
		Tags:        []string{"Saved Searches"},
	}, noopHandler[specDeleteSavedSearchInput, struct{}]())

	huma.Register(api, huma.Operation{
		OperationID: "execute-saved-search",
		Method:      http.MethodPost,
		Path:        "/orgs/{org_id}/saved-searches/{id}/execute",
		Summary:     "Execute a saved search",
		Description: "A search whose stored query is not valid answers 422 with errors located in it: at query_json.conditions[i], " +
			"with the condition's field or the key at fault appended, at query_json.logic or query_json.conditions, or at query_json. " +
			"A search whose query runs past the time limit answers 503 with problem type urn:cvert:error:search_time_limit: narrow its conditions.",
		Tags: []string{"Saved Searches"},
	}, noopHandler[specExecuteSavedSearchInput, specExecuteSavedSearchOutput]())
}

// ── SSO spec-only declarations ───────────────────────────────────────────────

type specCreateSSOInput struct {
	OrgID string        `path:"org_id" format:"uuid" doc:"Organization ID"`
	Body  createSSOBody `json:"body"`
}
type specCreateSSOOutput struct {
	Location string `header:"Location"`
	Body     ssoResponse
}

type specGetSSOInput struct {
	OrgID string `path:"org_id" format:"uuid" doc:"Organization ID"`
}
type specGetSSOOutput struct {
	Body ssoResponse
}

type specPatchSSOInput struct {
	OrgID string       `path:"org_id" format:"uuid" doc:"Organization ID"`
	Body  patchSSOBody `json:"body"`
}
type specPatchSSOOutput struct {
	Body ssoResponse
}

type specDeleteSSOInput struct {
	OrgID string `path:"org_id" format:"uuid" doc:"Organization ID"`
}

type specPutSSODomainsInput struct {
	OrgID string            `path:"org_id" format:"uuid" doc:"Organization ID"`
	Body  putSSODomainsBody `json:"body"`
}
type specPutSSODomainsOutput struct {
	Body ssoDomainsResponse
}

type specVerifySSODomainInput struct {
	OrgID  string `path:"org_id" format:"uuid" doc:"Organization ID"`
	Domain string `path:"domain" maxLength:"253" doc:"Email domain of the connection"`
}
type specVerifySSODomainOutput struct {
	Body ssoDomain
}

type specDiscoverInput struct {
	Body discoverBody `json:"body"`
}
type specDiscoverOutput struct {
	Body discoverResponse
}

type specGetSSOLinkInput struct {
	OrgID string `path:"org_id" format:"uuid" doc:"Organization ID"`
}
type specGetSSOLinkOutput struct {
	Body ssoLinkPageResponse
}

type specStartSSOLinkInput struct {
	OrgID string           `path:"org_id" format:"uuid" doc:"Organization ID"`
	Body  startSSOLinkBody `json:"body"`
}
type specStartSSOLinkOutput struct {
	SetCookie string `header:"Set-Cookie" doc:"The started link, sent to the callback only."`
	Body      startSSOLinkResponse
}

func registerSSOSpecOps(api huma.API) {
	huma.Register(api, huma.Operation{
		OperationID: "create-sso",
		Method:      http.MethodPost,
		Path:        "/orgs/{org_id}/sso",
		Summary:     "Create an SSO connection",
		Description: "Register two redirect URIs at the identity provider first, exactly and without a wildcard: /api/v1/auth/oidc/{org_id}/callback for sign-in and /api/v1/auth/oidc/{org_id}/link-callback for linking accounts, " +
			"both after the server's EXTERNAL_URL. They stay the same when the connection is deleted and created again.",
		Tags:          []string{"SSO"},
		DefaultStatus: http.StatusCreated,
	}, noopHandler[specCreateSSOInput, specCreateSSOOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "get-sso",
		Method:      http.MethodGet,
		Path:        "/orgs/{org_id}/sso",
		Summary:     "Get SSO connection",
		Tags:        []string{"SSO"},
	}, noopHandler[specGetSSOInput, specGetSSOOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "patch-sso",
		Method:      http.MethodPatch,
		Path:        "/orgs/{org_id}/sso",
		Summary:     "Update SSO connection",
		Tags:        []string{"SSO"},
	}, noopHandler[specPatchSSOInput, specPatchSSOOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "delete-sso",
		Method:      http.MethodDelete,
		Path:        "/orgs/{org_id}/sso",
		Summary:     "Delete SSO connection",
		Description: "Also removes the links between members' accounts and identities at its provider.",
		Tags:        []string{"SSO"},
	}, noopHandler[specDeleteSSOInput, struct{}]())

	huma.Register(api, huma.Operation{
		OperationID: "put-sso-domains",
		Method:      http.MethodPut,
		Path:        "/orgs/{org_id}/sso/domains",
		Summary:     "Set SSO email domains",
		Description: "Replaces the whole list. A domain already on it stays verified; one that is removed and added again has to be verified again.",
		Tags:        []string{"SSO"},
	}, noopHandler[specPutSSODomainsInput, specPutSSODomainsOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "verify-sso-domain",
		Method:      http.MethodPost,
		Path:        "/orgs/{org_id}/sso/domains/{domain}/verify",
		Summary:     "Verify an SSO email domain",
		Description: "Looks up the domain's TXT record and, if it holds the domain's record_value, marks the domain as verified. The value stays valid until the domain is removed. " +
			"The record is checked once and can be deleted afterwards. A verified domain covers no subdomains. " +
			"Answers 422 while the record is missing or has another value, 502 when the DNS lookup fails, and 409 when another organization has verified the domain or the server does not check ownership.",
		Tags: []string{"SSO"},
	}, noopHandler[specVerifySSODomainInput, specVerifySSODomainOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "discover-sso",
		Method:      http.MethodPost,
		Path:        "/auth/discover",
		Summary:     "Discover SSO for email",
		Tags:        []string{"SSO"},
	}, noopHandler[specDiscoverInput, specDiscoverOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "get-sso-link",
		Method:      http.MethodGet,
		Path:        "/orgs/{org_id}/sso/link",
		Summary:     "Describe the org's SSO connection to a member who may link to it",
		Description: "What the web app shows a member before they link: the org, the connection, its issuer and the member's own linked identities. It starts nothing.",
		Tags:        []string{"SSO"},
	}, noopHandler[specGetSSOLinkInput, specGetSSOLinkOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "start-sso-link",
		Method:      http.MethodPost,
		Path:        "/orgs/{org_id}/sso/link",
		Summary:     "Start linking the caller's account to an identity at the org's SSO provider",
		Description: "A user whose account has a password sends current_password. One whose account has none must have signed in at most 10 minutes ago; otherwise the answer is 403 with problem type " +
			problemTypeRecentSignInRequired + ": sign out, sign in again and repeat the request. " +
			"The answer sets a cookie that lets this browser session finish this link once, within 5 minutes. The provider returns the browser to /api/v1/auth/oidc/{org_id}/link-callback, which sends it on to the web app's link page.",
		Tags: []string{"SSO"},
	}, noopHandler[specStartSSOLinkInput, specStartSSOLinkOutput]())
}

// ── SCIM config spec-only declarations ───────────────────────────────────────

type specSCIMConfigInput struct {
	OrgID string `path:"org_id" format:"uuid" doc:"Organization ID"`
}
type specSCIMConfigOutput struct {
	Body scimConfigResponse
}

type specPatchSCIMConfigInput struct {
	OrgID string              `path:"org_id" format:"uuid" doc:"Organization ID"`
	Body  patchSCIMConfigBody `json:"body"`
}

type specRotateSCIMTokenOutput struct {
	Body rotateTokenResponse
}

type specListSCIMGroupsOutput struct {
	Body listSCIMGroupsResponse
}

type specPatchSCIMGroupMappingInput struct {
	OrgID string                    `path:"org_id" format:"uuid" doc:"Organization ID"`
	ID    string                    `path:"id" format:"uuid" doc:"SCIM group ID"`
	Body  patchSCIMGroupMappingBody `json:"body"`
}
type specPatchSCIMGroupMappingOutput struct {
	Body scimGroupResponse
}

func registerSCIMConfigSpecOps(api huma.API) {
	huma.Register(api, huma.Operation{
		OperationID:   "create-scim-config",
		Method:        http.MethodPost,
		Path:          "/orgs/{org_id}/sso/scim",
		Summary:       "Create SCIM configuration",
		Description:   "The response carries the SCIM bearer token; it is not shown again.",
		Tags:          []string{"SCIM"},
		DefaultStatus: http.StatusCreated,
	}, noopHandler[specSCIMConfigInput, specSCIMConfigOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "get-scim-config",
		Method:      http.MethodGet,
		Path:        "/orgs/{org_id}/sso/scim",
		Summary:     "Get SCIM configuration",
		Tags:        []string{"SCIM"},
	}, noopHandler[specSCIMConfigInput, specSCIMConfigOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "patch-scim-config",
		Method:      http.MethodPatch,
		Path:        "/orgs/{org_id}/sso/scim",
		Summary:     "Update SCIM configuration",
		Tags:        []string{"SCIM"},
	}, noopHandler[specPatchSCIMConfigInput, specSCIMConfigOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "delete-scim-config",
		Method:      http.MethodDelete,
		Path:        "/orgs/{org_id}/sso/scim",
		Summary:     "Delete SCIM configuration",
		Tags:        []string{"SCIM"},
	}, noopHandler[specSCIMConfigInput, struct{}]())

	huma.Register(api, huma.Operation{
		OperationID: "rotate-scim-token",
		Method:      http.MethodPost,
		Path:        "/orgs/{org_id}/sso/scim/rotate-token",
		Summary:     "Rotate the SCIM bearer token",
		Tags:        []string{"SCIM"},
	}, noopHandler[specSCIMConfigInput, specRotateSCIMTokenOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "list-scim-groups",
		Method:      http.MethodGet,
		Path:        "/orgs/{org_id}/sso/scim/groups",
		Summary:     "List SCIM-provisioned groups",
		Tags:        []string{"SCIM"},
	}, noopHandler[specSCIMConfigInput, specListSCIMGroupsOutput]())

	huma.Register(api, huma.Operation{
		OperationID: "patch-scim-group-mapping",
		Method:      http.MethodPatch,
		Path:        "/orgs/{org_id}/sso/scim/groups/{id}/mapping",
		Summary:     "Map a SCIM group to a role or notification group",
		Tags:        []string{"SCIM"},
	}, noopHandler[specPatchSCIMGroupMappingInput, specPatchSCIMGroupMappingOutput]())
}

// ── Audit Log spec-only declarations ─────────────────────────────────────────

type specListAuditLogInput struct {
	OrgID      string `path:"org_id" format:"uuid" doc:"Organization ID"`
	EntityType string `query:"entity_type" doc:"Filter by entity type"`
	Action     string `query:"action" doc:"Filter by action"`
	ActorID    string `query:"actor_id" doc:"Filter by actor ID"`
	After      string `query:"after" doc:"Filter entries after timestamp (RFC3339)"`
	Before     string `query:"before" doc:"Filter entries before timestamp (RFC3339)"`
	Cursor     string `query:"cursor" doc:"Pagination cursor"`
	Limit      int    `query:"limit" doc:"Max items per page (1-200, default 100)"`
}
type specListAuditLogOutput struct {
	Body struct {
		Items      []auditLogListEntry `json:"items"`
		NextCursor string              `json:"next_cursor,omitempty"`
	}
}

func registerAuditLogSpecOps(api huma.API) {
	huma.Register(api, huma.Operation{
		OperationID: "list-audit-log",
		Method:      http.MethodGet,
		Path:        "/orgs/{org_id}/audit-log",
		Summary:     "List audit log entries",
		Tags:        []string{"Audit Log"},
	}, noopHandler[specListAuditLogInput, specListAuditLogOutput]())
}

// ── AI spec-only declarations ─────────────────────────────────────────────

func registerAISpecOps(api huma.API) {
	huma.Register(api, huma.Operation{
		OperationID: "nl-search",
		Method:      http.MethodPost,
		Path:        "/orgs/{org_id}/ai/nl-search",
		Summary:     "Natural language CVE search",
		Description: "A search whose query runs past the time limit answers 503 with problem type urn:cvert:error:search_time_limit: ask for less.",
		Tags:        []string{"AI"},
	}, noopHandler[struct {
		OrgID  string `path:"org_id" format:"uuid"`
		Cursor string `query:"cursor,omitempty" doc:"Pagination cursor"`
		Limit  int    `query:"limit,omitempty" doc:"Results per page (1-100, default 25)"`
		Body   nlSearchRequest
	}, struct {
		Body nlSearchResult
	}]())

	huma.Register(api, huma.Operation{
		OperationID: "summarize-cve",
		Method:      http.MethodPost,
		Path:        "/orgs/{org_id}/ai/summarize/{cve_id}",
		Summary:     "Summarize a CVE",
		Tags:        []string{"AI"},
	}, noopHandler[struct {
		OrgID string `path:"org_id" format:"uuid"`
		CVEID string `path:"cve_id"`
	}, struct {
		Body summarizeResponse
	}]())
}

// ── Ingest spec-only declarations ─────────────────────────────────────────

func registerIngestSpecOps(api huma.API) {
	huma.Register(api, huma.Operation{
		OperationID:   "ingest-cves",
		Method:        http.MethodPost,
		Path:          "/orgs/{org_id}/ingest",
		Summary:       "Ingest CVE patches",
		Tags:          []string{"Ingest"},
		DefaultStatus: http.StatusAccepted,
	}, noopHandler[struct {
		OrgID string `path:"org_id" format:"uuid"`
		Body  ingestRequest
	}, struct {
		Body ingestResponse
	}]())
}

// ── Version check spec-only declarations ──────────────────────────────────

// checkRequestExamples show the three item forms of a version check request.
var checkRequestExamples = map[string]*huma.Example{
	"purl": {
		Summary: "A purl, with the version in it",
		Value:   map[string]any{"items": []any{map[string]any{"id": "web-1", "purl": "pkg:npm/lodash@4.17.20"}}},
	},
	"ecosystem": {
		Summary: "An OSV ecosystem, a package name and a version",
		Value:   map[string]any{"items": []any{map[string]any{"id": "api-1", "ecosystem": "PyPI", "name": "requests", "version": "2.19.0"}}},
	},
	"cpe": {
		Summary: "A CPE with a separate version, and a CPE that holds its own version",
		Value: map[string]any{"items": []any{
			map[string]any{"id": "proxy-1", "cpe": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*", "version": "2.4.49"},
			map[string]any{"id": "proxy-2", "cpe": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"},
		}},
	},
}

func registerCheckSpecOps(api huma.API) {
	huma.Register(api, huma.Operation{
		OperationID:   "check-components",
		Method:        http.MethodPost,
		Path:          "/orgs/{org_id}/check",
		Summary:       "Check component versions against known advisories",
		DefaultStatus: http.StatusOK,
		Description: "For each listed component version, says which advisories affect it, which range matched, " +
			"and the lowest version the advisory data no longer reports as affected. Takes 1 to 500 items within " +
			"the 1 MiB request limit, and reads only the global CVE corpus. An item that cannot be read is answered " +
			"with status invalid, and the others are still answered. Only not_affected clears a version: it means the " +
			"version is not in any analysed or CNA-named advisory held. unresolved means no advisory was established as " +
			"affected and the data leaves some unresolved; cannot_evaluate means the check could not be completed for " +
			"the item; no_advisory_found means no matching advisory was found, not that the component is safe. " +
			"Each item has exactly one of three forms: purl alone (with the version in the purl); ecosystem, name and " +
			"version; or cpe, with version, which may be omitted when the CPE's own version component holds it. " +
			"A bad item is answered in one of three ways. A body that is not valid JSON, or a member of the wrong JSON type, " +
			"refuses the whole request with 400. An unknown member, in the body or in an item, refuses the whole request " +
			"with 422 at its location. An item that decodes but is not a valid component (no form, two forms, a value too " +
			"long, an unknown ecosystem, a missing version) is answered in the 200 with that item's status invalid and an " +
			"error code, and the other items are answered. " +
			"A request that fails is answered with nothing partial. Of the failures the check itself answers, three carry " +
			"a machine-readable problem type; its other validation and operational failures (such as 400, 413, a 422 for an " +
			"empty or oversized items list, and 500) have no type. The middleware in front of every org route adds typed " +
			"refusals of its own, such as 403 urn:cvert:error:org_suspended and 429 urn:cvert:error:rate_limited; the " +
			"declared responses list them. The three check types are: " +
			"422 urn:cvert:error:candidate_limit_exceeded when the request reads more candidate rows, or more bytes of " +
			"row data, than one request may (split the items over several requests); 503 urn:cvert:error:check_busy " +
			"when every check slot is in use, with a Retry-After header (retry after that many seconds); and 503 " +
			"urn:cvert:error:check_time_limit when the check did not finish within its time limit, at most 30 seconds, or " +
			"the request was cancelled (split the items over several requests: the same request sent again can run past the " +
			"limit again). " +
			"Item values are not stored or logged.",
		Tags: []string{"Version Check"},
		RequestBody: &huma.RequestBody{
			Content: map[string]*huma.MediaType{
				"application/json": {Examples: checkRequestExamples},
			},
		},
	}, noopHandler[struct {
		OrgID string `path:"org_id" format:"uuid"`
		Body  CheckRequest
	}, struct {
		Body CheckResults
	}]())
}

// ── Org Tier spec-only declarations ───────────────────────────────────────

func registerOrgTierSpecOps(api huma.API) {
	huma.Register(api, huma.Operation{
		OperationID: "get-org-tier",
		Method:      http.MethodGet,
		Path:        "/orgs/{org_id}/tier",
		Summary:     "Get org tier and limits",
		Tags:        []string{"Tier"},
	}, noopHandler[struct {
		OrgID string `path:"org_id" format:"uuid"`
	}, struct {
		Body tierResponse
	}]())
}

// ── Admin Feeds spec ops ────────────────────────────────────────────────────

// Bodies of admin operations. A named type sets the schema's name; an anonymous
// body would take <OperationID>Response, the name oapi-codegen gives its own
// wrapper type for that operation, and the generated client would not compile.
type adminJobResponse struct {
	JobID string `json:"job_id"`
}

type adminFeedStateResponse struct {
	Status string `json:"status"`
	Feed   string `json:"feed"`
}

type adminUserStatusResponse struct {
	Status string `json:"status"`
	UserID string `json:"user_id"`
}

type adminVersionInfo struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	BuildTime string `json:"build_time"`
	GoVersion string `json:"go_version"`
}

type adminReloadResult struct {
	Message string `json:"message"`
}

type adminPatchOrgBody struct {
	Tier    *string `json:"tier,omitempty"`
	Suspend *bool   `json:"suspend,omitempty"`
}

type adminDeliveryRetryResult struct {
	Status       string `json:"status"`
	DeliveryID   string `json:"delivery_id"`
	RowsAffected int64  `json:"rows_affected"`
}

type adminBulkRetryResult struct {
	Status       string `json:"status"`
	RowsAffected int64  `json:"rows_affected"`
}

func registerAdminFeedsSpecOps(api huma.API) {
	huma.Register(api, huma.Operation{
		OperationID: "list-feeds",
		Method:      http.MethodGet,
		Path:        "/admin/feeds",
		Summary:     "List feed sync status",
		Tags:        []string{"Admin Feeds"},
	}, noopHandler[struct{}, struct {
		Body listResponse[FeedStatusEntry]
	}]())

	huma.Register(api, huma.Operation{
		OperationID:   "trigger-feed",
		Method:        http.MethodPost,
		Path:          "/admin/feeds/{feed}/run",
		Summary:       "Trigger feed sync",
		Tags:          []string{"Admin Feeds"},
		DefaultStatus: http.StatusAccepted,
	}, noopHandler[struct {
		Feed string `path:"feed"`
	}, struct {
		Body adminJobResponse
	}]())

	huma.Register(api, huma.Operation{
		OperationID: "pause-feed",
		Method:      http.MethodPost,
		Path:        "/admin/feeds/{feed}/pause",
		Summary:     "Pause feed sync",
		Tags:        []string{"Admin Feeds"},
	}, noopHandler[struct {
		Feed string `path:"feed"`
	}, struct {
		Body adminFeedStateResponse
	}]())

	huma.Register(api, huma.Operation{
		OperationID: "resume-feed",
		Method:      http.MethodPost,
		Path:        "/admin/feeds/{feed}/resume",
		Summary:     "Resume feed sync",
		Tags:        []string{"Admin Feeds"},
	}, noopHandler[struct {
		Feed string `path:"feed"`
	}, struct {
		Body adminFeedStateResponse
	}]())

	huma.Register(api, huma.Operation{
		OperationID: "list-feed-logs",
		Method:      http.MethodGet,
		Path:        "/admin/feeds/{feed}/logs",
		Summary:     "List feed fetch logs",
		Tags:        []string{"Admin Feeds"},
	}, noopHandler[struct {
		Feed   string `path:"feed"`
		Cursor string `query:"cursor,omitempty"`
		Limit  int    `query:"limit,omitempty"`
	}, struct {
		Body listResponse[FeedLogEntry]
	}]())
}

// ── Admin System spec ops ───────────────────────────────────────────────────

func registerAdminSystemSpecOps(api huma.API) {
	huma.Register(api, huma.Operation{
		OperationID:   "admin-reindex",
		Method:        http.MethodPost,
		Path:          "/admin/reindex",
		Summary:       "Trigger search reindex",
		Tags:          []string{"Admin System"},
		DefaultStatus: http.StatusAccepted,
	}, noopHandler[struct{}, struct {
		Body adminJobResponse
	}]())

	huma.Register(api, huma.Operation{
		OperationID: "admin-config",
		Method:      http.MethodGet,
		Path:        "/admin/config",
		Summary:     "View runtime configuration",
		Tags:        []string{"Admin System"},
	}, noopHandler[struct{}, struct {
		Body map[string]any
	}]())

	huma.Register(api, huma.Operation{
		OperationID: "admin-audit-log",
		Method:      http.MethodGet,
		Path:        "/admin/audit-log",
		Summary:     "Cross-org audit log",
		Tags:        []string{"Admin System"},
	}, noopHandler[struct {
		Cursor     string `query:"cursor,omitempty"`
		Limit      int    `query:"limit,omitempty"`
		EntityType string `query:"entity_type,omitempty"`
		Action     string `query:"action,omitempty"`
		OrgID      string `query:"org_id,omitempty"`
		ActorID    string `query:"actor_id,omitempty"`
	}, struct {
		Body listResponse[store.AuditRow]
	}]())

	huma.Register(api, huma.Operation{
		OperationID: "admin-version",
		Method:      http.MethodGet,
		Path:        "/admin/version",
		Summary:     "Build version and metadata",
		Tags:        []string{"Admin System"},
	}, noopHandler[struct{}, struct {
		Body adminVersionInfo
	}]())

	huma.Register(api, huma.Operation{
		OperationID: "admin-doctor",
		Method:      http.MethodGet,
		Path:        "/admin/doctor",
		Summary:     "System health diagnostics",
		Tags:        []string{"Admin System"},
	}, noopHandler[struct{}, struct {
		Body map[string]any
	}]())
}

// ── Admin Reload spec ops ───────────────────────────────────────────────────

func registerAdminReloadSpecOps(api huma.API) {
	huma.Register(api, huma.Operation{
		OperationID: "admin-reload-config",
		Method:      http.MethodPost,
		Path:        "/admin/reload-config",
		Summary:     "Reload configuration from secrets file",
		Tags:        []string{"Admin System"},
	}, noopHandler[struct{}, struct {
		Body adminReloadResult
	}]())
}

// ── Admin Orgs spec ops ─────────────────────────────────────────────────────

func registerAdminOrgsSpecOps(api huma.API) {
	huma.Register(api, huma.Operation{
		OperationID: "admin-list-orgs",
		Method:      http.MethodGet,
		Path:        "/admin/orgs",
		Summary:     "List organizations",
		Tags:        []string{"Admin Orgs"},
	}, noopHandler[struct {
		Cursor string `query:"cursor,omitempty"`
		Limit  int    `query:"limit,omitempty"`
	}, struct {
		Body listResponse[store.AdminOrgRow]
	}]())

	huma.Register(api, huma.Operation{
		OperationID: "admin-patch-org",
		Method:      http.MethodPatch,
		Path:        "/admin/orgs/{org_id}",
		Summary:     "Update organization",
		Tags:        []string{"Admin Orgs"},
	}, noopHandler[struct {
		OrgID string `path:"org_id" format:"uuid"`
		Body  adminPatchOrgBody
	}, struct {
		Body adminOrgResponse
	}]())

	huma.Register(api, huma.Operation{
		OperationID: "admin-org-usage",
		Method:      http.MethodGet,
		Path:        "/admin/orgs/{org_id}/usage",
		Summary:     "Get organization usage",
		Tags:        []string{"Admin Orgs"},
	}, noopHandler[struct {
		OrgID string `path:"org_id" format:"uuid"`
	}, struct {
		Body map[string]any
	}]())
}

// ── Admin Users spec ops ────────────────────────────────────────────────────

func registerAdminUsersSpecOps(api huma.API) {
	huma.Register(api, huma.Operation{
		OperationID: "admin-list-users",
		Method:      http.MethodGet,
		Path:        "/admin/users",
		Summary:     "List users",
		Tags:        []string{"Admin Users"},
	}, noopHandler[struct {
		Cursor string `query:"cursor,omitempty"`
		Limit  int    `query:"limit,omitempty"`
	}, struct {
		Body listResponse[store.AdminUserRow]
	}]())

	huma.Register(api, huma.Operation{
		OperationID: "admin-disable-user",
		Method:      http.MethodPost,
		Path:        "/admin/users/{user_id}/disable",
		Summary:     "Disable user",
		Tags:        []string{"Admin Users"},
	}, noopHandler[struct {
		UserID string `path:"user_id" format:"uuid"`
	}, struct {
		Body adminUserStatusResponse
	}]())

	huma.Register(api, huma.Operation{
		OperationID: "admin-enable-user",
		Method:      http.MethodPost,
		Path:        "/admin/users/{user_id}/enable",
		Summary:     "Enable user",
		Tags:        []string{"Admin Users"},
	}, noopHandler[struct {
		UserID string `path:"user_id" format:"uuid"`
	}, struct {
		Body adminUserStatusResponse
	}]())

	huma.Register(api, huma.Operation{
		OperationID: "admin-unlock-user",
		Method:      http.MethodPost,
		Path:        "/admin/users/{user_id}/unlock",
		Summary:     "Unlock user",
		Tags:        []string{"Admin Users"},
	}, noopHandler[struct {
		UserID string `path:"user_id" format:"uuid"`
	}, struct {
		Body adminUserStatusResponse
	}]())

	huma.Register(api, huma.Operation{
		OperationID: "admin-reset-password",
		Method:      http.MethodPost,
		Path:        "/admin/users/{user_id}/reset-password",
		Summary:     "Force password reset",
		Tags:        []string{"Admin Users"},
	}, noopHandler[struct {
		UserID string `path:"user_id" format:"uuid"`
	}, struct {
		Body adminUserStatusResponse
	}]())
}

// ── Admin Deliveries spec ops ───────────────────────────────────────────────

func registerAdminDeliveriesSpecOps(api huma.API) {
	huma.Register(api, huma.Operation{
		OperationID: "admin-list-deliveries",
		Method:      http.MethodGet,
		Path:        "/admin/deliveries",
		Summary:     "List deliveries",
		Tags:        []string{"Admin Deliveries"},
	}, noopHandler[struct {
		Cursor string `query:"cursor,omitempty"`
		Limit  int    `query:"limit,omitempty"`
		Status string `query:"status,omitempty" enum:"pending,processing,succeeded,failed,cancelled" doc:"Filter by delivery status"`
	}, struct {
		Body listResponse[store.AdminDeliveryRow]
	}]())

	huma.Register(api, huma.Operation{
		OperationID: "admin-retry-delivery",
		Method:      http.MethodPost,
		Path:        "/admin/deliveries/{id}/retry",
		Summary:     "Retry delivery",
		Tags:        []string{"Admin Deliveries"},
	}, noopHandler[struct {
		ID string `path:"id" format:"uuid"`
	}, struct {
		Body adminDeliveryRetryResult
	}]())

	huma.Register(api, huma.Operation{
		OperationID: "admin-bulk-retry-deliveries",
		Method:      http.MethodPost,
		Path:        "/admin/deliveries/retry-failed",
		Summary:     "Bulk retry failed deliveries",
		Tags:        []string{"Admin Deliveries"},
	}, noopHandler[struct {
		Limit int `query:"limit,omitempty"`
	}, struct {
		Body adminBulkRetryResult
	}]())
}

// ── Admin Security Events spec ops ──────────────────────────────────────────

func registerAdminSecurityEventsSpecOps(api huma.API) {
	huma.Register(api, huma.Operation{
		OperationID: "admin-list-security-events",
		Method:      http.MethodGet,
		Path:        "/admin/security-events",
		Summary:     "List security events",
		Tags:        []string{"Admin Security Events"},
	}, noopHandler[struct {
		EventType  string `query:"event_type,omitempty" doc:"Filter by event type"`
		Severity   string `query:"severity,omitempty" doc:"Filter by severity"`
		ActorEmail string `query:"actor_email,omitempty" doc:"Filter by actor email"`
		Since      string `query:"since,omitempty" doc:"Filter events after timestamp (RFC3339)"`
		Until      string `query:"until,omitempty" doc:"Filter events before timestamp (RFC3339)"`
		Cursor     string `query:"cursor,omitempty" doc:"Pagination cursor"`
		Limit      int    `query:"limit,omitempty" doc:"Max items per page (1-100, default 50)"`
	}, struct {
		Body listResponse[store.SecurityEventRow]
	}]())
}

// ── Credential self-description spec-only declarations ───────────────────

func registerWhoamiSpecOps(api huma.API) {
	huma.Register(api, huma.Operation{
		OperationID:   "whoami",
		Method:        http.MethodGet,
		Path:          "/whoami",
		Summary:       "Describe the calling credential",
		DefaultStatus: http.StatusOK,
		Description: "For an API key: the key's ID, name, role and expiry, and its org with the role the key acts with, " +
			"the org's tier and its rate limit. A key's request counts against its org's rate limit, and one over it " +
			"answers 429 with problem type urn:cvert:error:rate_limited and Retry-After. For a browser " +
			"session: the user and each org where the membership is active, with whether a site admin has suspended " +
			"it; the request counts against the user's limit for the /cves routes. For both, the server's build version, for diagnostics. Answers 403 for a key whose creator is no " +
			"longer an active member of the key's org, and 403 with " +
			"problem type urn:cvert:error:org_suspended for a key of a suspended org.",
		Tags: []string{"Auth"},
	}, noopHandler[struct{}, struct {
		Body callerIdentity
	}]())
}

// ── Agent guide spec-only declarations ────────────────────────────────────

func registerAgentGuideSpecOps(api huma.API) {
	huma.Register(api, huma.Operation{
		OperationID:   "get-agent-guide",
		Method:        http.MethodGet,
		Path:          "/agents.md",
		Summary:       "Get the guide for AI agents",
		DefaultStatus: http.StatusOK,
		Description: "The guide an AI agent, or the person who configures one, reads before calling this API with an API key: " +
			"keys and whoami, what each key can call, checking components, searching advisories, polling alert events, " +
			"keeping a watchlist in step with a scanner, errors and recovery, and limits. Markdown. Public: it needs no " +
			"credential and ignores any that is sent.",
		Tags: []string{"Agents"},
		Responses: map[string]*huma.Response{
			"200": {
				Description: "The guide, as Markdown",
				Content: map[string]*huma.MediaType{
					"text/markdown": {Schema: &huma.Schema{Type: huma.TypeString}},
				},
			},
		},
	}, noopHandler[struct{}, struct {
		Body []byte
	}]())
}
