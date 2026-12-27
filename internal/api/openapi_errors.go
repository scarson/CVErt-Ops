// ABOUTME: Declares the error responses of the operations agents and generated clients call, in the served OpenAPI spec.
// ABOUTME: One table, by operation ID, of each status the operation's handler or middleware can answer and its problem types.
package api

import (
	"fmt"
	"net/http"
	"reflect"
	"strconv"

	"github.com/danielgtaylor/huma/v2"
)

// errorResponse is one declared error status of an operation: its description, which names
// the problem types it carries, and whether the response carries a Retry-After header.
type errorResponse struct {
	status      int
	description string
	retryAfter  bool
}

// Descriptions shared by several operations. Each says when the status is answered, which
// problem types it carries, and what the caller does. A problem with no type has no type member.
const (
	errMalformedQuery = "Bad request: a query string that does not parse (a semicolon separator, a bad percent escape), a path or query that holds a null byte or is not valid UTF-8, " +
		"or a non-empty query parameter named api_key, apikey, api-key, token, access_token, key, secret or bearer, in any case " +
		"(credentials are never accepted in a URL). No problem type. Fix the request."
	errPathID          = " A path ID that is not a UUID is answered the same way."
	errBadJSON         = " A request body that is not valid JSON, or holds a member of the wrong JSON type, is answered the same way."
	errCursor          = " A cursor the server cannot decode answers with problem type urn:cvert:error:invalid_cursor: list again from the first page, without cursor."
	errUnauthenticated = "No credential, or one the server does not accept: an unknown, revoked or expired API key, or a key or session whose user is disabled. No problem type. Do not retry with the same credential."
	errSuspended       = "Forbidden. Problem type urn:cvert:error:org_suspended: a site admin has suspended the key's org, and every request " +
		"with the key to a route that authenticates it is refused (public routes, such as GET /agents.md, still answer); stop and tell the operator."
	errSessionMustChange = " A browser session whose user must change their password first gets problem type password_change_required."
	errOrgScope          = errSuspended + " No problem type: the caller's effective role is below the operation's x-min-role, the key " +
		"belongs to another org, the caller (for a key, its creator) is not an active member of the org, or a browser session's " +
		"state-changing request lacks X-Requested-By. Do not retry unchanged." + errSessionMustChange
	errKeyScope    = " Problem type urn:cvert:error:key_scope: the key's scope does not allow this operation (a watch-scoped key outside its allow-list); use a full-scope key."
	errCorpus      = errSuspended + errSessionMustChange
	errWhoami      = errSuspended + " No problem type: the key's creator is no longer an active member of the key's org." + errSessionMustChange
	errNotFound    = "Not found: the resource does not exist in the org, or has been deleted. No problem type."
	errCVENotFound = "Not found: no CVE with this ID is held. No problem type."
	errEmptyCVEID  = "Validation failed: the CVE ID path segment is empty (such as /cves//sources), at path.cve_id. No problem type. Send a CVE ID."
	errTooLarge    = "The request body is larger than the 1 MiB request limit. No problem type. Send a smaller body."
	errValidation  = "Validation failed. No problem type. errors, when present, names a location and a defect for each entry; it can be absent, " +
		"and it can name only the first defect found (a whole-list replace stops at its first invalid item). Fix what it names, and expect that " +
		"the next request can be refused for another defect."
	errQueryLimit        = "Validation failed: limit outside its range, not an integer, or repeated (at query.limit). No problem type. Fix the request."
	errRateLimited       = "Rate limited: the org's request bucket is empty. Problem type urn:cvert:error:rate_limited. Wait the Retry-After seconds before sending more requests in this org; every key and session acting in the org shares the bucket."
	errCorpusRateLimited = "Rate limited: the caller's bucket for the /cves routes is empty. Problem type urn:cvert:error:rate_limited. Wait the Retry-After seconds. " +
		"An API key spends from a bucket shared by its org's keys, the size of the org's rate limit (whoami's org.rate_limit) and separate from it; a browser session spends from its user's."
	errWhoamiRate = "Rate limited: a key's whoami call spends one request from its org's bucket, a session's one from its user's bucket for the /cves routes, and the bucket is empty. " +
		"Problem type urn:cvert:error:rate_limited. Wait the Retry-After seconds."
	errDryRunUnavailable = "Service unavailable, three kinds; only the first is worth resending unchanged. " +
		"Problem type urn:cvert:error:dry_run_busy, with Retry-After: every dry-run slot of the server is in use; wait the Retry-After seconds and send the same request. " +
		"Problem type urn:cvert:error:dry_run_time_limit, with no Retry-After: a dry-run query ran past its time limit; narrow the rule or the look-back before sending again. " +
		"No problem type and no Retry-After: this server cannot run dry-runs (alert evaluation is not configured); do not retry."
)

// operationErrorResponses gives each operation the generated client keeps its declared error
// statuses: the statuses its handler, or the middleware in front of it, can answer, besides the
// success statuses and default. Read with server.go's middleware stacks: every /api/v1 route
// refuses a malformed query string with 400; an authenticated route answers 401 and 403; an
// org route also answers 429 from the org rate limiter, and a /cves route from its own; a route that reads a body answers 413.
var operationErrorResponses = map[string][]errorResponse{
	"whoami": {
		{http.StatusBadRequest, errMalformedQuery, false},
		{http.StatusUnauthorized, errUnauthenticated, false},
		{http.StatusForbidden, errWhoami, false},
		{http.StatusTooManyRequests, errWhoamiRate, true},
	},
	"list-cves": {
		{http.StatusBadRequest, errMalformedQuery + errCursor, false},
		{http.StatusUnauthorized, errUnauthenticated, false},
		{http.StatusForbidden, errCorpus, false},
		{http.StatusUnprocessableEntity, errValidation + " Answered for a filter value that does not parse or is out of range, package_name without ecosystem, an unknown ecosystem, and a limit outside 1 to 100.", false},
		{http.StatusTooManyRequests, errCorpusRateLimited, true},
	},
	"get-cve": {
		{http.StatusBadRequest, errMalformedQuery, false},
		{http.StatusUnauthorized, errUnauthenticated, false},
		{http.StatusForbidden, errCorpus, false},
		{http.StatusNotFound, errCVENotFound, false},
		{http.StatusTooManyRequests, errCorpusRateLimited, true},
	},
	"get-cve-sources": {
		{http.StatusBadRequest, errMalformedQuery, false},
		{http.StatusUnauthorized, errUnauthenticated, false},
		{http.StatusForbidden, errCorpus, false},
		{http.StatusNotFound, errCVENotFound, false},
		{http.StatusUnprocessableEntity, errEmptyCVEID, false},
		{http.StatusTooManyRequests, errCorpusRateLimited, true},
	},
	"get-cve-fix-status": {
		{http.StatusBadRequest, errMalformedQuery, false},
		{http.StatusUnauthorized, errUnauthenticated, false},
		{http.StatusForbidden, errCorpus, false},
		{http.StatusNotFound, errCVENotFound, false},
		{http.StatusUnprocessableEntity, errEmptyCVEID, false},
		{http.StatusTooManyRequests, errCorpusRateLimited, true},
	},
	"check-components": {
		{http.StatusBadRequest, errMalformedQuery + errPathID + errBadJSON, false},
		{http.StatusUnauthorized, errUnauthenticated, false},
		{http.StatusForbidden, errOrgScope, false},
		{http.StatusRequestEntityTooLarge, errTooLarge, false},
		{http.StatusUnprocessableEntity, "Validation failed. Problem type urn:cvert:error:candidate_limit_exceeded: the request reads " +
			"more candidate rows, or more bytes of row data, than one request may; split the items over several requests. A request of " +
			"one item that is still refused cannot be answered by this server: stop sending that item and report it. " +
			"No problem type: an empty or oversized items list, an epss_threshold out of range, or an unknown member; " +
			"each errors entry names the location. An item that is not a valid component is not a 422: it is answered in the 200 with status invalid.", false},
		{http.StatusTooManyRequests, errRateLimited, true},
		{http.StatusServiceUnavailable, "Service unavailable, two kinds. " +
			"Problem type urn:cvert:error:check_busy, with Retry-After: every version check slot of the server is in use; the body was read and parsed, " +
			"but no candidate rows were read; wait the Retry-After seconds and send the same request. " +
			"Problem type urn:cvert:error:check_time_limit, with no Retry-After: the check did not finish within its time limit, or the request was " +
			"cancelled, and nothing was answered; split the items over several requests rather than sending the same request again. A request of " +
			"one item that still runs past the limit leaves that item unanswered in this run (a temporary database delay or a cancellation can cause it): stop sending that item and report it.", true},
	},
	"list-alert-events": {
		{http.StatusBadRequest, errMalformedQuery + errPathID + " So is an invalid filter, order, expand or limit (at most 1000, and at most 100 with expand=rule), " +
			"after with the default order, and cursor with order=asc. A cursor or after value the server cannot decode answers with problem type " +
			"urn:cvert:error:invalid_cursor: a feed poller starts again without after and reconciles what it holds by event id; " +
			"a list in the default order lists again without cursor.", false},
		{http.StatusUnauthorized, errUnauthenticated, false},
		{http.StatusForbidden, errOrgScope, false},
		{http.StatusTooManyRequests, errRateLimited, true},
	},
	"list-alert-rules": {
		{http.StatusBadRequest, errMalformedQuery + errPathID + " So is an invalid status filter." + errCursor, false},
		{http.StatusUnauthorized, errUnauthenticated, false},
		{http.StatusForbidden, errOrgScope + errKeyScope, false},
		{http.StatusUnprocessableEntity, errQueryLimit, false},
		{http.StatusTooManyRequests, errRateLimited, true},
	},
	"validate-alert-rule": {
		{http.StatusBadRequest, errMalformedQuery + errPathID + errBadJSON, false},
		{http.StatusUnauthorized, errUnauthenticated, false},
		{http.StatusForbidden, errOrgScope + errKeyScope, false},
		{http.StatusRequestEntityTooLarge, errTooLarge, false},
		{http.StatusUnprocessableEntity, errValidation + " Answered for an unknown member of the body; a rule that is not valid is answered in the 200 with valid false.", false},
		{http.StatusTooManyRequests, errRateLimited, true},
	},
	"dry-run-unsaved-alert-rule": {
		{http.StatusBadRequest, errMalformedQuery + errPathID + errBadJSON, false},
		{http.StatusUnauthorized, errUnauthenticated, false},
		{http.StatusForbidden, errOrgScope + errKeyScope, false},
		{http.StatusRequestEntityTooLarge, errTooLarge, false},
		{http.StatusUnprocessableEntity, errValidation, false},
		{http.StatusTooManyRequests, errRateLimited, true},
		{http.StatusServiceUnavailable, errDryRunUnavailable, true},
	},
	"dry-run-alert-rule": {
		{http.StatusBadRequest, errMalformedQuery + errPathID + errBadJSON, false},
		{http.StatusUnauthorized, errUnauthenticated, false},
		{http.StatusForbidden, errOrgScope + errKeyScope, false},
		{http.StatusNotFound, errNotFound, false},
		{http.StatusRequestEntityTooLarge, errTooLarge, false},
		{http.StatusUnprocessableEntity, errValidation, false},
		{http.StatusTooManyRequests, errRateLimited, true},
		{http.StatusServiceUnavailable, errDryRunUnavailable, true},
	},
	"list-watchlists": {
		{http.StatusBadRequest, errMalformedQuery + errPathID + errCursor, false},
		{http.StatusUnauthorized, errUnauthenticated, false},
		{http.StatusForbidden, errOrgScope, false},
		{http.StatusUnprocessableEntity, errQueryLimit, false},
		{http.StatusTooManyRequests, errRateLimited, true},
	},
	"get-watchlist": {
		{http.StatusBadRequest, errMalformedQuery + errPathID, false},
		{http.StatusUnauthorized, errUnauthenticated, false},
		{http.StatusForbidden, errOrgScope, false},
		{http.StatusNotFound, errNotFound, false},
		{http.StatusTooManyRequests, errRateLimited, true},
	},
	"list-watchlist-items": {
		{http.StatusBadRequest, errMalformedQuery + errPathID + " So is an empty, repeated or unknown item_type." + errCursor, false},
		{http.StatusUnauthorized, errUnauthenticated, false},
		{http.StatusForbidden, errOrgScope, false},
		{http.StatusNotFound, errNotFound + " An empty item list is never the answer for a deleted watchlist.", false},
		{http.StatusUnprocessableEntity, errQueryLimit, false},
		{http.StatusTooManyRequests, errRateLimited, true},
	},
	"create-watchlist-item": {
		{http.StatusBadRequest, errMalformedQuery + errPathID + errBadJSON, false},
		{http.StatusUnauthorized, errUnauthenticated, false},
		{http.StatusForbidden, errOrgScope, false},
		{http.StatusNotFound, errNotFound, false},
		{http.StatusConflict, "Conflict. Problem type urn:cvert:error:watchlist_item_exists: an identical item is already on the watchlist; " +
			"treat the item as present. No problem type: the package is on the watchlist with a different namespace (the stored item " +
			"is not the one requested), or the conflicting item was removed while the add ran (send the request again). Only the " +
			"typed 409 means already present.", false},
		{http.StatusRequestEntityTooLarge, errTooLarge, false},
		{http.StatusUnprocessableEntity, errValidation + " Answered for a missing or invalid field of the item type, a field of another item type, and an unknown member.", false},
		{http.StatusTooManyRequests, errRateLimited, true},
	},
	"replace-watchlist-items": {
		{http.StatusBadRequest, errMalformedQuery + errPathID + errBadJSON, false},
		{http.StatusUnauthorized, errUnauthenticated, false},
		{http.StatusForbidden, errOrgScope, false},
		{http.StatusNotFound, errNotFound, false},
		{http.StatusConflict, "Conflict: the items name the same package (ecosystem and package_name) more than once with different namespaces. No problem type. Send each package once.", false},
		{http.StatusRequestEntityTooLarge, errTooLarge, false},
		{http.StatusUnprocessableEntity, errValidation + " Answered for a missing items, more than 10000 items, an invalid item, a field of another item type, and an unknown member; nothing is changed.", false},
		{http.StatusTooManyRequests, errRateLimited, true},
	},
	"replace-watchlist-cve-items": {
		{http.StatusBadRequest, errMalformedQuery + errPathID + errBadJSON, false},
		{http.StatusUnauthorized, errUnauthenticated, false},
		{http.StatusForbidden, errOrgScope, false},
		{http.StatusNotFound, errNotFound, false},
		{http.StatusRequestEntityTooLarge, errTooLarge, false},
		{http.StatusUnprocessableEntity, errValidation + " Answered for a missing or null cve_ids, more than 10000 IDs, an ID that is not a CVE identifier, and an unknown member; nothing is changed.", false},
		{http.StatusTooManyRequests, errRateLimited, true},
	},
	"delete-watchlist-item": {
		{http.StatusBadRequest, errMalformedQuery + errPathID, false},
		{http.StatusUnauthorized, errUnauthenticated, false},
		{http.StatusForbidden, errOrgScope, false},
		{http.StatusNotFound, errNotFound + " Answered too for an item that is not on this watchlist.", false},
		{http.StatusTooManyRequests, errRateLimited, true},
	},
}

// applyErrorResponses adds the responses of operationErrorResponses to the operations they
// name, each with the problem schema, and Retry-After where it applies. It keeps default. It
// panics on a table entry whose operation the spec does not hold, so a renamed operation fails
// every test that builds a Handler.
func applyErrorResponses(api huma.API) {
	spec := api.OpenAPI()
	errSchema := spec.Components.Schemas.Schema(reflect.TypeFor[huma.ErrorModel](), true, "")
	byID := map[string]*huma.Operation{}
	for _, item := range spec.Paths {
		for _, op := range []*huma.Operation{item.Get, item.Post, item.Put, item.Patch, item.Delete} {
			if op != nil {
				byID[op.OperationID] = op
			}
		}
	}
	for id, responses := range operationErrorResponses {
		op, ok := byID[id]
		if !ok {
			panic(fmt.Sprintf("applyErrorResponses: operation %s is not in the spec", id))
		}
		for _, r := range responses {
			resp := &huma.Response{
				Description: r.description,
				Content:     map[string]*huma.MediaType{"application/problem+json": {Schema: errSchema}},
			}
			if r.retryAfter {
				resp.Headers = map[string]*huma.Param{"Retry-After": {
					Description: "Seconds to wait before sending the request again.",
					Schema:      &huma.Schema{Type: huma.TypeInteger},
				}}
			}
			op.Responses[strconv.Itoa(r.status)] = resp
		}
	}
}
