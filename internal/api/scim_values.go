// ABOUTME: Checks on the attribute values of SCIM users and groups before they are stored.
// ABOUTME: Names, addresses and external IDs keep to the lengths the rest of the API holds them to.
package api

import (
	"cmp"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/scarson/cvert-ops/internal/store"
)

// maxEmailLength is the most characters an email address can have, as at registration.
const maxEmailLength = 254

// scimValueProblem returns why value cannot be the value of attribute (displayName, userName or
// externalId, as SCIM spells them) of a user or group, or "".
func scimValueProblem(attribute, value string) string {
	limit := maxNameLength
	if attribute == "userName" {
		limit = maxEmailLength
	}
	if utf8.RuneCountInString(value) > limit {
		return fmt.Sprintf("%s must not exceed %d characters", attribute, limit)
	}
	if strings.ContainsRune(value, 0) { // Postgres text cannot hold it
		return attribute + " must not contain a null character"
	}
	return ""
}

// scimExternalIDProblem returns why externalID cannot link a user to the provider's record of
// them, or "".
func scimExternalIDProblem(provider, externalID string) string {
	if store.CheckProviderUserID(provider, externalID) != nil {
		return "externalId must have 1 to 255 characters and not be blank"
	}
	return ""
}

// scimUserProblems returns why the userName or displayName of a user cannot be stored, and why
// the externalId cannot, or "" for each. An empty externalId passes: whether a request needs one
// is for its handler to say.
func scimUserProblems(provider string, req *scimUserRequest) (profile, externalID string) {
	profile = cmp.Or(scimValueProblem("userName", req.UserName), scimValueProblem("displayName", req.DisplayName))
	if req.ExternalID != "" {
		externalID = scimExternalIDProblem(provider, req.ExternalID)
	}
	return profile, externalID
}

// scimGroupProblem returns why the attributes of a group cannot be stored, or "".
func scimGroupProblem(req *scimGroupRequest) string {
	if problem := scimValueProblem("displayName", req.DisplayName); problem != "" {
		return problem
	}
	return scimValueProblem("externalId", req.ExternalID)
}
