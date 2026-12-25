// ABOUTME: The most characters each kind of text in a request can have, in one table, and the check of a field against it.
// ABOUTME: The request structs state the same numbers as maxLength, which the served spec and the web forms follow.
package api

import (
	"fmt"
	"unicode/utf8"

	"github.com/danielgtaylor/huma/v2"

	"github.com/scarson/cvert-ops/internal/store"
)

// The most characters, not bytes, that a request's text can have. A limit is for what a request
// sends: a value stored above it stays, and does not keep the rest of its resource from changing.
const (
	// maxNameLength is for the name of a user, an organization, a group or any other named
	// resource.
	maxNameLength = store.MaxNameLength
	// maxEmailLength is for an email address, as at registration.
	maxEmailLength = 254
	// maxDescriptionLength is for the description of a group or a watchlist.
	maxDescriptionLength = 1000
	// maxNlQueryLength is for a natural-language query, in a search and in a saved search, whose
	// table has CHECK (char_length(nl_query) <= 1000).
	maxNlQueryLength = 1000
	// maxURLLength is for a URL: the issuer of an identity provider and a webhook's address.
	maxURLLength = 2048
	// maxClientIDLength and maxClientSecretLength are for an organization's client at its
	// identity provider, and maxScopeLength for each of the at most maxScopes scopes it asks for.
	maxClientIDLength     = 255
	maxClientSecretLength = 1024
	maxScopeLength        = 255
	maxScopes             = 50
	// maxHeaderNameLength and maxHeaderValueLength are for a custom header of a webhook. Web
	// servers refuse a header of more than about 8 KiB unless they are configured otherwise.
	maxHeaderNameLength  = 255
	maxHeaderValueLength = 8192
)

// textTooLong returns the error detail for a value of the body's member longer than limit
// characters, or nil. Like char_length, it counts code points, not bytes.
func textTooLong(member, value string, limit int) *huma.ErrorDetail {
	if utf8.RuneCountInString(value) <= limit {
		return nil
	}
	return &huma.ErrorDetail{Message: fmt.Sprintf("%s must not exceed %d characters", member, limit), Location: "body." + member}
}

// nameTooLong is textTooLong for the body's name.
func nameTooLong(name string) *huma.ErrorDetail {
	return textTooLong("name", name, maxNameLength)
}
