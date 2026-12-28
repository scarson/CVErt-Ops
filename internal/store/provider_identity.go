// ABOUTME: The check on the user IDs that sign-in and provisioning providers give.
// ABOUTME: Every store method that links an identity to a user, or finds a user by one, applies it.
package store

import (
	"errors"
	"strings"
	"unicode/utf8"
)

// ErrProviderUserIDInvalid reports a provider user ID that identifies no one at the provider,
// so no user may be linked to it or found by it.
var ErrProviderUserIDInvalid = errors.New("the provider user ID must have 1 to 255 characters and not be blank")

// maxProviderUserIDLength is the most characters a provider user ID can have. OpenID Connect
// allows a sub of 255 characters, the longest ID of any provider.
const maxProviderUserIDLength = 255

// CheckProviderUserID returns ErrProviderUserIDInvalid unless id can identify one person at the
// provider: not blank, at most 255 characters, and text that Postgres can store. The ID "0" is
// refused for GitHub, whose numeric IDs start at 1: it is what an ID that was never set reads
// as.
func CheckProviderUserID(provider, id string) error {
	if strings.TrimSpace(id) == "" || utf8.RuneCountInString(id) > maxProviderUserIDLength ||
		!utf8.ValidString(id) || strings.ContainsRune(id, 0) ||
		(provider == "github" && id == "0") {
		return ErrProviderUserIDInvalid
	}
	return nil
}
