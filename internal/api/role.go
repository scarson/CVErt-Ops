// ABOUTME: RBAC Role type with ordered integer constants for permission comparison.
// ABOUTME: parseRole converts a string role name to a Role value.
package api

// Role represents an RBAC permission level. Higher integer values grant more permissions.
type Role int

// Role permission level constants, ordered from least to most privileged.
const (
	RoleViewer Role = 1 // read-only access
	RoleMember Role = 2 // standard org member
	RoleAdmin  Role = 3 // org administrator
	RoleOwner  Role = 4 // full control including org deletion
)

// parseRole converts a role string from the database to a Role.
// Unknown or empty values map to RoleViewer (least privilege).
func parseRole(s string) Role {
	switch s {
	case "owner":
		return RoleOwner
	case "admin":
		return RoleAdmin
	case "member":
		return RoleMember
	default:
		return RoleViewer
	}
}

// parseRoleStrict converts a stored role name to a Role, and reports false for any string
// that is not one of the four role names, where parseRole would fall back to viewer.
func parseRoleStrict(s string) (Role, bool) {
	switch s {
	case "owner", "admin", "member", "viewer":
		return parseRole(s), true
	default:
		return 0, false
	}
}

// String returns the role's name as stored in the database.
func (r Role) String() string {
	switch r {
	case RoleOwner:
		return "owner"
	case RoleAdmin:
		return "admin"
	case RoleMember:
		return "member"
	default:
		return "viewer"
	}
}

// capToKeyRole returns the role a request acts with: the org role, lowered to the
// API key's role when the request carries a key. An empty keyRole means no key.
func capToKeyRole(orgRole Role, keyRole string) Role {
	if keyRole == "" {
		return orgRole
	}
	return min(orgRole, parseRole(keyRole))
}
