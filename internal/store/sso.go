// ABOUTME: Store methods for SSO connection and email domain CRUD.
// ABOUTME: SSO connections are org-scoped (one per org); email domains are globally unique.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/google/uuid"

	generated "github.com/scarson/cvert-ops/internal/store/generated"
)

// SSOConnectionRow is the SSO connection record returned by store methods.
type SSOConnectionRow = generated.SsoConnection

// LookupSSOByDomainRow is the SSO connection info returned by domain lookup.
type LookupSSOByDomainRow = generated.LookupSSOByDomainRow

// CreateSSOConnection inserts a new SSO connection for an org.
// Returns error if org already has a connection (UNIQUE constraint on org_id).
func (s *Store) CreateSSOConnection(ctx context.Context, orgID uuid.UUID, displayName, issuerURL, clientID string, clientSecretEnc []byte, scopes []string, enabled bool) (*SSOConnectionRow, error) {
	if scopes == nil {
		scopes = []string{"openid", "profile", "email"}
	}
	var row SSOConnectionRow
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		var err error
		row, err = q.CreateSSOConnection(ctx, generated.CreateSSOConnectionParams{
			OrgID:           orgID,
			DisplayName:     displayName,
			IssuerUrl:       issuerURL,
			ClientID:        clientID,
			ClientSecretEnc: clientSecretEnc,
			Scopes:          scopes,
			Enabled:         enabled,
		})
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("create sso connection: %w", err)
	}
	return &row, nil
}

// GetSSOConnection returns the SSO connection for the given org, or (nil, nil) if none exists.
func (s *Store) GetSSOConnection(ctx context.Context, orgID uuid.UUID) (*SSOConnectionRow, error) {
	var result *SSOConnectionRow
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		row, err := q.GetSSOConnection(ctx, orgID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		result = &row
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("get sso connection: %w", err)
	}
	return result, nil
}

// SSOIdentityProvider is the user_identities provider of the identities linked through an
// SSO connection.
func SSOIdentityProvider(connectionID uuid.UUID) string {
	return "oidc:" + connectionID.String()
}

// UpdateSSOConnection applies edit to the org's SSO connection and returns the connection as
// it was before and after, or (nil, nil, 0, nil) if none exists. A concurrent edit or key
// rotation is neither lost nor mixed with this one (see editRow). edit changes the mutable
// fields in place.
//
// A subject is unique only within its issuer, so a changed issuer_url removes the identities
// linked through the connection in the same transaction, and linksRemoved counts them. Two
// issuers are the same only if the strings are equal: that is how sign-in compares the
// stored issuer with the provider's metadata and the ID token's iss (OpenID Connect
// Discovery 4.3 and Core 3.1.3.7), so a difference as small as a trailing slash is a change.
func (s *Store) UpdateSSOConnection(ctx context.Context, orgID uuid.UUID, edit func(conn *SSOConnectionRow) error) (before, after *SSOConnectionRow, linksRemoved int64, err error) {
	var issuer string
	before, after, err = editRow(ctx, s, orgID, "sso connection",
		func(q *generated.Queries) (SSOConnectionRow, error) {
			conn, err := q.GetSSOConnectionForUpdate(ctx, orgID)
			issuer = conn.IssuerUrl
			return conn, err
		},
		edit,
		func(q *generated.Queries, conn *SSOConnectionRow) (SSOConnectionRow, error) {
			updated, err := q.UpdateSSOConnection(ctx, generated.UpdateSSOConnectionParams{
				OrgID:           orgID,
				DisplayName:     conn.DisplayName,
				IssuerUrl:       conn.IssuerUrl,
				ClientID:        conn.ClientID,
				ClientSecretEnc: conn.ClientSecretEnc,
				Scopes:          conn.Scopes,
				Enabled:         conn.Enabled,
			})
			if err != nil || updated.IssuerUrl == issuer {
				return updated, err
			}
			linksRemoved, err = q.DeleteIdentitiesOfProvider(ctx, SSOIdentityProvider(updated.ID))
			return updated, err
		})
	if err != nil {
		return nil, nil, 0, err
	}
	return before, after, linksRemoved, nil
}

// ErrSSOIssuerChanged reports that an SSO connection was deleted or no longer has the issuer
// that vouched for an identity, so the identity must not be linked.
var ErrSSOIssuerChanged = errors.New("the SSO connection no longer has this issuer")

// ErrSSOIdentityTaken reports that an SSO identity is linked to another user.
var ErrSSOIdentityTaken = errors.New("the SSO identity is linked to another user")

// ErrSSONotActiveMember reports that a user is not an active member of the SSO connection's org,
// or that the org is deleted, so no identity must be linked to them.
var ErrSSONotActiveMember = errors.New("the user is not an active member of the SSO connection's organization")

// LinkSSOIdentity links subject, an identity that issuerURL vouched for, to the user, or
// updates the email of the link the user has. It returns ErrSSOIssuerChanged when issuerURL
// is not the connection's issuer at the write, ErrSSONotActiveMember when the user is not an
// active member of the connection's org then, ErrSSOIdentityTaken when the identity is linked to
// another user, and ErrProviderUserIDInvalid for a subject that CheckProviderUserID refuses; all
// four change nothing. It locks the membership before the connection, as RemoveOrgMember does.
// Uses withBypassTx: the link callback has no org context.
func (s *Store) LinkSSOIdentity(ctx context.Context, connectionID uuid.UUID, issuerURL string, userID uuid.UUID, subject, email string) error {
	if err := CheckProviderUserID(SSOIdentityProvider(connectionID), subject); err != nil {
		return fmt.Errorf("link sso identity: %w", err)
	}
	return s.withBypassTx(ctx, func(q *generated.Queries) error {
		_, err := q.LockSSOLinkMembership(ctx, generated.LockSSOLinkMembershipParams{ConnectionID: connectionID, UserID: userID})
		isMember := !errors.Is(err, sql.ErrNoRows)
		if err != nil && isMember {
			return fmt.Errorf("lock membership: %w", err)
		}
		_, err = q.LockSSOConnectionForIssuer(ctx, generated.LockSSOConnectionForIssuerParams{ID: connectionID, IssuerUrl: issuerURL})
		if errors.Is(err, sql.ErrNoRows) {
			return ErrSSOIssuerChanged
		}
		if err != nil {
			return fmt.Errorf("lock sso connection: %w", err)
		}
		if !isMember {
			return ErrSSONotActiveMember
		}
		linked, err := q.LinkUserIdentity(ctx, generated.LinkUserIdentityParams{
			UserID:         userID,
			Provider:       SSOIdentityProvider(connectionID),
			ProviderUserID: subject,
			Email:          TrimEmail(email),
		})
		if err != nil {
			return fmt.Errorf("link sso identity: %w", err)
		}
		if linked == 0 {
			return ErrSSOIdentityTaken
		}
		return nil
	})
}

// GetUserBySSOIdentity returns the user linked to subject, an identity that issuerURL
// vouched for, or (nil, nil) if there is none, issuerURL is not the connection's issuer, or the
// user is not an active member of the connection's org. A deleted org has no active members; a
// suspended one does.
// It returns ErrProviderUserIDInvalid for a subject that CheckProviderUserID refuses.
// Uses withBypassTx: the sign-in callback has no org context.
func (s *Store) GetUserBySSOIdentity(ctx context.Context, connectionID uuid.UUID, issuerURL, subject string) (*generated.User, error) {
	if err := CheckProviderUserID(SSOIdentityProvider(connectionID), subject); err != nil {
		return nil, fmt.Errorf("get user by sso identity: %w", err)
	}
	var result *generated.User
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		row, err := q.GetUserBySSOIdentity(ctx, generated.GetUserBySSOIdentityParams{
			ConnectionID: connectionID,
			IssuerUrl:    issuerURL,
			Provider:     SSOIdentityProvider(connectionID),
			Subject:      subject,
		})
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("get user by sso identity: %w", err)
		}
		result = &row
		return nil
	})
	return result, err
}

// DeleteSSOConnection removes the org's SSO connection (cascades to email domains) and the
// identity links made through it, in one transaction. linksRemoved is the number of links.
func (s *Store) DeleteSSOConnection(ctx context.Context, orgID uuid.UUID) (linksRemoved int64, err error) {
	err = s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		connectionID, err := q.DeleteSSOConnection(ctx, orgID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("delete sso connection: %w", err)
		}
		linksRemoved, err = q.DeleteIdentitiesOfProvider(ctx, SSOIdentityProvider(connectionID))
		if err != nil {
			return fmt.Errorf("delete sso connection: delete identity links: %w", err)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return linksRemoved, nil
}

// SetSSOEmailDomains replaces all email domains for a connection (delete all, insert new).
func (s *Store) SetSSOEmailDomains(ctx context.Context, connectionID, orgID uuid.UUID, domains []string) error {
	return s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		if err := q.DeleteSSOEmailDomains(ctx, connectionID); err != nil {
			return fmt.Errorf("delete old domains: %w", err)
		}
		for _, domain := range domains {
			if err := q.UpsertSSOEmailDomain(ctx, generated.UpsertSSOEmailDomainParams{
				Domain:          domain,
				SsoConnectionID: connectionID,
				OrgID:           orgID,
			}); err != nil {
				return fmt.Errorf("insert domain %q: %w", domain, err)
			}
		}
		return nil
	})
}

// ListSSOEmailDomains returns all domains for a connection, sorted alphabetically.
func (s *Store) ListSSOEmailDomains(ctx context.Context, orgID, connectionID uuid.UUID) ([]string, error) {
	var result []string
	err := s.withOrgTx(ctx, orgID, func(q *generated.Queries) error {
		var err error
		result, err = q.ListSSOEmailDomains(ctx, connectionID)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("list sso email domains: %w", err)
	}
	return result, nil
}

// LookupSSOByDomain finds the enabled SSO connection for an email domain.
// Returns (nil, nil) if no match or connection is disabled.
func (s *Store) LookupSSOByDomain(ctx context.Context, domain string) (*LookupSSOByDomainRow, error) {
	var result *LookupSSOByDomainRow
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		row, err := q.LookupSSOByDomain(ctx, domain)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		result = &row
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("lookup sso by domain: %w", err)
	}
	return result, nil
}

// GetSSOConnectionByID returns the SSO connection with the given ID.
// Returns (nil, nil) if not found. Uses bypass RLS — for auth-path lookups.
func (s *Store) GetSSOConnectionByID(ctx context.Context, id uuid.UUID) (*SSOConnectionRow, error) {
	var result *SSOConnectionRow
	err := s.withBypassTx(ctx, func(q *generated.Queries) error {
		row, err := q.GetSSOConnectionByID(ctx, id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		result = &row
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("get sso connection by id: %w", err)
	}
	return result, nil
}
