// ABOUTME: The identity a stdio process serves with: taken from a whoami answer only when it is one the client can serve,
// ABOUTME: and looked up through the process's lane, at startup under its own deadline, never taking a late answer.
package mcpserver

import (
	"context"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/scarson/cvert-ops/internal/apiclient"
	"github.com/scarson/cvert-ops/internal/apiclient/gen"
)

// StartupLookupTimeout bounds the startup identity lookup: every attempt of it, the wait in the
// lane included.
const StartupLookupTimeout = 5 * time.Second

// Identity is what a stdio process serves with: the caller the tools act as, and the key's ID
// for the log line.
type Identity struct {
	Caller Caller
	KeyID  string
}

// IdentityError is a whoami answer that is not an identity this client can serve. Its text is
// fixed and repeats nothing of the answer.
type IdentityError struct {
	reason string
}

func (e *IdentityError) Error() string {
	return "mcpserver: the API's whoami answer is not an identity this client can serve: " + e.reason
}

// LookupIdentity calls whoami once, through the process's lane, under ctx and
// StartupLookupTimeout, and returns the identity it describes. The error is the wrapper's
// (a *apiclient.Problem, *apiclient.TransportError, *apiclient.BodyTooLargeError,
// *apiclient.RedirectError, *apiclient.DecodeError, or an *apiclient.AttemptRefusedError when
// the lane refused the attempt), a context error when ctx or the lookup's own deadline ended
// first, or an *IdentityError. An answer that arrives after the deadline is never taken: its
// error is context.DeadlineExceeded.
func (s *StdioServer) LookupIdentity(ctx context.Context) (Identity, error) {
	ctx, cancel := context.WithTimeout(ctx, StartupLookupTimeout)
	defer cancel()
	return s.lookupIdentity(ctx)
}

// lookupIdentity calls whoami once through the lane under ctx. An answer that arrives after
// ctx has ended, by its error or by the clock, is not taken, a refusal included: the error is
// the context's.
func (s *StdioServer) lookupIdentity(ctx context.Context) (Identity, error) {
	policy := apiclient.MCPPolicy()
	policy.BeforeAttempt = s.lane.hook
	res, err := s.client.Whoami(apiclient.NewExecution(ctx, policy))
	if ended := s.catalog.ended(ctx); ended != nil {
		return Identity{}, ended
	}
	if err != nil {
		return Identity{}, err
	}
	return identityFromWhoami(res)
}

// identityFromWhoami returns the identity of a whoami answer, or an *IdentityError when it is
// not one this client can serve: it must be a 200 answer for an API key, with a key and an org
// with valid, non-zero IDs, an org that is not suspended, an issued role of viewer, member or
// admin, a scope of full or watch (a watch key issued as member), and an effective role of
// viewer, member or admin no higher than the issued one. A stored owner key is refused, as the
// HTTP endpoint refuses it.
func identityFromWhoami(res *apiclient.Result[gen.CallerIdentity]) (Identity, error) {
	if res.Status != http.StatusOK {
		return Identity{}, &IdentityError{reason: "the answer's status is not 200"}
	}
	v := res.Value
	if v.Principal != gen.CallerIdentityPrincipalApiKey || v.ApiKey == nil || v.Org == nil {
		return Identity{}, &IdentityError{reason: "it does not describe an API key"}
	}
	if uuid.UUID(v.ApiKey.Id) == uuid.Nil || uuid.UUID(v.Org.Id) == uuid.Nil {
		return Identity{}, &IdentityError{reason: "the key or the org has no ID"}
	}
	if v.Org.Suspended {
		return Identity{}, &IdentityError{reason: "the org is suspended"}
	}
	issued := keyRoleRank(string(v.ApiKey.Role))
	if issued == 0 {
		return Identity{}, &IdentityError{reason: "the key's issued role is not viewer, member or admin"}
	}
	scope := string(v.ApiKey.Scope)
	if scope != scopeFull && scope != scopeWatch {
		return Identity{}, &IdentityError{reason: "the key's scope is not full or watch"}
	}
	if scope == scopeWatch && string(v.ApiKey.Role) != "member" {
		return Identity{}, &IdentityError{reason: "a watch key's issued role is not member"}
	}
	effective := keyRoleRank(string(v.Org.Role))
	if effective == 0 || effective > issued {
		return Identity{}, &IdentityError{reason: "the effective role is not viewer, member or admin at most the issued role"}
	}
	return Identity{
		Caller: Caller{OrgID: uuid.UUID(v.Org.Id), Role: string(v.Org.Role), KeyScope: scope},
		KeyID:  uuid.UUID(v.ApiKey.Id).String(),
	}, nil
}

// keyRoleRank is the rank of role among the roles a key can act with, or 0 for any other,
// owner included.
func keyRoleRank(role string) int {
	if role == "owner" {
		return 0
	}
	return roleRank[role]
}
