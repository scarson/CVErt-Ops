// ABOUTME: One thin method per API operation the CLI and the MCP server call, each through the shared execution path.
// ABOUTME: Methods take generated parameter and body types and return the generated success model in a Result.
package apiclient

import (
	"context"
	"net/http"

	"github.com/scarson/cvert-ops/internal/apiclient/gen"
)

// Whoami returns the caller's identity: the key's org, effective role, scope
// and rate limit, and the server's version.
func (c *Client) Whoami(exec *Execution) (*Result[gen.CallerIdentity], error) {
	return run[gen.CallerIdentity](c, exec, OpWhoami, func(ctx context.Context, gc *gen.Client, ed ...gen.RequestEditorFn) (*http.Response, error) {
		return gc.Whoami(ctx, ed...)
	}, nil)
}
