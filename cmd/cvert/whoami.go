// ABOUTME: cvert whoami: prints the server's answer to GET /whoami, the key's org, role, scope and rate limit.
// ABOUTME: Also the identity lookup the org-scoped commands make once per process, in the command's execution.
package main

import (
	"errors"

	"github.com/spf13/cobra"

	"github.com/scarson/cvert-ops/internal/apiclient"
	"github.com/scarson/cvert-ops/internal/apiclient/gen"
)

func (inv *invocation) whoamiCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "whoami",
		Short: "Show the key's identity: org, effective role, scope, rate limit and the server's version",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			client, exec, err := inv.api()
			if err != nil {
				return inv.fail(err, false)
			}
			inv.noteJSONOnly("whoami")
			res, err := client.Whoami(exec)
			if err != nil {
				return inv.fail(err, false)
			}
			inv.printRaw(res.Raw)
			inv.noteUnsupported(res.Unsupported)
			return nil
		},
	}
}

// keyOrg asks whoami for the key's org, for a command that calls an
// org-scoped route. The answer must be an API key's identity with an org.
func (inv *invocation) keyOrg(client *apiclient.Client, exec *apiclient.Execution) (gen.CallerOrg, error) {
	res, err := client.Whoami(exec)
	if err != nil {
		return gen.CallerOrg{}, inv.fail(err, false)
	}
	if res.Value.Principal != gen.CallerIdentityPrincipalApiKey || res.Value.Org == nil {
		return gen.CallerOrg{}, inv.fail(errors.New("whoami did not answer with an API key's identity in an org; this command needs a key that belongs to an org"), false)
	}
	inv.pacer.configure(res.Value.Org.RateLimit)
	return *res.Value.Org, nil
}
