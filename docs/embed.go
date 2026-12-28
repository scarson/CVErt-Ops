// ABOUTME: Embeds the agent guide (agents.md) into the Go binary.
// ABOUTME: The API serves these bytes at GET /api/v1/agents.md; the file beside this one is the only copy.

package docs

import _ "embed"

//go:embed agents.md
var agentGuide []byte

// AgentGuide returns the agent guide, docs/agents.md, as it was when the binary was built.
// The caller must not modify the returned slice.
func AgentGuide() []byte {
	return agentGuide
}
