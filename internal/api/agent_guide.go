// ABOUTME: Handler for GET /api/v1/agents.md: the agent guide, docs/agents.md as embedded at build time.
// ABOUTME: Public, like the OpenAPI document that links to it; it reads no credential.
package api

import (
	"log/slog"
	"net/http"

	"github.com/scarson/cvert-ops/docs"
)

// agentGuideContentType is the media type GET /agents.md answers with.
const agentGuideContentType = "text/markdown; charset=utf-8"

// agentGuideHandler writes the embedded agent guide as it is.
func agentGuideHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", agentGuideContentType)
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(docs.AgentGuide()); err != nil {
		slog.WarnContext(r.Context(), "agent guide: write response", "error", err)
	}
}
