// ABOUTME: MCP_WRITE_TOOLS: parsing (trimmed, deduplicated, no empty element), its empty default, and the
// ABOUTME: startup error, not a panic, for a name that is no write tool, also while the endpoint is disabled.
package api

import (
	"os"
	"slices"
	"testing"

	"github.com/scarson/cvert-ops/internal/config"
	"github.com/scarson/cvert-ops/internal/mcpserver"
)

// TestMCPWriteToolsConfig sets environment variables, so it and its subtests run alone.
func TestMCPWriteToolsConfig(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://cvert:cvert@localhost:5432/cvert")
	t.Setenv("JWT_SECRET", "mcp-write-tools-config-test")

	// MCP_ENABLED is unset, its value restored afterwards, so its default is what Load reads.
	t.Setenv("MCP_ENABLED", "")
	if err := os.Unsetenv("MCP_ENABLED"); err != nil {
		t.Fatalf("unset MCP_ENABLED: %v", err)
	}
	load := func(t *testing.T, value string, set bool) (*config.Config, error) {
		t.Helper()
		t.Setenv("MCP_WRITE_TOOLS", value)
		if !set {
			if err := os.Unsetenv("MCP_WRITE_TOOLS"); err != nil {
				t.Fatalf("unset: %v", err)
			}
		}
		return config.Load()
	}

	t.Run("parsing", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			value string
			set   bool
			want  []string
		}{
			{"unset", "", false, nil},
			{"empty", "", true, nil},
			{"blank", "  ", true, nil},
			{"one name", mcpserver.ToolAddWatchlistItem, true, []string{mcpserver.ToolAddWatchlistItem}},
			{"trimmed and deduplicated, in the order given", " remove_watchlist_item , add_watchlist_item,remove_watchlist_item", true,
				[]string{mcpserver.ToolRemoveWatchlistItem, mcpserver.ToolAddWatchlistItem}},
		} {
			cfg, err := load(t, tc.value, tc.set)
			if err != nil || !slices.Equal(cfg.MCPWriteTools, tc.want) {
				t.Errorf("%s: MCPWriteTools %q, error %v; want %q", tc.name, cfgWriteTools(cfg), err, tc.want)
			}
			if err == nil && cfg.MCPEnabled {
				t.Errorf("%s: MCP_ENABLED defaults to true, want false", tc.name)
			}
		}
		for _, value := range []string{"add_watchlist_item,", ",add_watchlist_item", "add_watchlist_item,,remove_watchlist_item", "add_watchlist_item, ,remove_watchlist_item"} {
			if _, err := load(t, value, true); err == nil {
				t.Errorf("%q: accepted a list with an empty element", value)
			}
		}
	})

	t.Run("a name that is no write tool is a startup error", func(t *testing.T) {
		for _, enabled := range []bool{false, true} {
			for _, names := range [][]string{{"no_such_tool"}, {mcpserver.ToolWhoami}, {mcpserver.ToolListWatchlistItems}, {""},
				{mcpserver.ToolAddWatchlistItem, "Remove_watchlist_item"}} {
				cfg := &config.Config{JWTSecret: "mcp-write-tools-config-test", MCPEnabled: enabled, MCPWriteTools: names} //nolint:exhaustruct,gosec // test: the secret of a test server
				srv, err := NewServer(nil, cfg, ServerDeps{})
				if err == nil {
					srv.Close()
					t.Errorf("MCP_ENABLED %v, write tools %q: NewServer accepted them", enabled, names)
				}
			}
		}
	})

	t.Run("the configured tools reach the endpoint's catalog", func(t *testing.T) {
		cfg := &config.Config{JWTSecret: "mcp-write-tools-config-test", MCPWriteTools: []string{mcpserver.ToolRemoveWatchlistItem}} //nolint:exhaustruct,gosec // test: the secret of a test server
		srv, err := NewServer(nil, cfg, ServerDeps{})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		t.Cleanup(srv.Close)
		var offered []string
		for _, tool := range srv.mcpCatalog.Offered(mcpserver.Caller{Role: "member", KeyScope: "full"}) {
			if tool.Name == mcpserver.ToolAddWatchlistItem || tool.Name == mcpserver.ToolRemoveWatchlistItem {
				offered = append(offered, tool.Name)
			}
		}
		if !slices.Equal(offered, []string{mcpserver.ToolRemoveWatchlistItem}) {
			t.Errorf("write tools offered to a full member key: %q, want only remove_watchlist_item", offered)
		}
	})
}

// cfgWriteTools returns cfg's write tools, or nil for no configuration.
func cfgWriteTools(cfg *config.Config) []string {
	if cfg == nil {
		return nil
	}
	return cfg.MCPWriteTools
}
