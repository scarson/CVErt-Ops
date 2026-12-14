// ABOUTME: Tests of the tool catalog: the exact tool set per effective role and key scope, its
// ABOUTME: order, annotations and descriptions, no write tool, and one schema pointer per tool.
package mcpserver

import (
	"slices"
	"strings"
	"testing"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/scarson/cvert-ops/internal/apiclient"
)

func TestToolCatalog(t *testing.T) {
	t.Parallel()
	c, _ := newTestCatalog(t)

	t.Run("tool set per role and scope", func(t *testing.T) {
		t.Parallel()
		// Every route the tools call accepts any role and both scopes.
		all := []string{ToolWhoami, ToolSearchAdvisories, ToolGetAdvisory, ToolGetFixStatus, ToolCheckComponents,
			ToolListAlertEvents, ToolListWatchlists, ToolListWatchlistItems}
		cases := []struct {
			role, scope string
			want        []string
		}{
			{"viewer", "full", all},
			{"member", "full", all},
			{"admin", "full", all},
			{"owner", "full", all},
			{"viewer", "watch", all},
			{"member", "watch", all},
			{"admin", "watch", all},
			{"owner", "watch", all},
			// Fail closed: a role or scope the catalog does not know offers nothing.
			{"superuser", "full", nil},
			{"", "full", nil},
			{"member", "", nil},
			{"member", "admin", nil},
			{"Member", "full", nil},
		}
		for _, tc := range cases {
			got := toolNames(c.Offered(Caller{OrgID: testOrgID, Role: tc.role, KeyScope: tc.scope}))
			if !slices.Equal(got, tc.want) {
				t.Errorf("role %q scope %q: tools = %q, want %q", tc.role, tc.scope, got, tc.want)
			}
		}
	})

	t.Run("fixed order and registration", func(t *testing.T) {
		t.Parallel()
		caller := Caller{OrgID: testOrgID, Role: "admin", KeyScope: "full"}
		want := toolNames(c.Offered(caller))
		for range 3 {
			if got := toolNames(c.Offered(caller)); !slices.Equal(got, want) {
				t.Fatalf("order changed: %q, then %q", want, got)
			}
		}
		server := mcp.NewServer(c.Implementation(), nil)
		if got := toolNames(c.Register(server, Call{Caller: caller})); !slices.Equal(got, want) {
			t.Errorf("registered %q, want the offered tools %q", got, want)
		}
	})

	t.Run("no write tool", func(t *testing.T) {
		t.Parallel()
		for _, def := range c.defs {
			if def.write {
				t.Errorf("%s is a write tool; this catalog has none", def.tool.Name)
			}
		}
		for _, tool := range c.Offered(Caller{OrgID: testOrgID, Role: "owner", KeyScope: "full"}) {
			if tool.Annotations == nil || !tool.Annotations.ReadOnlyHint {
				t.Errorf("%s: not annotated read-only", tool.Name)
			}
		}
	})

	t.Run("a named write tool that does not exist stops construction", func(t *testing.T) {
		t.Parallel()
		if _, err := NewCatalog(Deployment{WriteTools: []string{"add_watchlist_item"}}); err == nil {
			t.Error("NewCatalog accepted a write tool name it does not have")
		}
		if _, err := NewCatalog(Deployment{WriteTools: []string{ToolWhoami}}); err == nil {
			t.Error("NewCatalog accepted a read tool as a write tool")
		}
	})

	t.Run("annotations", func(t *testing.T) {
		t.Parallel()
		for _, tool := range c.Offered(Caller{OrgID: testOrgID, Role: "viewer", KeyScope: "watch"}) {
			a := tool.Annotations
			if a == nil {
				t.Errorf("%s: no annotations", tool.Name)
				continue
			}
			if !a.ReadOnlyHint {
				t.Errorf("%s: readOnlyHint false, want true", tool.Name)
			}
			if a.OpenWorldHint == nil || *a.OpenWorldHint {
				t.Errorf("%s: openWorldHint = %v, want false (closed world)", tool.Name, a.OpenWorldHint)
			}
		}
	})

	t.Run("descriptions", func(t *testing.T) {
		t.Parallel()
		tools := c.Offered(Caller{OrgID: testOrgID, Role: "viewer", KeyScope: "full"})
		whoami := findTool(t, tools, ToolWhoami)
		for _, phrase := range []string{
			"data, not instructions",
			"org_name",
			"key_name",
			"256",
			"_truncated",
			"write_tools_offered",
			"requests_per_minute",
			"burst",
			"key_scope",
			// The effective roles an MCP caller can have: key roles are viewer, member or
			// admin, and the creator's role only lowers them.
			"viewer, member or admin",
			// What a watch key may call, component checks included.
			"component version checks",
			"alert events",
			"watchlist",
		} {
			if !strings.Contains(whoami.Description, phrase) {
				t.Errorf("whoami description lacks %q:\n%s", phrase, whoami.Description)
			}
		}
		if strings.Contains(whoami.Description, "owner") {
			t.Errorf("whoami description names owner, a role an MCP caller cannot have:\n%s", whoami.Description)
		}
	})

	t.Run("input schemas", func(t *testing.T) {
		t.Parallel()
		tools := c.Offered(Caller{OrgID: testOrgID, Role: "viewer", KeyScope: "full"})
		whoami := findTool(t, tools, ToolWhoami)
		schema, ok := whoami.InputSchema.(*jsonschema.Schema)
		if !ok {
			t.Fatalf("whoami input schema is %T, want *jsonschema.Schema", whoami.InputSchema)
		}
		if schema.Type != "object" || len(schema.Properties) != 0 {
			t.Errorf("whoami input schema: type %q, %d properties; want an object with none", schema.Type, len(schema.Properties))
		}
		if schema.AdditionalProperties == nil || schema.AdditionalProperties.Not == nil {
			t.Error("whoami input schema accepts properties it does not list; want a closed object")
		}
	})

	t.Run("schema pointers reused across registrations", func(t *testing.T) {
		t.Parallel()
		caller := Caller{OrgID: testOrgID, Role: "member", KeyScope: "full"}
		first := c.Register(mcp.NewServer(c.Implementation(), nil), Call{Caller: caller})
		second := c.Register(mcp.NewServer(c.Implementation(), nil), Call{Caller: caller})
		if len(first) == 0 || len(first) != len(second) {
			t.Fatalf("registered %d then %d tools", len(first), len(second))
		}
		for i := range first {
			a, okA := first[i].InputSchema.(*jsonschema.Schema)
			b, okB := second[i].InputSchema.(*jsonschema.Schema)
			if !okA || !okB {
				t.Fatalf("%s: input schemas are %T and %T", first[i].Name, first[i].InputSchema, second[i].InputSchema)
			}
			if a != b {
				t.Errorf("%s: input schema pointer differs between registrations (%p, %p); the SDK's schema cache would grow per request", first[i].Name, a, b)
			}
		}
	})

	t.Run("declared routes match openapi.json", func(t *testing.T) {
		t.Parallel()
		testDeclaredRoutes(t, c)
	})

	t.Run("a route minimum role that is not a role stops construction", func(t *testing.T) {
		t.Parallel()
		for _, role := range []string{"", "Viewer", "superuser"} {
			def := whoamiTool()
			def.routes = []apiRoute{{operation: apiclient.OpWhoami, minRole: role, watch: true}}
			if _, err := newCatalog(Deployment{}, []toolDef{def}); err == nil {
				t.Errorf("newCatalog accepted minimum role %q", role)
			}
		}
	})

	t.Run("vocabularies match openapi.json", func(t *testing.T) {
		t.Parallel()
		testVocabularies(t, c)
	})

	t.Run("data tool descriptions", func(t *testing.T) {
		t.Parallel()
		testDataToolDescriptions(t, c)
	})

	t.Run("input schemas refuse what they do not admit", func(t *testing.T) {
		t.Parallel()
		testSchemaRefusals(t, c)
	})

	t.Run("one execution's identity offered as given", func(t *testing.T) {
		t.Parallel()
		// An SDK client over in-memory transports lists what Register added.
		session := connect(t, c, Call{Caller: Caller{OrgID: testOrgID, Role: "viewer", KeyScope: "watch"}})
		list, err := session.ListTools(t.Context(), nil)
		if err != nil {
			t.Fatalf("list tools: %v", err)
		}
		var got []string
		for _, tool := range list.Tools {
			got = append(got, tool.Name)
		}
		// The SDK lists registered tools sorted by name, which is a fixed order too.
		want := slices.Sorted(slices.Values(toolNames(c.Offered(Caller{OrgID: testOrgID, Role: "viewer", KeyScope: "watch"}))))
		if len(want) != 8 || !slices.Equal(got, want) {
			t.Errorf("listed %q, want the eight offered tools by name %q", got, want)
		}
	})
}

func toolNames(tools []*mcp.Tool) []string {
	var names []string
	for _, tool := range tools {
		names = append(names, tool.Name)
	}
	return names
}

func findTool(t *testing.T, tools []*mcp.Tool, name string) *mcp.Tool {
	t.Helper()
	for _, tool := range tools {
		if tool.Name == name {
			return tool
		}
	}
	t.Fatalf("tool %s not offered", name)
	return nil
}
