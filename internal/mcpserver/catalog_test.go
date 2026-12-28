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
		// The read tools' routes accept any role and both scopes; the rule tools' routes accept
		// full-scope keys only.
		all := []string{ToolWhoami, ToolSearchAdvisories, ToolGetAdvisory, ToolGetFixStatus, ToolCheckComponents,
			ToolListAlertEvents, ToolListWatchlists, ToolListWatchlistItems}
		full := append(slices.Clone(all), ToolListRules, ToolValidateRule, ToolDryRunRule)
		cases := []struct {
			role, scope string
			want        []string
		}{
			{"viewer", "full", full},
			{"member", "full", full},
			{"admin", "full", full},
			{"owner", "full", full},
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

	t.Run("the default deployment offers no write tool", func(t *testing.T) {
		t.Parallel()
		writes := 0
		for _, def := range c.defs {
			if def.write {
				writes++
			}
		}
		if writes != 2 {
			t.Errorf("the catalog has %d write tools, want add_watchlist_item and remove_watchlist_item", writes)
		}
		for _, tool := range c.Offered(Caller{OrgID: testOrgID, Role: "owner", KeyScope: "full"}) {
			if tool.Annotations == nil || !tool.Annotations.ReadOnlyHint {
				t.Errorf("%s: not annotated read-only", tool.Name)
			}
		}
	})

	t.Run("a named write tool that does not exist stops construction", func(t *testing.T) {
		t.Parallel()
		for _, names := range [][]string{{"replace_watchlist_items"}, {ToolWhoami}, {ToolListWatchlistItems}, {""}, {"Add_watchlist_item"},
			{ToolAddWatchlistItem, "delete_watchlist"}} {
			if _, err := NewCatalog(Deployment{WriteTools: names}); err == nil {
				t.Errorf("NewCatalog accepted write tools %q", names)
			}
		}
	})

	t.Run("write tools by deployment, effective role and key scope", func(t *testing.T) {
		t.Parallel()
		both := []string{ToolAddWatchlistItem, ToolRemoveWatchlistItem}
		for _, deployment := range [][]string{nil, {ToolAddWatchlistItem}, {ToolRemoveWatchlistItem}, both} {
			wc, err := NewCatalog(Deployment{WriteTools: deployment})
			if err != nil {
				t.Fatalf("NewCatalog(%q): %v", deployment, err)
			}
			for _, tc := range []struct {
				role, scope string
				offered     bool
			}{
				{"viewer", "full", false}, {"member", "full", true}, {"admin", "full", true}, {"owner", "full", true},
				// A watch key acts as member; one whose creator is now a viewer acts as viewer.
				{"viewer", "watch", false}, {"member", "watch", true},
				{"superuser", "full", false}, {"member", "admin", false},
			} {
				caller := Caller{OrgID: testOrgID, Role: tc.role, KeyScope: tc.scope}
				var want []string
				if tc.offered {
					want = deployment
				}
				var got []string
				for _, tool := range wc.Offered(caller) {
					if wc.isWriteTool(tool.Name) {
						got = append(got, tool.Name)
					}
				}
				if !slices.Equal(got, want) {
					t.Errorf("deployment %q, role %s scope %s: write tools %q, want %q", deployment, tc.role, tc.scope, got, want)
				}
				if offered := wc.writeToolsOffered(caller); !slices.Equal(offered, append([]string{}, want...)) {
					t.Errorf("deployment %q, role %s scope %s: write_tools_offered %q, want %q", deployment, tc.role, tc.scope, offered, want)
				}
				// Registration adds what is offered, and nothing else.
				server := mcp.NewServer(wc.Implementation(), nil)
				if registered := toolNames(wc.Register(server, Call{Caller: caller})); !slices.Equal(registered, toolNames(wc.Offered(caller))) {
					t.Errorf("deployment %q, role %s scope %s: registered %q, offered %q", deployment, tc.role, tc.scope, registered, toolNames(wc.Offered(caller)))
				}
			}
		}
	})

	t.Run("write tool annotations and schemas", func(t *testing.T) {
		t.Parallel()
		wc, err := NewCatalog(Deployment{WriteTools: []string{ToolAddWatchlistItem, ToolRemoveWatchlistItem}})
		if err != nil {
			t.Fatalf("NewCatalog: %v", err)
		}
		caller := Caller{OrgID: testOrgID, Role: "member", KeyScope: "watch"}
		tools := wc.Offered(caller)
		for name, destructive := range map[string]bool{ToolAddWatchlistItem: false, ToolRemoveWatchlistItem: true} {
			a := findTool(t, tools, name).Annotations
			if a == nil || a.ReadOnlyHint || !a.IdempotentHint || a.DestructiveHint == nil || *a.DestructiveHint != destructive ||
				a.OpenWorldHint == nil || *a.OpenWorldHint {
				t.Errorf("%s: annotations %+v, want not read-only, idempotent, destructive %v, closed world", name, a, destructive)
			}
			schema, ok := findTool(t, tools, name).InputSchema.(*jsonschema.Schema)
			if !ok || schema.Type != "object" || schema.OneOf != nil || schema.AnyOf != nil || schema.AllOf != nil ||
				schema.AdditionalProperties == nil || schema.AdditionalProperties.Not == nil {
				t.Errorf("%s: input schema is not one closed object with no top-level combinator", name)
			}
			for _, banned := range []string{"org_id", "item_type", "namespace", "user_id", "confirm"} {
				if _, has := schema.Properties[banned]; has {
					t.Errorf("%s: input schema takes %s", name, banned)
				}
			}
		}
		first := wc.Register(mcp.NewServer(wc.Implementation(), nil), Call{Caller: caller})
		second := wc.Register(mcp.NewServer(wc.Implementation(), nil), Call{Caller: caller})
		for i := range first {
			if first[i].InputSchema != second[i].InputSchema {
				t.Errorf("%s: input schema pointer differs between registrations", first[i].Name)
			}
		}
	})

	t.Run("annotations", func(t *testing.T) {
		t.Parallel()
		for _, tool := range append(c.Offered(Caller{OrgID: testOrgID, Role: "viewer", KeyScope: "watch"}),
			c.Offered(Caller{OrgID: testOrgID, Role: "viewer", KeyScope: "full"})...) {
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

	t.Run("description lengths", func(t *testing.T) {
		t.Parallel()
		testDescriptionLengths(t)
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

	t.Run("the rule tools carry the whole generated rule language", func(t *testing.T) {
		t.Parallel()
		if !strings.Contains(ruleLanguageReference, "affected.cpe_product") || !strings.Contains(ruleLanguageReference, "fts_query") {
			t.Fatalf("the embedded reference lacks the field list:\n%.300s", ruleLanguageReference)
		}
		tools := c.Offered(Caller{OrgID: testOrgID, Role: "viewer", KeyScope: "full"})
		for _, name := range []string{ToolValidateRule, ToolDryRunRule} {
			if !strings.Contains(findTool(t, tools, name).Description, ruleLanguageReference) {
				t.Errorf("%s's description does not hold the whole generated rule language reference", name)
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

// testDescriptionLengths holds every tool description under the length at which Claude Code cuts it by
// default (https://code.claude.com/docs/en/mcp, "For MCP server authors"): 4,096 characters for a tool it
// loads upfront, and 16,384 for one it loads through tool search. A description of the first kind is whole
// however the tool is loaded. The tools of the second kind are named here with why; a tool that is not named
// must meet the shorter limit.
func testDescriptionLengths(t *testing.T) {
	const upfront, throughToolSearch = 4_096, 16_384
	long := map[string]string{
		ToolCheckComponents: "every status, reason and count of an answer, and what each does not say",
		ToolListAlertEvents: "the feed's rules for a poller, and its recovery from each refusal",
		ToolValidateRule:    "the rule language, which alone is longer than the shorter limit",
		ToolDryRunRule:      "the rule language, which alone is longer than the shorter limit",
	}
	for _, def := range catalogTools() {
		name, n := def.tool.Name, utf16Len(def.tool.Description)
		limit := upfront
		if long[name] != "" {
			limit = throughToolSearch
			if n < upfront {
				t.Errorf("%s: its description has %d characters, under %d: it needs no exception", name, n, upfront)
			}
		}
		if n >= limit {
			t.Errorf("%s: its description has %d characters, want fewer than %d", name, n, limit)
		}
	}
}
