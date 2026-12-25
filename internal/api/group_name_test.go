// ABOUTME: Tests that two groups of one org cannot have the same name, on create and on edit.
// ABOUTME: A deleted group's name can be used again.
package api

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

func TestGroups_DuplicateName(t *testing.T) {
	t.Parallel()
	f := newAuditFixture(t)
	ctx := context.Background()
	taken := f.db.MustCreateGroup(t, ctx, f.orgID, "taken", "")
	other := f.db.MustCreateGroup(t, ctx, f.orgID, "other", "")
	groups := f.base + "/groups"

	for _, req := range []struct{ name, method, path string }{
		{"create", http.MethodPost, groups},
		{"rename", http.MethodPatch, groups + "/" + other.ID.String()},
	} {
		status, body := sendWithToken(t, ctx, f.ts, f.token, req.method, req.path, `{"name":" taken "}`)
		if status != http.StatusConflict || !strings.Contains(body, "a group with this name already exists") {
			t.Errorf("%s with a taken name = %d %s, want 409 naming the conflict", req.name, status, body)
		}
	}
	if status, body := sendWithToken(t, ctx, f.ts, f.token, http.MethodPatch, groups+"/"+taken.ID.String(), `{"name":"taken","description":"kept"}`); status != http.StatusOK {
		t.Errorf("PATCH with the group's own name = %d %s, want 200", status, body)
	}
	if status, body := sendWithToken(t, ctx, f.ts, f.token, http.MethodDelete, groups+"/"+taken.ID.String(), ""); status != http.StatusNoContent {
		t.Fatalf("delete = %d %s, want 204", status, body)
	}
	if status, body := sendWithToken(t, ctx, f.ts, f.token, http.MethodPost, groups, `{"name":"taken"}`); status != http.StatusCreated {
		t.Errorf("create with a deleted group's name = %d %s, want 201", status, body)
	}
}
