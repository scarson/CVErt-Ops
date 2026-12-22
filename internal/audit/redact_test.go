// ABOUTME: Tests for write-time secret redaction in audit log entries.
// ABOUTME: Verifies keyword matching, case-insensitivity, nesting, and URL domain extraction.
package audit

import (
	"testing"
)

func TestRedactSecrets_FieldNames(t *testing.T) {
	t.Parallel()
	// All keyword matches should be redacted.
	keywords := []string{"secret", "password", "api_key", "token", "private_key", "key_hash"}
	for _, kw := range keywords {
		state := map[string]any{kw: "sensitive-value-123"}
		got := redactSecrets("alert_rule", state)
		if got[kw] != "[REDACTED]" {
			t.Errorf("keyword %q: got %v, want [REDACTED]", kw, got[kw])
		}
	}
}

func TestRedactSecrets_CaseInsensitive(t *testing.T) {
	t.Parallel()
	state := map[string]any{
		"Signing_Secret": "abc123",
		"PASSWORD":       "hunter2",
	}
	got := redactSecrets("channel", state)
	if got["Signing_Secret"] != "[REDACTED]" {
		t.Errorf("Signing_Secret: got %v, want [REDACTED]", got["Signing_Secret"])
	}
	if got["PASSWORD"] != "[REDACTED]" {
		t.Errorf("PASSWORD: got %v, want [REDACTED]", got["PASSWORD"])
	}
}

func TestRedactSecrets_SubstringMatch(t *testing.T) {
	t.Parallel()
	state := map[string]any{
		"webhook_signing_secret": "secret-val",
		"auth_token_v2":          "tok-val",
	}
	got := redactSecrets("channel", state)
	if got["webhook_signing_secret"] != "[REDACTED]" {
		t.Errorf("webhook_signing_secret: got %v, want [REDACTED]", got["webhook_signing_secret"])
	}
	if got["auth_token_v2"] != "[REDACTED]" {
		t.Errorf("auth_token_v2: got %v, want [REDACTED]", got["auth_token_v2"])
	}
}

func TestRedactSecrets_ChannelCustomHeaders(t *testing.T) {
	t.Parallel()
	state := map[string]any{
		"custom_headers": map[string]any{
			"Authorization": "Bearer abc123",
			"X-Team":        "secops",
		},
	}
	got := redactSecrets("channel", state)
	headers, ok := got["custom_headers"].(map[string]any)
	if !ok {
		t.Fatalf("custom_headers: expected map[string]any, got %T", got["custom_headers"])
	}
	for name, value := range headers {
		if value != "[REDACTED]" {
			t.Errorf("%s: got %v, want [REDACTED]", name, value)
		}
	}
	if len(headers) != 2 {
		t.Errorf("header names must be kept: got %v", headers)
	}
}

func TestRedactChannelConfig_AllowsOnlyKnownFields(t *testing.T) {
	t.Parallel()
	got := RedactChannelConfig(map[string]any{ //nolint:gosec // G101: test fixture, not a real credential
		"url":        "https://user:pw@hooks.example.com/path?token=x",
		"URL":        "https://other.example.com/second",
		"recipients": []any{"ops@example.com"},
		"headers":    map[string]any{"Authorization": "Bearer abc123"},
		"auth":       "plain-value",
		"extra":      []any{map[string]any{"Authorization": "Bearer nested"}},
		"nested":     map[string]any{"url": "https://r.example.com/secret"},
	})

	if got["url"] != "https://hooks.example.com/***" {
		t.Errorf("url: got %v", got["url"])
	}
	if recipients, ok := got["recipients"].([]any); !ok || len(recipients) != 1 || recipients[0] != "ops@example.com" {
		t.Errorf("recipients must stay visible: got %v", got["recipients"])
	}
	headers, ok := got["headers"].(map[string]any)
	if !ok || headers["Authorization"] != RedactedValue {
		t.Errorf("headers: got %v", got["headers"])
	}
	for _, key := range []string{"URL", "auth", "extra", "nested"} {
		if got[key] != RedactedValue {
			t.Errorf("%s: got %v, want %s", key, got[key], RedactedValue)
		}
	}
}

func TestRedactChannelConfig_RecipientsMustBeAddressList(t *testing.T) {
	t.Parallel()
	for _, value := range []any{
		map[string]any{"Authorization": "Bearer abc123"},
		"Bearer abc123",
		[]any{"not-an-address"},
		[]any{map[string]any{"token": "abc"}},
	} {
		got := RedactChannelConfig(map[string]any{"recipients": value})
		if got["recipients"] != RedactedValue {
			t.Errorf("recipients %v: got %v, want %s", value, got["recipients"], RedactedValue)
		}
	}
}

func TestRedactChannelConfig_Format(t *testing.T) {
	t.Parallel()
	for _, value := range []string{"json", "slack", "teams"} {
		got := RedactChannelConfig(map[string]any{"format": value})
		if got["format"] != value {
			t.Errorf("format %q: got %v, want it shown unmasked", value, got["format"])
		}
	}
	for _, value := range []any{"discord", "Slack", "Teams", "Bearer abc123", float64(1), nil, map[string]any{"token": "abc"}} {
		got := RedactChannelConfig(map[string]any{"format": value})
		if got["format"] != RedactedValue {
			t.Errorf("format %v: got %v, want %s", value, got["format"], RedactedValue)
		}
	}
}

func TestRedactSecrets_ChannelFormatShown(t *testing.T) {
	t.Parallel()
	got := redactSecrets("channel", map[string]any{"format": "slack", "url": "https://hooks.slack.com/services/T/B/x"})
	if got["format"] != "slack" {
		t.Errorf("format: got %v, want slack", got["format"])
	}
	if got["url"] != "https://hooks.slack.com/***" {
		t.Errorf("url: got %v", got["url"])
	}
}

func TestRedactChannelConfig_NonStringURLMasked(t *testing.T) {
	t.Parallel()
	got := RedactChannelConfig(map[string]any{"url": map[string]any{"token": "abc"}})
	if got["url"] != RedactedValue {
		t.Errorf("url: got %v, want %s", got["url"], RedactedValue)
	}
}

func TestRedactSecrets_FollowsLists(t *testing.T) {
	t.Parallel()
	got := redactSecrets("alert_rule", map[string]any{
		"items": []any{map[string]any{"api_key": "abc", "name": "visible"}, "plain"},
	})
	items, ok := got["items"].([]any)
	if !ok || len(items) != 2 {
		t.Fatalf("items: got %v", got["items"])
	}
	first, ok := items[0].(map[string]any)
	if !ok || first["api_key"] != RedactedValue || first["name"] != "visible" {
		t.Errorf("list element: got %v", items[0])
	}
	if items[1] != "plain" {
		t.Errorf("plain element: got %v", items[1])
	}
}

func TestRedactSecrets_ChannelHeadersKey(t *testing.T) {
	t.Parallel()
	state := map[string]any{"headers": map[string]any{"Authorization": "Bearer abc123"}}
	got := redactSecrets("channel", state)
	headers, ok := got["headers"].(map[string]any)
	if !ok {
		t.Fatalf("headers: expected map[string]any, got %T", got["headers"])
	}
	if headers["Authorization"] != "[REDACTED]" {
		t.Errorf("Authorization: got %v, want [REDACTED]", headers["Authorization"])
	}
}

func TestRedactSecrets_ChannelCustomHeadersNotAMap(t *testing.T) {
	t.Parallel()
	got := redactSecrets("channel", map[string]any{"custom_headers": "Authorization: Bearer abc123"})
	if got["custom_headers"] != "[REDACTED]" {
		t.Errorf("custom_headers: got %v, want [REDACTED]", got["custom_headers"])
	}
}

func TestRedactSecrets_NestedJSON(t *testing.T) {
	t.Parallel()
	state := map[string]any{
		"config": map[string]any{
			"api_key": "nested-secret",
			"name":    "visible",
		},
	}
	got := redactSecrets("channel", state)
	nested, ok := got["config"].(map[string]any)
	if !ok {
		t.Fatalf("config: expected map[string]any, got %T", got["config"])
	}
	if nested["api_key"] != "[REDACTED]" {
		t.Errorf("nested api_key: got %v, want [REDACTED]", nested["api_key"])
	}
	if nested["name"] != "visible" {
		t.Errorf("nested name: got %v, want visible", nested["name"])
	}
}

func TestRedactSecrets_ChannelURL(t *testing.T) {
	t.Parallel()
	state := map[string]any{
		"url": "https://hooks.slack.com/services/T00/B00/xxxx",
	}
	got := redactSecrets("channel", state)
	if got["url"] != "https://hooks.slack.com/***" {
		t.Errorf("channel url: got %v, want https://hooks.slack.com/***", got["url"])
	}
}

func TestRedactSecrets_NonChannelURLUntouched(t *testing.T) {
	t.Parallel()
	// For non-channel entities, url field should NOT be redacted.
	state := map[string]any{
		"url": "https://example.com/path",
	}
	got := redactSecrets("alert_rule", state)
	if got["url"] != "https://example.com/path" {
		t.Errorf("non-channel url: got %v, want unchanged", got["url"])
	}
}

func TestRedactSecrets_PreservesNonSecret(t *testing.T) {
	t.Parallel()
	state := map[string]any{
		"name":        "My Rule",
		"description": "A rule",
		"enabled":     true,
		"count":       42,
	}
	got := redactSecrets("alert_rule", state)
	if got["name"] != "My Rule" {
		t.Errorf("name: got %v, want My Rule", got["name"])
	}
	if got["description"] != "A rule" {
		t.Errorf("description: got %v, want A rule", got["description"])
	}
	if got["enabled"] != true {
		t.Errorf("enabled: got %v, want true", got["enabled"])
	}
	if got["count"] != 42 {
		t.Errorf("count: got %v, want 42", got["count"])
	}
}

func TestRedactSecrets_NilState(t *testing.T) {
	t.Parallel()
	got := redactSecrets("channel", nil)
	if got != nil {
		t.Errorf("nil input: got %v, want nil", got)
	}
}

func TestRedactURL_InvalidURL(t *testing.T) {
	t.Parallel()
	// Invalid URL should return "[REDACTED]" rather than panicking.
	got := RedactURL("://not-a-url")
	if got != "[REDACTED]" {
		t.Errorf("invalid URL: got %q, want [REDACTED]", got)
	}
}

func TestRedactSecrets_EmptyMap(t *testing.T) {
	t.Parallel()
	got := redactSecrets("channel", map[string]any{})
	if got == nil {
		t.Error("empty input: got nil, want empty map")
	}
	if len(got) != 0 {
		t.Errorf("empty input: got %d entries, want 0", len(got))
	}
}
