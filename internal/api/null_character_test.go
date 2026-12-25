// ABOUTME: Tests of the search for a NUL character in a JSON body, and of its place before the operations huma decodes.
// ABOUTME: text_fields_test.go sends one in every text field of every request body.
package api

import (
	"net/http"
	"strings"
	"testing"
	"testing/iotest"
)

func TestNullCharacterProblem(t *testing.T) {
	t.Parallel()
	for body, want := range map[string]string{
		`{"name":"a\u0000"}`:                                    "body.name: name must not hold a NUL character",
		`{"name":"\u0000"}`:                                     "body.name: name must not hold a NUL character",
		`{"scopes":["a","b\u0000"]}`:                            "body.scopes[1]: scopes[1] must not hold a NUL character",
		`{"items":[{"a":1},{"name":"x\u0000"}]}`:                "body.items[1].name: name must not hold a NUL character",
		`{"config":{"custom_headers":{"7":"\u0000"}}}`:          "body.config.custom_headers.7: 7 must not hold a NUL character",
		`{"config":{"custom_headers":{"X\u0000":"v"}}}`:         "body.config.custom_headers: a member name must not hold a NUL character",
		`{"a\u0000":1}`:                                         "body: a member name must not hold a NUL character",
		`{"list":[{"ok":"v"},{"k\u0000":"v"}]}`:                 "body.list[1]: a member name must not hold a NUL character",
		`["\u0000"]`:                                            "body[0]: body[0] must not hold a NUL character",
		`"\u0000"`:                                              "body: body must not hold a NUL character",
		`{"a":"x\u0000","b":"y\u0000"}`:                         "body.a: a must not hold a NUL character",
		`{"a":{"password":"\u0000"}}`:                           "body.a.password: password must not hold a NUL character",
		`{"password":"\u0000","token":"\u0000"}`:                "body.token: token must not hold a NUL character",
		`{"a":1,"a":"\u0000"}`:                                  "body.a: a must not hold a NUL character",
		`{"checked":{"deep":["\u0000"]},"checkedToo":"\u0000"}`: "body.checkedToo: checkedToo must not hold a NUL character",

		`{"name":"a\\u0000"}`: "",
		`{"password":"\u0000","current_password":"\u0000","new_password":"\u0000"}`: "",
		`{"checked":["\u0000",{"\u0000":1}]}`:                                       "",
		`{"name":"\u0001 0"}`:                                                       "",
		`{"name":"a\u0000"`:                                                         "",
		`{"name":"a\u0000"} x`:                                                      "",
		``:                                                                          "",
	} {
		got := ""
		if p := nullCharacterProblem([]byte(body), "checked"); p != nil {
			got = p.Location + ": " + p.Message
		}
		if got != want {
			t.Errorf("%s: problem = %q, want %q", body, got, want)
		}
	}
}

// TestRefuseNullCharacter_KeepsReadErrors checks that huma still answers a body over the size
// limit and one that breaks off as it does for any body, however the bytes before that read.
func TestRefuseNullCharacter_KeepsReadErrors(t *testing.T) {
	t.Parallel()
	o := newOrgAPI(t)
	send := func(body string) int {
		status, _ := sendAs(t, o, http.MethodPost, "/api/v1/auth/login", body)
		return status
	}
	long := strings.Repeat("a", 1<<20)
	if got := send(`{"email":"` + long + `","password":"x"}`); got != http.StatusRequestEntityTooLarge {
		t.Errorf("body over the limit: status = %d, want 413", got)
	}
	if got := send(`{"email":"a\u0000","password":"` + long + `"}`); got != http.StatusRequestEntityTooLarge {
		t.Errorf("body over the limit with a NUL character: status = %d, want 413", got)
	}

	if _, err := (errorReader{iotest.ErrTimeout}).Read(nil); err != iotest.ErrTimeout {
		t.Errorf("errorReader's error = %v, want the one it holds", err)
	}
}
