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
	for _, tc := range []struct{ body, want string }{
		{`{"name":"a\u0000"}`, "body.name: name must not hold a NUL character"},
		{`{"name":"\u0000"}`, "body.name: name must not hold a NUL character"},
		{`{"scopes":["a","b\u0000"]}`, "body.scopes[1]: scopes[1] must not hold a NUL character"},
		{`{"items":[{"a":1},{"name":"x\u0000"}]}`, "body.items[1].name: name must not hold a NUL character"},
		{`{"config":{"custom_headers":{"7":"\u0000"}}}`, "body.config.custom_headers.7: 7 must not hold a NUL character"},
		{`{"config":{"custom_headers":{"X\u0000":"v"}}}`, "body.config.custom_headers: a member name must not hold a NUL character"},
		{`{"a\u0000":1}`, "body: a member name must not hold a NUL character"},
		{`{"list":[{"ok":"v"},{"k\u0000":"v"}]}`, "body.list[1]: a member name must not hold a NUL character"},
		{`["\u0000"]`, "body[0]: body[0] must not hold a NUL character"},
		{`"\u0000"`, "body: body must not hold a NUL character"},
		{`{"a":"x\u0000","b":"y\u0000"}`, "body.a: a must not hold a NUL character"},
		{`{"a":{"password":"\u0000"}}`, "body.a.password: password must not hold a NUL character"},
		{`{"password":"\u0000","token":"\u0000"}`, "body.token: token must not hold a NUL character"},
		{`{"a":1,"a":"\u0000"}`, "body.a: a must not hold a NUL character"},
		{`{"checked":{"deep":["\u0000"]},"checkedToo":"\u0000"}`, "body.checkedToo: checkedToo must not hold a NUL character"},

		{`{"name":"a\\u0000"}`, ""},
		{`{"password":"\u0000","current_password":"\u0000","new_password":"\u0000"}`, ""},
		{`{"checked":["\u0000",{"\u0000":1}]}`, ""},
		{`{"name":"\u0001 0"}`, ""},
		{`{"name":"a\u0000"`, ""},
		{`{"name":"a\u0000"} x`, ""},
		{``, ""},
	} {
		got := ""
		if p := nullCharacterProblem([]byte(tc.body), "checked"); p != nil {
			got = p.Location + ": " + p.Message
		}
		if got != tc.want {
			t.Errorf("%s: problem = %q, want %q", tc.body, got, tc.want)
		}
	}
}

// TestNullCharacterProblem_ReadsTheBodyOnce checks that the texts that are passed over cost the
// check no more the deeper in the body they are.
func TestNullCharacterProblem_ReadsTheBodyOnce(t *testing.T) { // not parallel: it counts allocated bytes
	const depth, texts = 5000, 20000
	body := []byte(`{"password":` + strings.Repeat("[", depth) + strings.Repeat(`"\u0000",`, texts) + `0` + strings.Repeat("]", depth) + `}`)
	result := testing.Benchmark(func(b *testing.B) {
		for b.Loop() {
			if problem := nullCharacterProblem(body); problem != nil {
				b.Fatalf("problem = %v, want none", problem)
			}
		}
	})
	if got, most := result.AllocedBytesPerOp(), int64(20*len(body)); got > most {
		t.Errorf("the check of a body of %d bytes allocates %d bytes, want at most %d", len(body), got, most)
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

// TestNullCharacterProblem_DeepLocation checks that saying where a text is costs a small multiple
// of the body, however deep the text is and however long the names above it are.
func TestNullCharacterProblem_DeepLocation(t *testing.T) { // not parallel: it counts allocated bytes
	name := strings.Repeat("n", 100)
	for shape, tc := range map[string]struct{ body, location string }{
		"arrays":  {strings.Repeat("[", 9000) + `"\u0000"` + strings.Repeat("]", 9000), "body" + strings.Repeat("[0]", 9000)},
		"objects": {strings.Repeat(`{"`+name+`":`, 9000) + `"\u0000"` + strings.Repeat("}", 9000), "body" + strings.Repeat("."+name, 9000)},
	} {
		result := testing.Benchmark(func(b *testing.B) {
			for b.Loop() {
				if problem := nullCharacterProblem([]byte(tc.body)); problem == nil || problem.Location != tc.location {
					b.Fatal("the text is not located")
				}
			}
		})
		if got, most := result.AllocedBytesPerOp(), int64(40*len(tc.body)); got > most {
			t.Errorf("%s: the check of a body of %d bytes allocates %d bytes, want at most %d", shape, len(tc.body), got, most)
		}
	}
}
