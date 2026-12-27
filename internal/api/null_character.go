// ABOUTME: Finds a NUL character in the text of a JSON request body, which PostgreSQL can store in no text or jsonb.
// ABOUTME: Every JSON body the API reads is checked here, so no handler checks its own fields.
package api

import (
	"bytes"
	"encoding/json/jsontext"
	"errors"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humachi"
)

// holdsNullCharacter is what is wrong with such a text, in the words of the rule language.
const holdsNullCharacter = "must not hold a NUL character"

// passwordMembers are the body members that a NUL character is allowed in: a password is only
// hashed or compared, so whatever characters it has count.
var passwordMembers = []string{"password", "current_password", "new_password"}

// nullCharacterProblem returns the error detail for the first text of the JSON body that holds a
// NUL character, a string at its own location and an object's member name at the object's, or
// nil. passwordMembers and the members named in except are passed over, at the top level of the
// body. A body that is not JSON is the decoder's to report.
func nullCharacterProblem(body []byte, except ...string) *huma.ErrorDetail {
	if !bytes.Contains(body, []byte(`\u0000`)) { // the one way to write the character in JSON
		return nil
	}
	dec := jsontext.NewDecoder(bytes.NewReader(body), jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true))
	var found *huma.ErrorDetail
	var member string // the member of the body that the token read last is in
	for {
		token, err := dec.ReadToken()
		switch {
		case errors.Is(err, io.EOF):
			return found
		case err != nil:
			return nil
		case found != nil || token.Kind() != '"':
			continue
		}
		text := token.String()
		if dec.StackDepth() == 1 {
			if kind, length := dec.StackIndex(1); kind == '{' && length%2 == 1 {
				member = text
			}
		}
		if strings.IndexByte(text, 0) < 0 || slices.Contains(passwordMembers, member) || slices.Contains(except, member) {
			continue
		}
		location, last, isName := textLocation(dec)
		message := last + " " + holdsNullCharacter
		if isName {
			message = "a member name " + holdsNullCharacter
		}
		found = &huma.ErrorDetail{Message: message, Location: location}
	}
}

// textLocation returns where the string that dec has just read is in a request body, as in
// body.items[1].name, and the last part of it, as in name. For an object's member name, which
// isName reports, it is where the object is. It appends each part once, since a body can nest
// 10,000 levels.
func textLocation(dec *jsontext.Decoder) (location, last string, isName bool) {
	var b strings.Builder
	b.WriteString("body")
	lastStart := 0
	depth := dec.StackDepth()
	level := 0
	for token := range dec.StackPointer().Tokens() {
		level++
		kind, length := dec.StackIndex(level)
		if level == depth && kind == '{' && length%2 == 1 { // a name without its value
			isName = true
			break
		}
		if kind == '[' {
			b.WriteString("[" + token + "]")
		} else {
			b.WriteByte('.')
			lastStart = b.Len()
			b.WriteString(token)
		}
	}
	return b.String(), b.String()[lastStart:], isName
}

// refuseNullCharacter is huma middleware that answers 422 when the request's JSON body holds a
// NUL character, as decodeJSON does for the chi handlers. It reads the body under the
// operation's read timeout, and huma then reads the same bytes, or the same error, again.
func refuseNullCharacter(api huma.API) func(huma.Context, func(huma.Context)) {
	return func(ctx huma.Context, next func(huma.Context)) {
		op := ctx.Operation()
		if op.RequestBody == nil {
			next(ctx)
			return
		}
		if op.BodyReadTimeout > 0 {
			_ = ctx.SetReadDeadline(time.Now().Add(op.BodyReadTimeout)) // huma does the same, and ignores the error too
		}
		r, _ := humachi.Unwrap(ctx)
		body, err := io.ReadAll(r.Body)
		if problem := nullCharacterProblem(body); err == nil && problem != nil {
			_ = huma.WriteErr(api, ctx, 422, "validation failed", problem)
			return
		}
		r.Body = bufferedBody{Reader: io.MultiReader(bytes.NewReader(body), errorReader{err}), Closer: r.Body}
		next(ctx)
	}
}

// bufferedBody is a request body whose bytes have been read already.
type bufferedBody struct {
	io.Reader
	io.Closer
}

// errorReader is a reader that ends with err, or with io.EOF when it is nil.
type errorReader struct{ err error }

func (r errorReader) Read([]byte) (int, error) {
	if r.err == nil {
		return 0, io.EOF
	}
	return 0, r.err
}
