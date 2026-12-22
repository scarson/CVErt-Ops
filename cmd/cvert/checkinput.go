// ABOUTME: check's input: purl lines, or JSON items decoded strictly, so that nothing the server would refuse is
// ABOUTME: dropped or folded on the way; every fault is a usage error naming its JSON path and byte offset.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/scarson/cvert-ops/internal/apiclient/gen"
)

// checkUTF8 refuses input that is not valid UTF-8, naming the first invalid
// byte. Go's JSON decoder would replace such bytes inside a string, and the
// item would be checked under a name the input did not hold. UTF-16, which
// Windows PowerShell 5.1 writes with >, is named: it starts with a byte order
// mark of its own, or holds a NUL byte beside each ASCII character, which is
// valid UTF-8.
func checkUTF8(data []byte) error {
	if bytes.HasPrefix(data, []byte("\xff\xfe")) || bytes.HasPrefix(data, []byte("\xfe\xff")) || bytes.IndexByte(data, 0) >= 0 {
		return &usageError{msg: "the input is not UTF-8 text but UTF-16 or binary data: save it as UTF-8"}
	}
	for off := 0; off < len(data); {
		r, size := utf8.DecodeRune(data[off:])
		if r == utf8.RuneError && size == 1 {
			return &usageError{msg: fmt.Sprintf("the input is not valid UTF-8: byte offset %d", off)}
		}
		off += size
	}
	return nil
}

// withoutByteOrderMark returns data without one UTF-8 byte order mark at its
// start, which some editors and shells write.
func withoutByteOrderMark(data []byte) []byte {
	return bytes.TrimPrefix(data, []byte("\ufeff"))
}

// parsePurls reads one package URL per line. Blank lines and lines starting
// with # are skipped, and so is one byte order mark at the start; an input
// with no purl left is refused.
func parsePurls(data []byte) ([]gen.CheckItem, error) {
	data = withoutByteOrderMark(data)
	var items []gen.CheckItem
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64<<10), len(data)+1)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		items = append(items, gen.CheckItem{Purl: &line})
	}
	if err := sc.Err(); err != nil {
		return nil, &usageError{msg: "read the purl input: " + err.Error()}
	}
	if len(items) == 0 {
		return nil, &usageError{msg: "the input holds no purl: give one package URL per line"}
	}
	return items, nil
}

// itemMembers are the members of a check item, by their exact JSON names.
var itemMembers = map[string]func(*gen.CheckItem, *string){
	"purl":      func(it *gen.CheckItem, v *string) { it.Purl = v },
	"ecosystem": func(it *gen.CheckItem, v *string) { it.Ecosystem = v },
	"name":      func(it *gen.CheckItem, v *string) { it.Name = v },
	"version":   func(it *gen.CheckItem, v *string) { it.Version = v },
	"cpe":       func(it *gen.CheckItem, v *string) { it.Cpe = v },
	"id":        func(it *gen.CheckItem, v *string) { it.Id = v },
}

// jsonInput reads check items from JSON one token at a time, so that it can
// refuse what an ordinary decode would accept: a case variant of a member
// name, a repeated member, or a member the item shape does not have.
type jsonInput struct {
	data []byte
	dec  *json.Decoder
}

// parseJSONItems reads {"items": [...]} or a bare array of check items. A
// member given as null is absent, as the server treats it. Whether an item is
// a valid component is the server's to decide.
func parseJSONItems(data []byte) ([]gen.CheckItem, error) {
	in := &jsonInput{data: data, dec: json.NewDecoder(bytes.NewReader(data))}
	in.dec.UseNumber()
	at, tok, err := in.token()
	if err != nil {
		return nil, err
	}
	var items []gen.CheckItem
	switch tok {
	case json.Delim('['):
		items, err = in.items("$")
	case json.Delim('{'):
		items, err = in.envelope()
	default:
		return nil, in.fault(at, "the input must be a JSON array or an object holding an items array")
	}
	if err != nil {
		return nil, err
	}
	end := in.dec.InputOffset()
	if _, err := in.dec.Token(); !errors.Is(err, io.EOF) {
		return nil, in.fault(in.start(end), "the input has more after the one JSON value")
	}
	if len(items) == 0 {
		return nil, in.fault(0, "the input has no item")
	}
	return items, nil
}

// envelope reads the members of {"items": [...]}, the opening brace read.
func (in *jsonInput) envelope() ([]gen.CheckItem, error) {
	var items []gen.CheckItem
	seen := false
	for in.dec.More() {
		at, name, err := in.name()
		if err != nil {
			return nil, err
		}
		if name != "items" {
			return nil, in.fault(at, fmt.Sprintf("$: %q is not permitted: the object may hold only items (set the threshold with --epss-threshold)", name))
		}
		if seen {
			return nil, in.fault(at, `$: "items" is repeated`)
		}
		seen = true
		at, tok, err := in.token()
		if err != nil {
			return nil, err
		}
		switch tok {
		case json.Delim('['):
			if items, err = in.items("$.items"); err != nil {
				return nil, err
			}
		case nil:
			return nil, in.fault(at, "$.items is null")
		default:
			return nil, in.fault(at, "$.items is not an array")
		}
	}
	if _, _, err := in.token(); err != nil { // the closing brace
		return nil, err
	}
	if !seen {
		return nil, in.fault(0, "the object has no items member")
	}
	return items, nil
}

// items reads the elements of an item array, the opening bracket read.
func (in *jsonInput) items(path string) ([]gen.CheckItem, error) {
	items := []gen.CheckItem{}
	for i := 0; in.dec.More(); i++ {
		elem := fmt.Sprintf("%s[%d]", path, i)
		at, tok, err := in.token()
		if err != nil {
			return nil, err
		}
		if tok != json.Delim('{') {
			return nil, in.fault(at, elem+" is not an object")
		}
		item, err := in.item(elem)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	if _, _, err := in.token(); err != nil { // the closing bracket
		return nil, err
	}
	return items, nil
}

// item reads one item's members, the opening brace read.
func (in *jsonInput) item(path string) (gen.CheckItem, error) {
	var item gen.CheckItem
	seen := map[string]bool{}
	for in.dec.More() {
		at, name, err := in.name()
		if err != nil {
			return item, err
		}
		set, ok := itemMembers[name]
		if !ok {
			return item, in.fault(at, fmt.Sprintf("%s: %q is not a member of a check item (purl, ecosystem, name, version, cpe, id)", path, name))
		}
		if seen[name] {
			return item, in.fault(at, fmt.Sprintf("%s: %q is repeated", path, name))
		}
		seen[name] = true
		at, tok, err := in.token()
		if err != nil {
			return item, err
		}
		switch v := tok.(type) {
		case nil:
		case string:
			set(&item, &v)
		default:
			return item, in.fault(at, fmt.Sprintf("%s.%s must be a string", path, name))
		}
	}
	_, _, err := in.token() // the closing brace
	return item, err
}

// name reads an object member's name and returns its byte offset.
func (in *jsonInput) name() (int64, string, error) {
	at, tok, err := in.token()
	if err != nil {
		return 0, "", err
	}
	name, _ := tok.(string) // inside an object, the decoder gives names as strings
	return at, name, nil
}

// token reads the next token and returns the byte offset where it starts.
func (in *jsonInput) token() (int64, json.Token, error) {
	at := in.start(in.dec.InputOffset())
	tok, err := in.dec.Token()
	if err != nil {
		var syntax *json.SyntaxError
		if errors.As(err, &syntax) {
			return 0, nil, in.fault(syntax.Offset, "the input is not valid JSON: "+syntax.Error())
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return 0, nil, in.fault(int64(len(in.data)), "the input is not valid JSON: it ends early")
		}
		return 0, nil, in.fault(at, "the input is not valid JSON: "+err.Error())
	}
	return at, tok, nil
}

// start returns the offset of the next token at or after off: past
// whitespace and the separator the decoder has not yet consumed.
func (in *jsonInput) start(off int64) int64 {
	for off < int64(len(in.data)) && strings.IndexByte(" \t\r\n,:", in.data[off]) >= 0 {
		off++
	}
	return off
}

func (in *jsonInput) fault(at int64, msg string) error {
	return &usageError{msg: fmt.Sprintf("JSON input, at byte offset %d: %s", at, msg)}
}
