// ABOUTME: One streaming pass over a success body before it is decoded: refuses member names a decoder cannot tell
// ABOUTME: apart, requires the members a zero value would misreport, and bounds the length of an item array.
package apiclient

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// objectRule lists an object's members as its openapi.json schema (named by
// schema) declares them: those it must have, which of those may be null, and
// the optional ones. A member whose name differs only in case from a declared
// one is refused, since a decoder would take it for the declared member.
type objectRule struct {
	schema   string
	required []string
	nullable []string
	optional []string
}

// declared returns the declared member a name folds to, if any.
func (r objectRule) declared(name string) (string, bool) {
	key := foldName(name)
	for _, list := range [][]string{r.required, r.optional} {
		for _, d := range list {
			if foldName(d) == key {
				return d, true
			}
		}
	}
	return "", false
}

// shapeCheck walks a JSON document once, token by token, without building it.
// encoding/json matches member names to struct fields without regard to case,
// so a document with two members whose names differ only in case would decode
// to values this pass never saw; such a document is refused, as is one with a
// repeated member. Rules are keyed by path pattern, as "results[].counts".
type shapeCheck struct {
	rules map[string]objectRule
	// itemArray is the pattern of an array whose entries answer items, such as
	// "results"; maxItems bounds its length, which items reports. A missing or
	// null member inside one entry is that entry's fault, kept in itemFaults by
	// position, except itemKey (the entry's index), whose absence leaves the
	// entry unattributable and so fails the whole body.
	itemArray  string
	itemKey    string
	maxItems   int
	items      int
	itemFaults map[int]error

	// item is the position of the item array entry being read, or -1.
	item int

	dec *json.Decoder
}

// walk checks raw. It stops at the first fault.
func (s *shapeCheck) walk(raw []byte) error {
	s.dec = json.NewDecoder(bytes.NewReader(raw))
	s.dec.UseNumber()
	s.item = -1
	s.itemFaults = map[int]error{}
	if _, err := s.value("", ""); err != nil {
		return err
	}
	if _, err := s.dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("the body has data after its JSON value")
	}
	return nil
}

// value reads one value and reports whether it was null.
func (s *shapeCheck) value(pattern, path string) (bool, error) {
	tok, err := s.dec.Token()
	if err != nil {
		return false, err
	}
	switch tok {
	case nil:
		return true, nil
	case json.Delim('{'):
		return false, s.object(pattern, path)
	case json.Delim('['):
		return false, s.array(pattern, path)
	default:
		return false, nil
	}
}

func (s *shapeCheck) object(pattern, path string) error {
	rule, ruled := s.rules[pattern]
	members := map[string]bool{}
	folded := map[string]string{}
	for s.dec.More() {
		tok, err := s.dec.Token()
		if err != nil {
			return err
		}
		name, ok := tok.(string)
		if !ok {
			return fmt.Errorf("%s has a member name that is not a string", pathText(path))
		}
		key := foldName(name)
		if prev, dup := folded[key]; dup {
			return fmt.Errorf("%s has members %q and %q, which a decoder cannot tell apart", pathText(path), prev, name)
		}
		folded[key] = name
		if ruled {
			if d, ok := rule.declared(name); ok && d != name {
				return fmt.Errorf("%s has member %q, which differs only in case from %q", pathText(path), name, d)
			}
		}
		isNull, err := s.value(joinPath(pattern, name), joinPath(path, name))
		if err != nil {
			return err
		}
		members[name] = isNull
	}
	if _, err := s.dec.Token(); err != nil {
		return err
	}
	if !ruled {
		return nil
	}
	for _, name := range rule.required {
		isNull, present := members[name]
		var fault error
		switch {
		case !present:
			fault = fmt.Errorf("%s is missing", joinPath(path, name))
		case isNull && !contains(rule.nullable, name):
			fault = fmt.Errorf("%s is null", joinPath(path, name))
		default:
			continue
		}
		if s.item < 0 || (pattern == s.itemArray+"[]" && name == s.itemKey) {
			return fault
		}
		if _, seen := s.itemFaults[s.item]; !seen {
			s.itemFaults[s.item] = fault
		}
	}
	return nil
}

func (s *shapeCheck) array(pattern, path string) error {
	isItems := s.itemArray != "" && pattern == s.itemArray
	n := 0
	for s.dec.More() {
		if isItems && n >= s.maxItems {
			return fmt.Errorf("%s has more than %d entries", pathText(path), s.maxItems)
		}
		if isItems {
			s.item = n
		}
		if _, err := s.value(pattern+"[]", path+"["+strconv.Itoa(n)+"]"); err != nil {
			return err
		}
		if isItems {
			s.item = -1
		}
		n++
	}
	if _, err := s.dec.Token(); err != nil {
		return err
	}
	if isItems {
		s.items = n
	}
	return nil
}

// foldName maps a member name to the form encoding/json compares names in:
// names equal under Unicode simple case folding map to the same string.
func foldName(name string) string { return strings.ToLower(strings.ToUpper(name)) }

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func joinPath(path, name string) string {
	if path == "" {
		return name
	}
	return path + "." + name
}

func pathText(path string) string {
	if path == "" {
		return "the body"
	}
	return path
}
