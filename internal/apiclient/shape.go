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

	// arrayLimits bound other arrays by pattern, such as
	// "results[].advisories". An array longer than its bound fails the whole
	// body as soon as the entry past the bound begins, before it is read.
	arrayLimits map[string]int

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
	isNull, err := s.value("", "")
	if err != nil {
		return err
	}
	if _, ruled := s.rules[""]; ruled && isNull {
		return errors.New("the body is null, not an object")
	}
	if _, err := s.dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("the body has data after its JSON value")
	}
	return nil
}

// value reads one value and reports whether it was null. A value at a
// pattern with a rule must be an object or null; whether null is allowed is
// for the caller to judge (the parent object's rule, or array or root).
func (s *shapeCheck) value(pattern, path string) (bool, error) {
	tok, err := s.dec.Token()
	if err != nil {
		return false, err
	}
	_, ruled := s.rules[pattern]
	switch tok {
	case nil:
		return true, nil
	case json.Delim('{'):
		return false, s.object(pattern, path)
	case json.Delim('['):
		if err := s.array(pattern, path); err != nil {
			return false, err
		}
	}
	if ruled {
		return false, s.fault(false, fmt.Errorf("%s is not an object", pathText(path)))
	}
	return false, nil
}

// fault records err as the current item's fault, or returns it to fail the
// whole body when no item is being read or the fault is the item's index.
func (s *shapeCheck) fault(isItemKey bool, err error) error {
	if s.item < 0 || isItemKey {
		return err
	}
	if _, seen := s.itemFaults[s.item]; !seen {
		s.itemFaults[s.item] = err
	}
	return nil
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
		if err := s.fault(pattern == s.itemArray+"[]" && name == s.itemKey, fault); err != nil {
			return err
		}
	}
	return nil
}

func (s *shapeCheck) array(pattern, path string) error {
	isItems := s.itemArray != "" && pattern == s.itemArray
	limit, limited := s.arrayLimits[pattern]
	if isItems {
		limit, limited = s.maxItems, true
	}
	n := 0
	for s.dec.More() {
		if limited && n >= limit {
			return fmt.Errorf("%s has more than %d entries", pathText(path), limit)
		}
		if isItems {
			s.item = n
		}
		elem, elemPath := pattern+"[]", path+"["+strconv.Itoa(n)+"]"
		isNull, err := s.value(elem, elemPath)
		if err != nil {
			return err
		}
		// An entry of an array of objects is never null: a null would decode
		// to a zero value that reads as an answer.
		if _, ruled := s.rules[elem]; ruled && isNull {
			// A null item array entry has no index, so it fails the body.
			if err := s.fault(isItems, fmt.Errorf("%s is null, not an object", elemPath)); err != nil {
				return err
			}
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
