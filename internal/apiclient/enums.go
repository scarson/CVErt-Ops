// ABOUTME: Finds enum values the client does not know in a decoded response, using the generated types' Valid methods.
// ABOUTME: Each value is kept as received and listed with its JSON path; it is never mapped to a known value.
package apiclient

import (
	"reflect"
	"strconv"
	"strings"
)

// enumValue is a generated enum type: a string type with a Valid method that
// knows its value list, the one openapi.json declares.
type enumValue interface{ Valid() bool }

var enumValueType = reflect.TypeFor[enumValue]()

// unknownEnums lists every enum value in v that its generated type does not
// know, at its JSON path below root (root "" for the body itself). Untyped
// members (any), maps and byte arrays hold no generated enum and are skipped.
func unknownEnums(v any, root string) []UnsupportedValue {
	var out []UnsupportedValue
	walkEnums(reflect.ValueOf(v), root, &out)
	return out
}

func walkEnums(v reflect.Value, path string, out *[]UnsupportedValue) {
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() {
			walkEnums(v.Elem(), path, out)
		}
	case reflect.String:
		if v.Type().Implements(enumValueType) && !v.Interface().(enumValue).Valid() {
			*out = append(*out, UnsupportedValue{Path: path, Value: v.String()})
		}
	case reflect.Struct:
		t := v.Type()
		for i := range t.NumField() {
			f := t.Field(i)
			if !f.IsExported() || f.Anonymous {
				continue
			}
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if name == "-" {
				continue
			}
			if name == "" {
				name = f.Name
			}
			walkEnums(v.Field(i), joinPath(path, name), out)
		}
	case reflect.Slice, reflect.Array:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return
		}
		for i := range v.Len() {
			walkEnums(v.Index(i), path+"["+strconv.Itoa(i)+"]", out)
		}
	}
}
