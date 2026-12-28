// ABOUTME: Words a json/v2 decode error for the person who sent the JSON: what the value must be, and what it is.
// ABOUTME: The library's own text names Go types and picks one of two wordings at random in each process.
package jsontype

import (
	"encoding"
	jsonv2 "encoding/json/v2"
	"errors"
	"reflect"
)

// Mismatch says what the JSON value of err must be, such as "must be a string, not a
// number". It does not name the value, which err.JSONPointer locates.
func Mismatch(err *jsonv2.SemanticError) string {
	// A type that decodes itself reports the error of its own decode inside.
	if inner, ok := errors.AsType[*jsonv2.SemanticError](err.Err); ok {
		return Mismatch(inner)
	}
	sent := KindName(byte(err.JSONKind))
	want := targetName(err.GoType)
	switch {
	case want == "" || sent == "":
		return "is not a valid value"
	case want == wholeNumber && sent == number, want == number && sent == number:
		return "must be " + want + " in the allowed range"
	case want == sent:
		return "is not a valid value"
	}
	return "must be " + want + ", not " + sent
}

const (
	number      = "a number"
	wholeNumber = "a whole number"
)

// KindName names a JSON value by the first byte of its kind, such as "a number", or returns
// "" for none.
func KindName(kind byte) string {
	switch kind {
	case 'n':
		return "null"
	case 't', 'f':
		return "true or false"
	case '"':
		return "a string"
	case '0':
		return number
	case '{':
		return "an object"
	case '[':
		return "an array"
	}
	return ""
}

var textUnmarshaler = reflect.TypeFor[encoding.TextUnmarshaler]()

// targetName names the JSON value that decodes into t, or returns "" when t does not tell.
func targetName(t reflect.Type) string {
	if t == nil {
		return ""
	}
	if t.Implements(textUnmarshaler) || reflect.PointerTo(t).Implements(textUnmarshaler) {
		return "a string"
	}
	switch t.Kind() {
	case reflect.Pointer:
		return targetName(t.Elem())
	case reflect.String:
		return "a string"
	case reflect.Bool:
		return "true or false"
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return wholeNumber
	case reflect.Float32, reflect.Float64:
		return number
	case reflect.Slice, reflect.Array:
		return "an array"
	case reflect.Struct, reflect.Map:
		return "an object"
	default:
		return ""
	}
}
