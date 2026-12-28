// ABOUTME: Parses a JSON alert DSL payload into a Rule IR.
// ABOUTME: Only structural validation is performed here; semantic checks are in validator.go.
package dsl

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"

	"github.com/scarson/cvert-ops/internal/jsontype"
)

// UnknownKeyError reports a key that the DSL does not define, in the rule object
// or in one of its conditions.
type UnknownKeyError struct {
	Index int    // index of the condition holding the key; -1 for a key of the rule object
	Key   string // the key as the payload spells it
}

func (e *UnknownKeyError) Error() string {
	if e.Index < 0 {
		return fmt.Sprintf("dsl: unknown key %q", e.Key)
	}
	return fmt.Sprintf("dsl: unknown key %q in conditions[%d]", e.Key, e.Index)
}

func (e *UnknownKeyError) problem() string {
	if e.Index < 0 {
		return echoValue(e.Key) + ` is not part of a query, which has only "logic" and "conditions"`
	}
	return echoValue(e.Key) + ` is not part of a condition, which has only "field", "operator" and "value"`
}

// ConditionDecodeError reports a condition whose JSON does not decode into the
// DSL's types: a condition that is not an object, or a member of the wrong JSON
// type (a number where operator takes a string).
type ConditionDecodeError struct {
	Index int                   // index of the condition
	Key   string                // the condition member the decoder names; "" for the condition as a whole
	Err   *jsonv2.SemanticError // the decoder's error
}

func (e *ConditionDecodeError) Error() string {
	member := ""
	if e.Key != "" {
		member = "." + e.Key
	}
	return fmt.Sprintf("dsl: conditions[%d]%s %s", e.Index, member, jsontype.Mismatch(e.Err))
}

func (e *ConditionDecodeError) Unwrap() error { return e.Err }

func (e *ConditionDecodeError) problem() string {
	if e.Key == "" {
		return "a condition " + jsontype.Mismatch(e.Err)
	}
	return e.Key + " " + jsontype.Mismatch(e.Err)
}

// QueryMemberError reports a fault outside the conditions: in logic, in the
// conditions as a whole, or in the query that should hold both.
type QueryMemberError struct {
	Key     string // "logic" or "conditions"; "" for the query as a whole
	Problem string // what is wrong, to follow the name of the member
	Err     error  // the decoder's error; nil when the JSON decoded
}

func (e *QueryMemberError) Error() string { return "dsl: " + e.problem() }

func (e *QueryMemberError) Unwrap() error { return e.Err }

func (e *QueryMemberError) problem() string {
	if e.Key == "" {
		return "the query " + e.Problem
	}
	return e.Key + " " + e.Problem
}

// LocateParseError converts an error of Parse, ParseRule or ParseConditions into
// a blocking validation error, worded for the author of the query. Field is the
// key at fault: of the condition at Index or, when Index is -1, of the query. It
// is empty for a condition, or a query, as a whole.
func LocateParseError(err error) ValidationError {
	located := ValidationError{Index: -1, Message: "the query is not valid", Severity: "error"}
	if unknown, ok := errors.AsType[*UnknownKeyError](err); ok {
		located.Index, located.Field, located.Message = unknown.Index, unknown.Key, unknown.problem()
	} else if decodeErr, ok := errors.AsType[*ConditionDecodeError](err); ok {
		located.Index, located.Field, located.Message = decodeErr.Index, decodeErr.Key, decodeErr.problem()
	} else if member, ok := errors.AsType[*QueryMemberError](err); ok {
		located.Field, located.Message = member.Key, member.problem()
	}
	return located
}

// Parse unmarshals a JSON DSL payload into a Rule. It checks only structural validity:
// the rule and each condition hold only the keys the DSL defines (an
// *UnknownKeyError otherwise, matched case-sensitively), each condition is an
// object that decodes into the DSL's types (a *ConditionDecodeError otherwise),
// logic is "and" or "or", and conditions holds at least one (a *QueryMemberError
// otherwise). A condition's value is kept as raw JSON. Call Validate for semantic
// checks (field names, operators, value types), which also refuses a condition
// without a field, an operator or a value.
func Parse(data []byte) (Rule, error) {
	// Pointer elements tell a null element, which v2 decodes into a struct as
	// its zero value, apart from an object.
	var r struct {
		Logic      string       `json:"logic"`
		Conditions []*Condition `json:"conditions"`
	}
	if err := jsonv2.Unmarshal(data, &r, decodeOptions); err != nil {
		return Rule{}, decodeError(err, "conditions")
	}
	if err := checkLogic(r.Logic); err != nil {
		return Rule{}, err
	}
	conditions, err := checkConditions(r.Conditions)
	if err != nil {
		return Rule{}, err
	}
	return Rule{Logic: Logic(r.Logic), Conditions: conditions}, nil
}

// ParseRule is Parse for a rule whose logic and conditions come apart. It
// checks logic first. No conditions JSON at all is a rule without conditions.
func ParseRule(logic string, conditions []byte) (Rule, error) {
	if err := checkLogic(logic); err != nil {
		return Rule{}, err
	}
	if len(conditions) == 0 {
		conditions = []byte("null")
	}
	parsed, err := ParseConditions(conditions)
	if err != nil {
		return Rule{}, err
	}
	return Rule{Logic: Logic(logic), Conditions: parsed}, nil
}

// ParseConditions decodes a stored conditions array with the rules Parse
// uses. Logic is stored in its own column, which a CHECK constraint limits to
// "and" and "or". Like Parse, it checks no field names, operators or values;
// Compile checks those for a stored rule.
func ParseConditions(data []byte) ([]Condition, error) {
	var elems []*Condition
	if err := jsonv2.Unmarshal(data, &elems, decodeOptions); err != nil {
		return nil, decodeError(err)
	}
	return checkConditions(elems)
}

func checkLogic(logic string) error {
	const allowed = `must be "and" or "or"`
	switch Logic(logic) {
	case LogicAnd, LogicOr:
		return nil
	case "":
		return &QueryMemberError{Key: "logic", Problem: "is missing; it " + allowed}
	}
	return &QueryMemberError{Key: "logic", Problem: allowed + ", not " + echoValue(logic)}
}

// checkConditions returns the conditions of a decoded array. A nil array is one
// that was null or absent, and a nil element one that was null.
func checkConditions(elems []*Condition) ([]Condition, error) {
	if elems == nil {
		return nil, &QueryMemberError{Key: "conditions", Problem: "are missing"}
	}
	if len(elems) == 0 {
		return nil, &QueryMemberError{Key: "conditions", Problem: "must list at least one condition"}
	}
	conditions := make([]Condition, len(elems))
	for i, c := range elems {
		if c == nil {
			return nil, &ConditionDecodeError{Index: i, Err: &jsonv2.SemanticError{JSONKind: 'n', GoType: reflect.TypeFor[Condition]()}}
		}
		conditions[i] = *c
	}
	return conditions, nil
}

// decodeOptions are the options every DSL decode uses: encoding/json/v2's
// defaults plus refusal of keys the DSL does not define.
var decodeOptions = jsonv2.RejectUnknownMembers(true)

// decodeError converts an error from a decode with decodeOptions: an unknown
// key becomes an *UnknownKeyError located under conditionsPath (see
// unknownKeyError); any other semantic error inside a condition becomes a
// *ConditionDecodeError; and any other becomes a *QueryMemberError, which for
// JSON that is not sound is about the query as a whole.
func decodeError(err error, conditionsPath ...string) error {
	semErr, ok := errors.AsType[*jsonv2.SemanticError](err)
	if ok && errors.Is(semErr.Err, jsonv2.ErrUnknownName) {
		return unknownKeyError(semErr.JSONPointer, conditionsPath)
	}
	if ok {
		if index, key, inCondition := conditionMember(semErr.JSONPointer, conditionsPath); inCondition {
			return &ConditionDecodeError{Index: index, Key: key, Err: semErr}
		}
		key := semErr.JSONPointer.LastToken()
		if key == "" && len(conditionsPath) == 0 {
			key = "conditions"
		}
		return &QueryMemberError{Key: key, Problem: jsontype.Mismatch(semErr), Err: semErr}
	}
	return &QueryMemberError{Problem: "is not valid JSON", Err: err}
}

// conditionMember locates ptr within the conditions array, whose pointer tokens
// are conditionsPath: at a condition (<conditionsPath>/<index>), it returns the
// index and an empty key; at a member of one (<conditionsPath>/<index>/key), the
// index and the key. Condition values are raw JSON, so no pointer goes deeper.
// inCondition is false for any other pointer.
func conditionMember(ptr jsontext.Pointer, conditionsPath []string) (index int, key string, inCondition bool) {
	tokens := slices.Collect(ptr.Tokens())
	if len(tokens) < len(conditionsPath)+1 || len(tokens) > len(conditionsPath)+2 ||
		!slices.Equal(tokens[:len(conditionsPath)], conditionsPath) {
		return 0, "", false
	}
	index, err := strconv.Atoi(tokens[len(conditionsPath)])
	if err != nil || index < 0 {
		return 0, "", false
	}
	if len(tokens) == len(conditionsPath)+2 {
		key = tokens[len(conditionsPath)+1]
	}
	return index, key, true
}

// unknownKeyError locates the unknown key at ptr. conditionsPath holds the
// pointer tokens of the conditions array: ["conditions"] in a rule object, none
// for a bare conditions array. Because condition values are raw JSON, an
// unknown key is either a member of a condition (<conditionsPath>/<index>/key)
// or, in a rule object, a member of the rule (/key).
func unknownKeyError(ptr jsontext.Pointer, conditionsPath []string) *UnknownKeyError {
	parents := slices.Collect(ptr.Parent().Tokens())
	if len(parents) == len(conditionsPath)+1 && slices.Equal(parents[:len(conditionsPath)], conditionsPath) {
		if i, err := strconv.Atoi(parents[len(conditionsPath)]); err == nil {
			return &UnknownKeyError{Index: i, Key: ptr.LastToken()}
		}
	}
	return &UnknownKeyError{Index: -1, Key: ptr.LastToken()}
}
