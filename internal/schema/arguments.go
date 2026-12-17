package schema

import (
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/invopop/jsonschema"
)

// ErrInvalidArguments is a structural rejection that carries no caller text.
var ErrInvalidArguments = errors.New("invalid arguments")

// ValidateArguments checks a JSON object against the subset of JSON Schema used
// by the MCP tool contracts. The caller retains the original bytes for dispatch
// and auditing.
func ValidateArguments(raw string, s *jsonschema.Schema) error {
	// jsontext rejects duplicate names at every depth, including escaped aliases.
	// Check raw UTF-8 separately so escaped surrogates retain encoding/json's
	// replacement semantics. UseNumber preserves the exact integer spelling.
	if !utf8.ValidString(raw) || !jsontext.Value(raw).IsValid(jsontext.AllowInvalidUTF8(true)) {
		return ErrInvalidArguments
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	var obj map[string]any
	if dec.Decode(&obj) != nil || obj == nil || !supportedSchema(s) || !matchesArgument(obj, s) {
		return ErrInvalidArguments
	}

	return nil
}

// supportedSchema checks the entire host-supplied schema, including optional
// properties and unselected branches. Never silently publish an assertion the
// argument validator cannot enforce. Tool schemas are acyclic and inline.
func supportedSchema(s *jsonschema.Schema) bool {
	if s == nil || s == jsonschema.TrueSchema || s == jsonschema.FalseSchema {
		return true
	}
	if !supportedKeywords(*s) {
		return false
	}
	if s.Properties != nil {
		for child := range s.Properties.ValuesFromOldest() {
			if !supportedSchema(child) {
				return false
			}
		}
	}
	for _, group := range [][]*jsonschema.Schema{
		s.AllOf, s.AnyOf, {s.If, s.Then, s.Else, s.AdditionalProperties, s.Items},
	} {
		for _, child := range group {
			if !supportedSchema(child) {
				return false
			}
		}
	}

	return true
}

// Clear only the recognized fields on a shallow copy. This also rejects a
// newly added keyword after a jsonschema upgrade, without serializing schemas
// or modifying the shared tool descriptor.
func supportedKeywords(s jsonschema.Schema) bool {
	switch s.Type {
	case "object":
		s.Properties, s.Required, s.AdditionalProperties = nil, nil, nil
	case "array":
		s.Items = nil
	case "string":
		s.MinLength, s.MaxLength, s.Pattern = nil, nil, ""
	case "", "integer", "boolean", "null":
	default:
		return false
	}

	s.Version, s.Description, s.Title, s.Type = "", "", "", ""
	s.AllOf, s.AnyOf, s.If, s.Then, s.Else = nil, nil, nil, nil, nil
	s.Const, s.Enum = nil, nil
	if len(s.Definitions) == 0 {
		s.Definitions = nil
	}

	return reflect.ValueOf(s).IsZero()
}

func matchesArgument(value any, s *jsonschema.Schema) bool {
	if s == nil || s == jsonschema.TrueSchema {
		return true
	}
	if s == jsonschema.FalseSchema || !matchesType(value, s) || !matchesValues(value, s) {
		return false
	}
	for _, child := range s.AllOf {
		if !matchesArgument(value, child) {
			return false
		}
	}
	if len(s.AnyOf) != 0 && !slices.ContainsFunc(s.AnyOf, func(child *jsonschema.Schema) bool {
		return matchesArgument(value, child)
	}) {
		return false
	}
	if s.If != nil {
		if matchesArgument(value, s.If) {
			return matchesArgument(value, s.Then)
		}

		return matchesArgument(value, s.Else)
	}

	return true
}

func matchesType(value any, s *jsonschema.Schema) bool {
	switch s.Type {
	case "":
		return true
	case "object":
		obj, ok := value.(map[string]any)
		return ok && matchesProperties(obj, s)
	case "array":
		items, ok := value.([]any)
		return ok && !slices.ContainsFunc(items, func(item any) bool { return !matchesArgument(item, s.Items) })
	case "string":
		text, ok := value.(string)
		return ok && matchesString(text, s)
	case "integer":
		num, ok := value.(json.Number)
		return ok && matchesInteger(num)
	case "boolean":
		_, ok := value.(bool)
		return ok
	default:
		return s.Type == "null" && value == nil
	}
}

func matchesProperties(obj map[string]any, s *jsonschema.Schema) bool {
	for _, name := range s.Required {
		if _, present := obj[name]; !present {
			return false
		}
	}
	for name, item := range obj {
		child := s.AdditionalProperties
		if s.Properties != nil {
			if property, exists := s.Properties.Get(name); exists {
				child = property
			}
		}
		if !matchesArgument(item, child) {
			return false
		}
	}

	return true
}

func matchesString(text string, s *jsonschema.Schema) bool {
	size := uint64(utf8.RuneCountInString(text)) //nolint:gosec // A rune count is nonnegative.
	if s.MinLength != nil && size < *s.MinLength || s.MaxLength != nil && size > *s.MaxLength {
		return false
	}
	if s.Pattern != "" {
		match, _ := regexp.MatchString(s.Pattern, text)
		return match
	}

	return true
}

// ArgumentInteger decodes a JSON Schema integer, including integral decimal
// and exponent spellings. Values outside Go's int range saturate so callers
// can apply their existing timeout and response-size bounds.
type ArgumentInteger int

// overflowDigits is one more place than an int64 can hold.
const overflowDigits = 20

// UnmarshalJSON decodes a numeric JSON value using the schema's integer rules.
func (n *ArgumentInteger) UnmarshalJSON(raw []byte) error {
	if raw[0] != '-' && (raw[0] < '0' || raw[0] > '9') {
		return ErrInvalidArguments
	}
	digits, zeros, ok := integerDigits(json.Number(raw))
	if !ok {
		return ErrInvalidArguments
	}
	// One more zero than the maximum decimal digits is enough for
	// ParseInt to saturate. The exponent need never drive an allocation.
	text := digits + strings.Repeat("0", int(zeros))
	value, _ := strconv.ParseInt(text, 10, strconv.IntSize)
	*n = ArgumentInteger(value)

	return nil
}

func matchesInteger(num json.Number) bool {
	_, _, ok := integerDigits(num)
	return ok
}

// integerDigits returns the signed significant digits and the count of
// trailing zeros for an exact integer. It never expands an exponent.
func integerDigits(num json.Number) (string, int64, bool) {
	text := string(num)
	mantissa, exponent := text, ""
	if i := strings.IndexAny(text, "eE"); i >= 0 {
		mantissa, exponent = text[:i], text[i+1:]
	}
	absolute, negative := strings.CutPrefix(mantissa, "-")
	whole, fraction, _ := strings.Cut(absolute, ".")
	digits := strings.TrimRight(whole+fraction, "0")
	significant := strings.TrimLeft(digits, "0")
	if significant == "" {
		return "0", 0, true
	}

	// An exponent can be larger than any string length. ParseInt's
	// saturated value still compares correctly to the number of digits.
	shift, _ := strconv.ParseInt(exponent, 10, 64)
	needed := int64(len(digits) - len(whole))
	if shift < needed {
		return "", 0, false
	}
	if negative {
		significant = "-" + significant
	}

	zeros := min(shift, needed+overflowDigits) - needed
	return significant, zeros, true
}

func matchesValues(value any, s *jsonschema.Schema) bool {
	// The tool schemas use string enums and const values.
	text, ok := value.(string)
	if s.Const != nil && (!ok || s.Const != text) {
		return false
	}

	return len(s.Enum) == 0 || ok && slices.Contains(s.Enum, any(text))
}
