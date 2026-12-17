package schema_test

import (
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"testing"

	"github.com/invopop/jsonschema"

	"github.com/cynative/cynative/internal/schema"
)

func TestValidateArguments_MCPContract(t *testing.T) {
	t.Parallel()

	type nested struct {
		Key string `json:"key"`
	}
	type arguments struct {
		Method string   `json:"method"          jsonschema:"enum=GET,enum=POST"`
		Count  int      `json:"count,omitempty"`
		Items  []nested `json:"items,omitempty"`
		Flag   bool     `json:"flag,omitempty"`
		Hint   string   `json:"hint,omitempty"`
	}
	s := schema.ReflectParams[arguments]()
	s.Properties.Set("hint", &jsonschema.Schema{
		AnyOf: []*jsonschema.Schema{{Type: "null"}, {Type: "string", Pattern: "[^ ]"}},
	})
	tests := []struct {
		name string
		raw  string
		ok   bool
	}{
		{"valid", " { \"method\": \"GET\", \"count\":1, \"items\":[{\"key\":\"v\"}], \"flag\":false } ", true},
		{"nullable", `{"method":"POST","hint":null}`, true},
		{"pattern accepted", `{"method":"GET","hint":" x "}`, true},
		{"omitted", "", false},
		{"invalid UTF-8", "{\"method\":\"GET\",\"hint\":\"\xff\"}", false},
		{"escaped surrogate in text", "{\"method\":\"GET\",\"hint\":\"\\ud800\"}", true},
		{"null", "null", false},
		{"array", "[]", false},
		{"trailing document", `{"method":"GET"}{}`, false},
		{"malformed", `{"method":"GET"`, false},
		{"missing", "{}", false},
		{"unknown", `{"method":"GET","extra":1}`, false},
		{"wrong case", `{"Method":"GET"}`, false},
		{"duplicate", `{"method":"GET","m\u0065thod":"POST"}`, false},
		{"enum", `{"method":"get"}`, false},
		{"null method", `{"method":null}`, false},
		{"null array", `{"method":"GET","items":null}`, false},
		{"empty array", `{"method":"GET","items":[]}`, true},
		{"array type", `{"method":"GET","items":{}}`, false},
		{"null item", `{"method":"GET","items":[null]}`, false},
		{"nested field", `{"method":"GET","items":[{"key":"v","extra":1}]}`, false},
		{"nested required", `{"method":"GET","items":[{}]}`, false},
		{"nested duplicate", `{"method":"GET","items":[{"key":"v","key":"w"}]}`, false},
		{"integral decimal", `{"method":"GET","count":0.001e3}`, true},
		{"negative exponent", `{"method":"GET","count":100e-2}`, true},
		{"large exact integer", `{"method":"GET","count":1e10000}`, true},
		{"precise noninteger", `{"method":"GET","count":9007199254740992.1}`, false},
		{"noninteger", `{"method":"GET","count":0.5}`, false},
		{"wrong boolean", `{"method":"GET","flag":"true"}`, false},
		{"wrong nullable type", `{"method":"GET","hint":1}`, false},
		{"pattern mismatch", `{"method":"GET","hint":" "}`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := schema.ValidateArguments(tt.raw, s)
			if (err == nil) != tt.ok {
				t.Errorf("ValidateArguments(%q) = %v, want accepted = %t", tt.raw, err, tt.ok)
			}
		})
	}
}

func TestValidateArguments_SchemaBranches(t *testing.T) {
	t.Parallel()

	// Name collisions also matter inside opaque fields without a schema.
	for _, raw := range []string{
		`{"payload":[{"key":1,"\u006bey":2}]}`,
		`{"payload":{"\ud800":1,"\ufffd":2}}`,
	} {
		if err := schema.ValidateArguments(raw, nil); !errors.Is(err, schema.ErrInvalidArguments) {
			t.Errorf("accepted duplicate name in %s", raw)
		}
	}

	unconstrained := `{"select":"x","value":"fixture"}`
	constraints := &jsonschema.Schema{
		AllOf: []*jsonschema.Schema{jsonschema.TrueSchema},
		If:    jsonschema.FalseSchema,
		Else: &jsonschema.Schema{
			Type:                 "object",
			Required:             []string{"value"},
			AdditionalProperties: jsonschema.TrueSchema,
		},
	}
	if err := schema.ValidateArguments(unconstrained, constraints); err != nil {
		t.Fatal(err)
	}
	for _, s := range []*jsonschema.Schema{
		{Type: "object", Properties: jsonschema.NewProperties(), AdditionalProperties: jsonschema.FalseSchema},
		{Type: "object", Const: "x"},
		{Type: "unsupported"},
	} {
		if err := schema.ValidateArguments(unconstrained, s); !errors.Is(err, schema.ErrInvalidArguments) {
			t.Errorf("invalid schema branch returned %v", err)
		}
	}
}

func TestValidateArguments_ConditionalConstraints(t *testing.T) {
	t.Parallel()

	required := &jsonschema.Schema{Type: "object", Required: []string{"value"}}
	properties := jsonschema.NewProperties()
	const identifierLength = 2
	length := uint64(identifierLength)
	properties.Set("select", &jsonschema.Schema{Type: "string", MinLength: &length, MaxLength: &length})
	tests := []struct {
		raw    string
		schema *jsonschema.Schema
	}{
		{`{}`, &jsonschema.Schema{AllOf: []*jsonschema.Schema{required}}},
		{`{}`, &jsonschema.Schema{If: jsonschema.TrueSchema, Then: required}},
		{`{"select":"é"}`, &jsonschema.Schema{Type: "object", Properties: properties}},
		{`{"select":"ééé"}`, &jsonschema.Schema{Type: "object", Properties: properties}},
	}
	for _, tt := range tests {
		if err := schema.ValidateArguments(tt.raw, tt.schema); !errors.Is(err, schema.ErrInvalidArguments) {
			t.Errorf("ValidateArguments(%s) = %v, want %v", tt.raw, err, schema.ErrInvalidArguments)
		}
	}
}

func TestArgumentInteger_ExactOrSaturating(t *testing.T) {
	t.Parallel()

	tests := []struct {
		raw  string
		want int64
	}{
		{`100.01e2`, 10001},
		{`100e-2`, 1},
		{`0.001e3`, 1},
		{`-0.10e1`, -1},
		{`0e-9999999999999999999999999`, 0},
		{`2e9999999999999999999999999`, math.MaxInt},
		{`-2e9999999999999999999999999`, math.MinInt},
	}
	if strconv.IntSize == 64 {
		tests = append(tests, struct {
			raw  string
			want int64
		}{`9007199254740993.0`, 9007199254740993})
	}
	for _, tt := range tests {
		var got schema.ArgumentInteger
		if err := json.Unmarshal([]byte(tt.raw), &got); err != nil || int64(got) != tt.want {
			t.Errorf("%s decoded as %d, %v; want %d", tt.raw, got, err, tt.want)
		}
	}
	for _, raw := range []string{`"3"`, `null`, `2e-1`, `2e-9999999999999999999999999`} {
		var got schema.ArgumentInteger
		if err := json.Unmarshal([]byte(raw), &got); !errors.Is(err, schema.ErrInvalidArguments) {
			t.Errorf("%s returned %v", raw, err)
		}
	}
}

func TestValidateArguments_UnsupportedKeywords(t *testing.T) {
	t.Parallel()

	properties := jsonschema.NewProperties()
	properties.Set("optional", &jsonschema.Schema{Type: "array", Items: &jsonschema.Schema{Minimum: "1"}})
	for _, s := range []*jsonschema.Schema{
		{Type: "object", Properties: properties},
		{Type: "object", Extras: map[string]any{"newAssertion": true}},
		{Type: "object", OneOf: []*jsonschema.Schema{jsonschema.TrueSchema}},
		{If: jsonschema.FalseSchema, Then: &jsonschema.Schema{Ref: "#/unsupported"}},
		{AnyOf: []*jsonschema.Schema{jsonschema.TrueSchema, {Type: "array", UniqueItems: true}}},
		{Required: []string{"key"}},
	} {
		if err := schema.ValidateArguments("{}", s); !errors.Is(err, schema.ErrInvalidArguments) {
			t.Fatalf("unsupported assertion in %+v returned %v", s, err)
		}
	}
}
