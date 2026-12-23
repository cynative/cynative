package sandbox

import (
	"encoding/json"
	"fmt"

	mxj "github.com/clbanning/mxj/v2"
	"github.com/grafana/sobek"
	"github.com/jmespath/go-jmespath"
)

// parseXMLString converts an XML document into a generic object, analogous to
// [json.Unmarshal] into map[string]any. Leaf values stay strings (XML is
// untyped); attributes are keyed "-name" and element text "#text" (mxj
// defaults). It calls only mxj.NewMapXml with defaults — never mxj's
// package-level setters — so those defaults stay read-only and concurrent calls
// are race-safe.
func parseXMLString(s string) (any, error) {
	m, err := mxj.NewMapXml([]byte(s))
	if err != nil {
		return nil, fmt.Errorf("sandbox: parse xml: %w", err)
	}

	return map[string]any(m), nil
}

// jmesSearch decodes the bounded JSON representation. This gives go-jmespath
// its expected float64 numbers, including for integral JavaScript values.
func jmesSearch(data, expr string) (any, error) {
	var norm any
	if err := json.Unmarshal([]byte(data), &norm); err != nil {
		return nil, fmt.Errorf("sandbox: normalize jmespath input: %w", err)
	}

	result, err := jmespath.Search(expr, norm)
	if err != nil {
		return nil, fmt.Errorf("sandbox: jmespath search: %w", err)
	}

	return result, nil
}

// xmlParse backs the global xml.parse(str): it converts an XML string into a JS
// object. A missing/undefined argument or malformed XML throws a JS exception
// the script can catch.
func (s *Sandbox) xmlParse(call sobek.FunctionCall) sobek.Value {
	arg := call.Argument(0)
	if sobek.IsUndefined(arg) || sobek.IsNull(arg) {
		panic(s.vm.NewTypeError("xml.parse: expected an XML string argument"))
	}

	obj, err := parseXMLString(arg.String())
	if err != nil {
		panic(s.newError(err.Error()))
	}

	return s.vm.ToValue(obj)
}

// jmespathSearch backs the global jmespath.search(data, expression): it
// evaluates a JMESPath expression against a JS value. Argument order matches the
// npm jmespath package (data first). A missing expression, an unmarshalable data
// value, or an invalid expression throws a JS exception.
func (s *Sandbox) jmespathSearch(call sobek.FunctionCall) sobek.Value {
	expr, ok := call.Argument(1).(sobek.String)
	if !ok {
		panic(s.vm.NewTypeError("jmespath.search: expected (data, expression) arguments"))
	}

	if s.converting {
		panic(s.hostError(errConversionReentry.Error()))
	}

	query := conversionSink{maxBytes: MaxArgumentBytes}
	if !query.writeString(expr, true) {
		panic(s.hostError(errConversionLimit.Error()))
	}

	data, err := s.convert(call.Argument(0), dataConversion, maxSearchBytes)
	//nolint:errorlint // Only inspect host sentinels. Propagate a VM interrupt unchanged.
	switch err {
	case nil:
	case errConversionLimit, errConversionFailed:
		panic(s.hostError(err.Error()))
	default:
		panic(err)
	}

	result, err := jmesSearch(data, query.out.String())
	if err != nil {
		panic(s.newError(err.Error()))
	}

	return s.vm.ToValue(result)
}
