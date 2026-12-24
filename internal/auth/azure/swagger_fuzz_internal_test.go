package azure

import (
	"errors"
	"net/url"
	"path"
	"reflect"
	"strings"
	"testing"
)

// FuzzSummarize guards the file summary against hostile spec bytes: it never panics, fails only with
// ErrSpecsRejected, is deterministic, and lists only operations with an id and an upper-case Swagger method.
func FuzzSummarize(f *testing.F) {
	for _, seed := range []string{
		`not json`,
		`{}`,
		`{"info":{"version":"2024-01-01"},"paths":{"/a":{"get":{"operationId":"A_Get"}}}}`,
		`{"x-ms-paths":{"/a?x":{"post":{"operationId":"A_Do"}}}}`,
		`{"paths":{"/a":{"parameters":[],"x-ext":{},"get":{}}}}`,
		`{"paths":{"/a":{"get":{"operationId":7}}}}`,
		`{"paths":{"/a":[]}}`,
		`{"paths":{"/a":{"x-foo":{"operationId":"Y"}}}}`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		got, err := Summarize(body)
		if err != nil {
			if !errors.Is(err, ErrSpecsRejected) {
				t.Fatalf("error %v is not ErrSpecsRejected", err)
			}
			return
		}
		again, _ := Summarize(body)
		if !reflect.DeepEqual(got, again) {
			t.Fatalf("summarize is not deterministic")
		}
		for _, op := range got.Ops {
			if op.ID == "" || !swaggerMethods[strings.ToLower(op.Method)] || op.Method != strings.ToUpper(op.Method) {
				t.Fatalf("bad op %+v", op)
			}
		}
	})
}

// FuzzRefPointer guards the ref pointer parser: a refused pointer is errRefKind, and an accepted one names a followed
// table and a non-empty entry that encodes back, by RFC 6901 and then percent-encoding, to a pointer naming the same.
func FuzzRefPointer(f *testing.F) {
	for _, seed := range []string{
		"", "/parameters/ApiVersionParameter", "/definitions/A~1B~0C", "/definitions/X~01", "/responses/X",
		"/definitions/Foo%20Bar", "/definitions/A%7E1B", "%2Fdefinitions%2FX", "/definitions/A%252FB",
		"/definitions/A%2FB", "/definitions/X%", "/definitions/X%zz", "/definitions/%FF",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, pointer string) {
		table, name, err := refPointer(pointer)
		if err != nil {
			if !errors.Is(err, errRefKind) {
				t.Fatalf("error %v is not errRefKind", err)
			}
			return
		}
		if (table != refTableParameters && table != refTableDefinitions) || name == "" {
			t.Fatalf("refPointer(%q) = %q, %q", pointer, table, name)
		}
		again := "/" + table + "/" + url.PathEscape(strings.NewReplacer("~", "~0", "/", "~1").Replace(name))
		if gotTable, got, aerr := refPointer(again); aerr != nil || gotTable != table || got != name {
			t.Fatalf("refPointer(%q) = %q, %q, %v, want %q, %q", again, gotTable, got, aerr, table, name)
		}
	})
}

// FuzzRefPath guards ref confinement: an accepted ref names a clean ref target of the index, and a refused one is
// outside the admitted trees or missing from the index.
func FuzzRefPath(f *testing.F) {
	for _, seed := range []string{
		"", "things.json", "../../common/v1/common.json", "/abs.json", "https://e/x.json", `..\x.json`,
		"%2e%2e/x.json", "a.json?q=1", "a.json?", "//h/x.json", "%zz", "missing.json",
	} {
		f.Add(seed)
	}
	ix := refIndex(testOpFile, commonFile, localFile)
	f.Fuzz(func(t *testing.T, file string) {
		got, err := refPath(testOpFile, file, ix)
		if err != nil {
			if !errors.Is(err, errRefConfined) && !errors.Is(err, errUnindexed) {
				t.Fatalf("error %v is neither errRefConfined nor errUnindexed", err)
			}
			return
		}
		if _, ok := ix.Refs[got]; !ok || got != path.Clean(got) || strings.Contains(got, "..") {
			t.Fatalf("refPath(%q) = %q, not a clean ref target", file, got)
		}
	})
}
