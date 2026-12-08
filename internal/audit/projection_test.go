package audit_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/cynative/cynative/internal/audit"
)

func TestLogger_ProjectsBeforeRedaction(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	l := audit.New(&out,
		audit.WithProjection(func(r audit.Record) audit.Record {
			if r.Seq != 1 || r.Result != "unprojected" {
				t.Errorf("record before projection = %+v", r)
			}
			r.Arguments = audit.RawArgs(`{"projection":"fixture"}`)
			r.Result = "projected"
			return r
		}),
		audit.WithTextRedactor(func(s string) string {
			if s != "projected" {
				t.Errorf("result before redaction = %q", s)
			}
			return "redacted"
		}),
		audit.WithArgumentRedactor(func(s string) string { t.Errorf("argument redactor ran on %s", s); return s }),
	)
	if err := l.Log(audit.Record{Arguments: audit.RawArgs("{}"), Result: "unprojected"}); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); !strings.Contains(got, `"arguments":{"projection":"fixture"},"result":"redacted"`) {
		t.Fatalf("logged record = %s", got)
	}
}
