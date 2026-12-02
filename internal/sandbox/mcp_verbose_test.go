package sandbox_test

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/redact"
	"github.com/cynative/cynative/internal/sandbox"
)

func TestVerboseArguments_RedactBeforeClipping(t *testing.T) {
	t.Parallel()

	const fixture = "syntheticFixtureValue"
	const script = `await http_request({method:"GET",url:"https://api.github.com/",auth_provider:"github",
		body:JSON.stringify({padding:"x".repeat(68),value:"syntheticFixtureValue",name:"DB_PASSWORD"})});`
	prefix := `{"method":"GET","url":"https://api.github.com/","auth_provider":"github","body":"{\"padding\":\"` +
		strings.Repeat("x", 68) + `\",\"value\":\"`
	r := redact.NewMCP(auth.IsSignedRedirectHost)
	var verbose bytes.Buffer
	var workerArgs string
	vm, err := sandbox.New(map[string]sandbox.ToolFunc{
		"http_request": func(_ context.Context, args string) (string, error) {
			workerArgs = args
			return "ok", nil
		},
	}, &verbose, 1024, 1, r.Redact, sandbox.WithVerboseArgumentRedaction())
	if err != nil {
		t.Fatal(err)
	}
	if _, runErr := vm.Run(t.Context(), script, 5*time.Second); runErr != nil {
		t.Fatal(runErr)
	}
	if want := prefix + fixture + `\",\"name\":\"DB_PASSWORD\"}"}`; workerArgs != want {
		t.Errorf("worker args = %q, want %q", workerArgs, want)
	}
	want := "→ http_request " + prefix + "[REDACTED:credential-…\n← http_request ok\n"
	if got := verbose.String(); got != want {
		t.Errorf("verbose output = %q, want %q", got, want)
	}
}
