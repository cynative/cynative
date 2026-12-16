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

func TestVerbose_FixedLinesForSignedRedirect(t *testing.T) {
	t.Parallel()

	const fixture = "syntheticFixtureValue"
	const script = `const resp = await http_request({method:"GET",url:"https://api.github.com/",auth_provider:"github",
		body:JSON.stringify({padding:"x".repeat(68),value:"syntheticFixtureValue",name:"DB_PASSWORD"})});
		console.log(resp.headers.Location[0]);`
	prefix := `{"method":"GET","url":"https://api.github.com/","auth_provider":"github","body":"{\"padding\":\"` +
		strings.Repeat("x", 68) + `\",\"value\":\"`
	const result = `{"status":302,"statusText":"302 Found",` +
		`"headers":{"Location":["https://codeload.github.com/o/r?token=fixture-opaque"]},"body":"","truncated":false}`
	r := redact.NewMCP(auth.IsSignedRedirectHost)
	var verbose bytes.Buffer
	var workerArgs string
	vm, err := sandbox.New(map[string]sandbox.ToolFunc{
		"http_request": func(_ context.Context, args string) (string, error) {
			workerArgs = args
			return result, nil
		},
	}, &verbose, 1024, 1, r.RedactUnit)
	if err != nil {
		t.Fatal(err)
	}
	out, runErr := vm.Run(t.Context(), script, 5*time.Second)
	if runErr != nil {
		t.Fatal(runErr)
	}
	if want := prefix + fixture + `\",\"name\":\"DB_PASSWORD\"}"}`; workerArgs != want {
		t.Errorf("worker args = %q, want %q", workerArgs, want)
	}
	if !strings.HasPrefix(out, "https://codeload.github.com/o/r") || strings.Contains(out, "fixture-opaque") {
		t.Errorf("script saw Location %q, want the host and path with the signed query cut", out)
	}
	if got, want := verbose.String(), "\u2192 http_request\n\u2190 http_request returned\n"; got != want {
		t.Errorf("verbose output = %q, want %q", got, want)
	}
}
