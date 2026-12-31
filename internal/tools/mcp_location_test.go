package tools_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/auth/authreq"
	"github.com/cynative/cynative/internal/auth/authtest"
	"github.com/cynative/cynative/internal/redact"
	"github.com/cynative/cynative/internal/schema"
	"github.com/cynative/cynative/internal/toolcall"
	"github.com/cynative/cynative/internal/tools"
	"github.com/cynative/cynative/internal/transport"
)

const (
	locationFixtureQuery = "?download=synthetic%2Ffixture"
	locationReplyHeading = "\n\nSigned download URLs\n"
)

type mcpLocationProvider struct {
	authtest.LoopbackProvider

	issued, denied string
	diagnostics    bytes.Buffer
}

func (p *mcpLocationProvider) EligibleRedirect(_ context.Context, _ authreq.View, status int, location string) bool {
	return status == http.StatusFound && (location == p.issued || location == p.denied)
}

func (*mcpLocationProvider) AuthorizeAction(_ context.Context, view authreq.View, _ authreq.ProviderArgs) error {
	if view.Path == "/denied" {
		return errors.New("fixture action denied")
	}
	return nil
}

func (p *mcpLocationProvider) AuditResponse(_ authreq.AuditView, h http.Header) {
	fmt.Fprintln(&p.diagnostics, h.Get("Location"))
}

type mcpLocationWire struct {
	mu   sync.Mutex
	uris []string
}

func (w *mcpLocationWire) server(t *testing.T) *httptest.Server {
	t.Helper()
	var origin string
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		w.mu.Lock()
		w.uris = append(w.uris, req.URL.RequestURI())
		w.mu.Unlock()
		switch req.URL.Path {
		case "/issue", "/issue-denied":
			target := "/archive"
			if req.URL.Path == "/issue-denied" {
				target = "/denied"
			}
			rw.Header().Set("Location", origin+target+locationFixtureQuery)
			rw.WriteHeader(http.StatusFound)
			_, _ = rw.Write([]byte(strings.Repeat("x", 2048)))
		default:
			_, _ = rw.Write([]byte("followed"))
		}
	}))
	origin = "https://" + server.Listener.Addr().String()
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

func (w *mcpLocationWire) assertURIs(t *testing.T, want ...string) {
	t.Helper()
	w.mu.Lock()
	defer w.mu.Unlock()
	if !slices.Equal(w.uris, want) {
		t.Fatalf("wire URIs = %q, want %q", w.uris, want)
	}
}

func TestMCP_ToolLocationEndToEnd(t *testing.T) {
	t.Parallel()

	for _, mode := range []string{"direct", "structured script", "text script"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			var wire mcpLocationWire
			srv := wire.server(t)
			loopback := authtest.LoopbackProvider{ProviderName: "github", CACert: tlsCertBase64(t, srv)}
			p := &mcpLocationProvider{
				LoopbackProvider: loopback,
				issued:           srv.URL + "/archive" + locationFixtureQuery,
				denied:           srv.URL + "/denied" + locationFixtureQuery,
			}
			runMCPLocationScenario(t, mode, srv.URL, p, &wire)
		})
	}
}

func runMCPLocationScenario(t *testing.T, mode, origin string, p *mcpLocationProvider, wire *mcpLocationWire) {
	t.Helper()
	r := redact.NewMCP(auth.IsSignedRedirectHost)
	var log, verbose bytes.Buffer
	sink := audit.New(&log, audit.WithTextRedactor(r.Redact))
	httpTool := tools.NewHTTPRequestToolFor([]auth.Provider{p}, nil, tools.SurfaceMCP, r)
	invoke := func(tool schema.InvokableTool, args string) (string, string) {
		t.Helper()
		nonce := uuid.NewString()
		ctx, suffix := transport.WithRedirects(t.Context(), nonce)
		reply, outcome, err := toolcall.Invoke(ctx, toolcall.Invocation{
			Sink: sink, Name: tool.Info().Name, Args: args, Tool: tool, Delegated: true, Redact: r.Redact,
			Scope: audit.Scope{Origin: "mcp", CallID: nonce}, ReplySuffix: suffix,
		})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(outcome.Result, locationFixtureQuery) {
			t.Fatal("exact Location reached the result before reply formatting")
		}
		return reply, "cynative-location:" + nonce + ":1:" + strings.Split(strings.TrimPrefix(origin, "https://"), ":")[0]
	}

	var marker string
	if mode == "direct" {
		reply, directMarker := invoke(httpTool, fmt.Sprintf(
			`{"url":%q,"method":"GET","auth_provider":"github","max_response_body_size":256}`, origin+"/issue",
		))
		wire.assertURIs(t, "/issue")
		assertMCPLocationReply(t, reply, directMarker, p.issued)
		if !strings.Contains(reply, "[Response truncated at 256 bytes]") {
			t.Errorf("direct response was not clipped: %q", reply)
		}
		marker = directMarker
	} else {
		code := newMCPLocationCode(t, mode, httpTool, &verbose, sink, r)
		reply, scriptMarker := invoke(code, mcpLocationScript(t, origin, mode))
		wire.assertURIs(t, "/issue", "/archive"+locationFixtureQuery, "/issue-denied")
		// Only the denied follow-up leaves a gap. The refused placeholder never named a target.
		reply, noted := strings.CutPrefix(reply,
			"[gap] GitHub request was not sent. Cynative could not authorize it or attach credentials.\n")
		if !noted {
			t.Errorf("reply does not start with the gap for the denied follow-up: %q", reply)
		}
		assertMCPLocationReply(t, reply, scriptMarker, p.issued)
		assertMCPScriptLocation(t, reply, log.String(), scriptMarker, p.denied)
		marker = scriptMarker
	}

	// A stale placeholder and one invented in the new invocation both fail
	// before the wire. Count URIs across this invocation and the earlier one.
	wire.mu.Lock()
	want := slices.Clone(wire.uris)
	wire.mu.Unlock()
	for _, invalid := range []string{marker, "cynative-location:forged:1:127.0.0.1"} {
		reply, _ := invoke(httpTool, fmt.Sprintf(`{"url":%q,"method":"GET","auth_provider":"github"}`, invalid))
		if !strings.Contains(reply, "requires an https URL") || strings.Contains(reply, locationReplyHeading) {
			t.Errorf("invalid placeholder result = %q", reply)
		}
	}
	wire.assertURIs(t, want...)
	for _, output := range []string{log.String(), verbose.String(), p.diagnostics.String()} {
		if strings.Contains(output, locationFixtureQuery) || strings.Contains(output, locationReplyHeading) {
			t.Errorf("signed Location outside the fenced reply: %q", output)
		}
	}
}

func newMCPLocationCode(
	t *testing.T, mode string, inner schema.InvokableTool, verbose *bytes.Buffer, sink audit.Sink, r *redact.Redactor,
) schema.InvokableTool {
	t.Helper()
	if mode == "text script" {
		inner = struct{ schema.InvokableTool }{inner}
	}
	code, err := tools.NewCodeExecutionToolFor([]schema.InvokableTool{inner}, verbose, 1, sink, tools.SurfaceMCP, r)
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func assertMCPScriptLocation(t *testing.T, reply, log, marker, deniedURL string) {
	t.Helper()
	if !strings.Contains(reply, "fixture action denied") ||
		!strings.HasSuffix(reply, "\n2: "+deniedURL+"\n\n</tool_output>") {
		t.Errorf("denied follow or its signed list entry missing from %q", reply)
	}
	if !strings.Contains(log, `"url":"`+marker+`"`) {
		t.Errorf("follow audit does not contain the marker: %s", log)
	}
}

func mcpLocationScript(t *testing.T, origin, mode string) string {
	t.Helper()
	read := `response.headers.Location[0]`
	if mode == "text script" {
		read = `response.match(/(?:^|\n)Location: ([^\r\n]+)/)[1]`
	}
	script := fmt.Sprintf(`
		const get = (url, max_response_body_size = 256) =>
			http_request({url, method:"GET", auth_provider:"github", max_response_body_size});
		const location = response => %s;
		const issued = location(await get(%q));
		console.log(issued);
		console.log(JSON.stringify(await get(issued)));
		const denied = location(await get(%q));
		try { console.log(await get(denied)); } catch (e) { console.log(e.message); }
		try { console.log(await get(issued.replace(/:1:/, ":99:"))); } catch (e) { console.log(e.message); }
	`, read, origin+"/issue", origin+"/issue-denied")
	args, err := json.Marshal(map[string]string{"code": script})
	if err != nil {
		t.Fatal(err)
	}
	return string(args)
}

func assertMCPLocationReply(t *testing.T, reply, marker, exact string) {
	t.Helper()
	result, list, found := strings.Cut(reply, locationReplyHeading)
	if !found || !strings.HasPrefix(result, "<tool_output ") || !strings.Contains(result, marker) ||
		strings.Contains(result, locationFixtureQuery) || !strings.HasPrefix(list, "1: "+exact+"\n") ||
		!strings.HasSuffix(list, "\n</tool_output>") || strings.Count(reply, exact) != 1 {
		t.Errorf("Location reply = %q, want marker %q and exactly one fenced list entry %q", reply, marker, exact)
	}
}
