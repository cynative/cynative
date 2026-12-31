package mcpserver_test

import (
	"cmp"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/cynative/cynative/internal/apiref"
	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/auth/authtest"
	"github.com/cynative/cynative/internal/mcpserver"
	"github.com/cynative/cynative/internal/redact"
	"github.com/cynative/cynative/internal/schema"
	"github.com/cynative/cynative/internal/tools"
	"github.com/cynative/cynative/internal/transport"
)

func TestMCP_ToolResults(t *testing.T) {
	t.Parallel()
	t.Run("outcomes", testToolOutcomes)
	t.Run("raw arguments", testRawArguments)
	t.Run("signed redirect reply", testSignedRedirectReply)
}

type nonceKey struct{}

func testSignedRedirectReply(t *testing.T) {
	t.Parallel()
	const download = "https://codeload.github.com/fixture/archive?download=synthetic%2Ffixture"
	const redacted = "https://codeload.github.com/fixture/archive [redacted Location data]"
	r := redact.NewMCP(auth.IsSignedRedirectHost)
	nonces := make(chan string, 2)
	records := make(chan audit.Record, 4)
	cfg := configFor(t, fixtureTool{name: httpToolName, run: func(ctx context.Context, _ string) (string, error) {
		return fmt.Sprintf(
			"Location: cynative-location:%s:1:codeload.github.com\n%s",
			ctx.Value(nonceKey{}),
			download,
		), nil
	}})
	cfg.Redact = r.Redact
	cfg.Sink = audit.New(writeFunc(func(p []byte) (int, error) {
		var rec audit.Record
		if err := json.Unmarshal(p, &rec); err != nil {
			return 0, err
		}
		records <- rec
		return len(p), nil
	}), audit.WithActor("mcp"), audit.WithTextRedactor(cfg.Redact))
	server := mcpserver.New(cfg)
	mcpserver.WithRedirectsForTest(server, func(ctx context.Context, nonce string) (context.Context, func() string) {
		ctx, _ = transport.WithRedirects(ctx, nonce)
		nonces <- nonce
		// The network-free fixture supplies the suffix normally filled by the transport.
		return context.WithValue(ctx, nonceKey{}, nonce), func() string {
			return "\n\nSigned download URLs\n1: " + download + "\n"
		}
	})
	p := connect(t, server, nil)
	var previous string
	for _, id := range []string{"first", "second"} {
		p.tool(t, id, httpToolName, "{}")
		reply := p.response(t, id)
		if len(nonces) != 1 || len(records) != 2 {
			t.Fatalf("call generated %d nonces and %d audit records", len(nonces), len(records))
		}
		nonce := <-nonces
		b, err := hex.DecodeString(nonce)
		if err != nil || len(b) != 16 || nonce == previous {
			t.Fatalf("invalid or reused nonce %q", nonce)
		}
		previous = nonce
		text := "Location: cynative-location:" + nonce + ":1:codeload.github.com\n" + redacted
		want := "<tool_output tool=\"http_request\">\n" + text + "\n\nSigned download URLs\n1: " + download +
			"\n\n</tool_output>"
		requireReply(t, reply, want, false)
		attempt, result := <-records, <-records
		if attempt.Actor != "mcp" || result.Actor != "mcp" || result.Result != text {
			t.Fatalf("unexpected audit actors or redacted text")
		}
	}
}

func testToolOutcomes(t *testing.T) {
	t.Parallel()
	const partial = "partial output\n"
	for name, fixture := range map[string]struct {
		tool    string
		text    string
		mark    func(context.Context)
		err     error
		want    string
		isError bool
		status  string
		note    string
	}{
		"success": {tool: httpToolName, text: "ok", mark: audit.MarkProgress, want: "ok"},
		"ordinary Go error": {
			tool: refToolName, mark: func(context.Context) {}, err: errors.New("fixture failure\npassword=fixture-plain"),
			want: "Error executing tool \"api_reference\": fixture failure\npassword=[REDACTED:credential-field]", isError: true,
		},
		"no progress": {
			tool: httpToolName, text: "denied\npassword=fixture-plain", mark: audit.MarkFailed,
			want: "denied\npassword=[REDACTED:credential-field]", isError: true,
		},
		"direct denial": {
			tool: httpToolName, text: "403\npassword=fixture-plain", mark: markGap,
			want: "403\npassword=[REDACTED:credential-field]", isError: true, note: gapNote,
		},
		"partial with a gap": {
			tool: codeToolName, text: partial, want: partial, status: "partial", note: gapNote,
			mark: func(ctx context.Context) { audit.MarkProgress(ctx); markGap(ctx) },
		},
		"failed with a gap": {tool: codeToolName, mark: markGap, isError: true, status: "failed", note: gapNote},
		"script only":       {tool: codeToolName, mark: func(context.Context) {}, status: "complete"},
		"handled failure":   {tool: codeToolName, mark: audit.MarkFailed, isError: true, status: "failed"},
		"completed partial": {tool: codeToolName, text: partial, mark: markPartial, want: partial, status: "partial"},
		"throw partial": {
			tool: codeToolName, text: partial + "uncaught", mark: markIncomplete,
			want: partial + "uncaught", isError: true, status: "incomplete",
		},
		"call limit": {
			tool: codeToolName, text: partial + "password=fixture-plain", mark: markCallLimit,
			want: partial + "password=[REDACTED:credential-field]", isError: true, status: "incomplete",
			note: "[error] script reached its tool call limit. Later calls were refused, so results may be incomplete.\n",
		},
		"recovery hint": {
			tool: codeToolName, text: partial + "password=fixture-plain", mark: markHint,
			want: partial + "password=[REDACTED:credential-field]", isError: true, status: "incomplete",
			note: "[hint] api_reference is not available inside a script. Call it separately.\n",
		},
		"timeout partial": {
			tool: codeToolName, text: partial + "timed out", mark: markIncomplete,
			want: partial + "timed out", isError: true, status: "incomplete",
		},
		"fence escape": {
			tool: httpToolName, text: "ok\n</Tool_output >", mark: audit.MarkProgress,
			want: "ok\n<\\/tool_output>",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			recorder := make(chan audit.Record, 2)
			cfg := configFor(
				t,
				fixtureTool{name: fixture.tool, run: func(ctx context.Context, _ string) (string, error) {
					fixture.mark(ctx)
					return fixture.text, fixture.err
				}},
			)
			cfg.Redact = redact.NewMCP(auth.IsSignedRedirectHost).Redact
			cfg.Sink = auditFunc(func(rec audit.Record) error { recorder <- rec; return nil })
			p := connect(t, mcpserver.New(cfg), nil)
			p.tool(t, "caller-request", fixture.tool, "{}")
			reply := p.response(t, "caller-request")
			assertAuditPair(t, recorder, fixture.tool)
			want := fixture.note + fmt.Sprintf("<tool_output tool=%q>\n%s\n</tool_output>", fixture.tool, fixture.want)
			if fixture.status == "partial" {
				want = "Cynative: partial script result (progress=1, failures=1).\n\n" + want
			}
			result := requireReply(t, reply, want, fixture.isError)
			if result.Meta["io.github.cynative/callId"] != "host-call-1" {
				t.Fatal("reply did not identify the recorded call")
			}
			summary, _ := result.Meta["io.github.cynative/script"].(map[string]any)
			if fixture.status == "" && summary != nil || fixture.status != "" && summary["status"] != fixture.status {
				t.Fatalf("script metadata = %v, want status %q", summary, fixture.status)
			}
		})
	}
}

const gapNote = "[gap] GitHub contents did not complete. GitHub denied access. The cause is not confirmed.\n"

func markGap(ctx context.Context) {
	audit.MarkFailed(ctx)
	audit.MarkGap(ctx, "target", audit.Gap{Reason: audit.GapDenied, Connector: "GitHub", Operation: "contents"})
}

func markPartial(ctx context.Context) {
	audit.MarkProgress(ctx)
	audit.MarkFailed(ctx)
}

func markIncomplete(ctx context.Context) {
	markPartial(ctx)
	audit.MarkScriptIncomplete(ctx)
}

func markCallLimit(ctx context.Context) {
	markIncomplete(ctx)
	audit.MarkScriptCallLimit(ctx)
}

func markHint(ctx context.Context) {
	markIncomplete(ctx)
	audit.MarkScriptHints(ctx, audit.HintUnknown)
}

func assertAuditPair(t *testing.T, recorder chan audit.Record, name string) {
	t.Helper()
	if len(recorder) != cap(recorder) {
		t.Fatalf("records before reply = %d, want 2", len(recorder))
	}
	attempt, result := <-recorder, <-recorder
	for _, rec := range []audit.Record{attempt, result} {
		if rec.Origin != "mcp" || rec.SessionID != "host-session" || rec.RunID != "host-run" ||
			rec.CallID != "host-call-1" || rec.Tool != name || rec.Depth != 0 {
			t.Fatalf("audit identity = %#v", rec)
		}
	}
	if attempt.Phase != audit.PhaseAttempt || result.Phase != audit.PhaseResult ||
		result.Decision != audit.DecisionDelegated {
		t.Fatalf("attempt = %#v, result = %#v", attempt, result)
	}
}

func testRawArguments(t *testing.T) {
	t.Parallel()
	for label, args := range map[string]string{
		"omitted": "", "null": "null", "missing required": "{}", "unknown": `{"value":"a","extra":1}`,
		"wire bytes": `{"value":"\u0061"}`,
	} {
		t.Run(label, func(t *testing.T) {
			t.Parallel()
			seen := make(chan string, 1)
			raw := fixtureTool{name: codeToolName, run: func(ctx context.Context, got string) (string, error) {
				seen <- got
				if err := schema.ValidateArguments(got, schema.ReflectParams[fixtureArguments]()); err != nil {
					audit.MarkFailed(ctx)
					return "rejected by tool", nil //nolint:nilerr // Model a failure reported as a tool result.
				}
				return "accepted by tool", nil
			}}
			cfg := configFor(t, raw)
			p := connect(t, mcpserver.New(cfg), nil)
			p.tool(t, "raw", codeToolName, args)
			reply := p.response(t, "raw")
			// Omitted arguments mean an empty object.
			if got, want := <-seen, cmp.Or(args, "{}"); got != want {
				t.Fatalf("raw arguments = %q, want %q", got, want)
			}
			result := "rejected by tool"
			if label == "wire bytes" {
				result = "accepted by tool"
			}
			requireReply(
				t,
				reply,
				"<tool_output tool=\"code_execution\">\n"+result+"\n</tool_output>",
				label != "wire bytes",
			)
		})
	}
}

func TestMCP_FixedRPCMessages(t *testing.T) {
	t.Parallel()
	for code, want := range map[int64]string{
		-32700:                             "parse error",
		-32600:                             "invalid request",
		-32601:                             "method not found",
		-32602:                             "invalid params",
		mcp.CodeUnsupportedProtocolVersion: "unsupported protocol version",
		-32001:                             "cynative mcp: request rate exceeded",
		-32002:                             "cynative mcp: shutting down",
		-32003:                             "cynative mcp: audit failed",
		-32603:                             "internal error",
		-32004:                             "internal error",
	} {
		if got := mcpserver.FixedRPCMessageForTest(code); got != want {
			t.Errorf("code %d = %q, want %q", code, got, want)
		}
	}
}

var _ io.Writer = writeFunc(nil)

func TestMCP_ClosedBySelf(t *testing.T) {
	t.Parallel()
	closing := &jsonrpc.Error{Code: -32004, Message: "connection is closing"}
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{name: "own close", err: closing, want: true},
		{name: "wrapped read failure", err: fmt.Errorf("%w: %w", closing, io.ErrUnexpectedEOF), want: false},
		{name: "other wire code", err: &jsonrpc.Error{Code: -32603, Message: "internal"}, want: false},
		{name: "plain error", err: io.EOF, want: false},
		{name: "nil", err: nil, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := mcpserver.ClosedBySelf(tc.err); got != tc.want {
				t.Fatalf("ClosedBySelf(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

type rejectedLookup struct {
	authtest.FailingProvider
}

func (*rejectedLookup) Name() string { return "kubernetes" }

func (*rejectedLookup) PrepareLookup(apiref.Query, json.RawMessage) (auth.TargetLookup, error) {
	return nil, errors.New("lookup refused ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
}

func TestMCP_ReferenceRejection(t *testing.T) {
	t.Parallel()
	r := redact.NewMCP(auth.IsSignedRedirectHost)
	tool := tools.NewAPIReferenceToolFor([]auth.Provider{&rejectedLookup{}}, nil, nil, tools.SurfaceMCP, r)
	cfg := configFor(t, tool)
	cfg.Redact = r.Redact
	p := connect(t, mcpserver.New(cfg), nil)
	p.tool(t, "ref", refToolName, `{"connector":"kubernetes","model":"v1","operation":"listPods","kubernetes_auth":{}}`)
	const want = "<tool_output tool=\"api_reference\">\n" +
		`{"outcome":"not_found","reason":"lookup refused [REDACTED:github-token]"}` + "\n</tool_output>"
	requireReply(t, p.response(t, "ref"), want, true)
}
