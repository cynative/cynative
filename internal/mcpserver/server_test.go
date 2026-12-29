package mcpserver_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/mcpserver"
	"github.com/cynative/cynative/internal/schema"
	"github.com/cynative/cynative/internal/transport"
	"github.com/cynative/cynative/internal/workgate"
)

const (
	legacyVersion = "2025-11-25"
	latestVersion = "2026-07-28"
	httpToolName  = "http_request"
	codeToolName  = "code_execution"
	refToolName   = "api_reference"
	peerTimeout   = 5 * time.Second
	latestMeta    = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"caller-name","version":"test"}}`
)

type fixtureArguments struct {
	Value string `json:"value"`
}

type fixtureTool struct {
	name string
	run  func(context.Context, string) (string, error)
}

func (f fixtureTool) Info() *schema.ToolInfo {
	return &schema.ToolInfo{
		Name: f.name, Desc: "Fixture description for " + f.name, Params: schema.ReflectParams[fixtureArguments](),
	}
}

func (f fixtureTool) Run(ctx context.Context, args string) (string, error) { return f.run(ctx, args) }

type auditFunc func(audit.Record) error

func (f auditFunc) Log(rec audit.Record) error { return f(rec) }

func configFor(t *testing.T, tools ...schema.InvokableTool) mcpserver.ServerConfig {
	t.Helper()
	var ids atomic.Int64
	return mcpserver.ServerConfig{
		Root: t.Context(), Tools: tools, Instructions: "Routing rule fixture\nConnector inventory fixture",
		SessionID: "host-session", RunID: "host-run",
		NewID:  func() string { return fmt.Sprintf("host-call-%d", ids.Add(1)) },
		Redact: func(s string) string { return s },
	}
}

type peer struct {
	ctx  context.Context
	conn mcp.Connection
}

func connect(t *testing.T, srv *mcpserver.Server, wrap func(mcp.Transport) mcp.Transport) peer {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), peerTimeout)
	left, right := mcp.NewInMemoryTransports()
	conn, err := right.Connect(ctx)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	var serverTransport mcp.Transport = left
	if wrap != nil {
		serverTransport = wrap(serverTransport)
	}
	done := make(chan error, 1)
	go func() { done <- srv.Run(ctx, serverTransport) }()
	t.Cleanup(func() {
		defer cancel()
		if closeErr := conn.Close(); closeErr != nil {
			t.Error(closeErr)
		}
		if runErr := <-done; runErr != nil && !errors.Is(runErr, context.Canceled) {
			t.Errorf("Run returned %v", runErr)
		}
	})
	return peer{ctx: ctx, conn: conn}
}

func (p peer) send(t *testing.T, id any, method, params string) {
	t.Helper()
	requestID, err := jsonrpc.MakeID(id)
	if err != nil {
		t.Fatal(err)
	}
	if writeErr := p.conn.Write(p.ctx, &jsonrpc.Request{
		ID: requestID, Method: method, Params: json.RawMessage(params),
	}); writeErr != nil {
		t.Fatal(writeErr)
	}
}

func (p peer) receive(t *testing.T) jsonrpc.Message {
	t.Helper()
	msg, err := p.conn.Read(p.ctx)
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

func (p peer) response(t *testing.T, id any) *jsonrpc.Response {
	t.Helper()
	msg := p.receive(t)
	result, ok := msg.(*jsonrpc.Response)
	if !ok || result.ID.Raw() != id {
		t.Fatalf("response = %#v, want reply to %v", msg, id)
	}
	return result
}

func decodeResult[T any](t *testing.T, reply *jsonrpc.Response) T {
	t.Helper()
	var result T
	if reply.Error != nil {
		t.Fatal(reply.Error)
	}
	if err := json.Unmarshal(reply.Result, &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func (p peer) tool(t *testing.T, id, name, args string) {
	t.Helper()
	params := `{"name":` + fmt.Sprintf("%q", name) + "," + latestMeta
	if args != "" {
		params += `,"arguments":` + args
	}
	p.send(t, id, "tools/call", params+"}")
}

func requireReply(t *testing.T, reply *jsonrpc.Response, wantText string, wantError bool) mcp.CallToolResult {
	t.Helper()
	got := decodeResult[mcp.CallToolResult](t, reply)
	if got.IsError != wantError || len(got.Content) != 1 || got.StructuredContent != nil {
		t.Fatalf("call result = %#v", got)
	}
	block, ok := got.Content[0].(*mcp.TextContent)
	if !ok || block.Text != wantText {
		t.Fatalf("result text = %#v, want %q", got.Content[0], wantText)
	}
	return got
}

func requireRPCError(t *testing.T, reply *jsonrpc.Response, code int64, text string) {
	t.Helper()
	err, ok := errors.AsType[*jsonrpc.Error](reply.Error)
	if !ok || err.Code != code || err.Message != text || len(err.Data) != 0 || len(reply.Result) != 0 {
		t.Fatalf("RPC error = %#v, want %d %q", reply.Error, code, text)
	}
}

func TestMCP_ToolsAndRevisions(t *testing.T) {
	t.Parallel()
	for _, revision := range []string{legacyVersion, latestVersion} {
		t.Run(revision, func(t *testing.T) {
			t.Parallel()
			p := connect(t, mcpserver.New(configFor(t,
				fixtureTool{name: refToolName}, fixtureTool{name: codeToolName}, fixtureTool{name: httpToolName},
			)), nil)
			params := checkDiscovery(t, p, revision)
			p.send(t, "list", "tools/list", params)
			result := decodeResult[mcp.ListToolsResult](t, p.response(t, "list"))
			checkTools(t, result.Tools)
		})
	}
}

func TestMCP_ServerInfoVersion(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ version, want string }{
		{version: "", want: "dev"},
		{version: "1.2.3", want: "1.2.3"},
	} {
		t.Run(tc.want, func(t *testing.T) {
			t.Parallel()
			cfg := configFor(t)
			cfg.Version = tc.version
			p := connect(t, mcpserver.New(cfg), nil)
			p.send(
				t,
				"initialize",
				"initialize",
				`{"protocolVersion":"2025-11-25","clientInfo":{"name":"caller-name","version":"test"},"capabilities":{}}`,
			)
			res := decodeResult[mcp.InitializeResult](t, p.response(t, "initialize"))
			if res.ProtocolVersion != legacyVersion {
				t.Fatalf("negotiated protocol = %q", res.ProtocolVersion)
			}
			if res.ServerInfo == nil || res.ServerInfo.Name != "cynative" || res.ServerInfo.Version != tc.want {
				t.Fatalf("serverInfo = %#v, want cynative %q", res.ServerInfo, tc.want)
			}
		})
	}
}

func checkDiscovery(t *testing.T, p peer, revision string) string {
	t.Helper()
	if revision == latestVersion {
		p.send(t, "discover", "server/discover", "{"+latestMeta+"}")
		res := decodeResult[mcp.DiscoverResult](t, p.response(t, "discover"))
		if !slices.Contains(res.SupportedVersions, latestVersion) ||
			!slices.Contains(res.SupportedVersions, legacyVersion) {
			t.Fatalf("supported versions = %v", res.SupportedVersions)
		}
		checkCapabilities(t, res.Capabilities, res.Instructions)
		return "{" + latestMeta + "}"
	}
	p.send(
		t,
		"initialize",
		"initialize",
		`{"protocolVersion":"2025-11-25","clientInfo":{"name":"caller-name","version":"test"},"capabilities":{}}`,
	)
	res := decodeResult[mcp.InitializeResult](t, p.response(t, "initialize"))
	if res.ProtocolVersion != legacyVersion {
		t.Fatalf("negotiated protocol = %q", res.ProtocolVersion)
	}
	checkCapabilities(t, res.Capabilities, res.Instructions)
	p.send(t, nil, "notifications/initialized", "{}")
	return "{}"
}

func checkCapabilities(t *testing.T, capabilities *mcp.ServerCapabilities, instructions string) {
	t.Helper()
	encoded, err := json.Marshal(capabilities)
	if err != nil {
		t.Fatal(err)
	}
	if string(encoded) != `{"tools":{}}` || instructions != "Routing rule fixture\nConnector inventory fixture" {
		t.Fatalf("capabilities = %s, instructions = %q", encoded, instructions)
	}
}

func checkTools(t *testing.T, tools []*mcp.Tool) {
	t.Helper()
	var names []string
	for _, tool := range tools {
		names = append(names, tool.Name)
		desc, meta := "Fixture description for "+tool.Name, mcp.Meta(nil)
		if tool.Name == httpToolName {
			desc, meta = "Routing rule fixture\n\n"+desc, mcp.Meta{"antigravity/alwaysLoad": true}
		}
		if tool.Description != desc || !reflect.DeepEqual(tool.Meta, meta) || tool.Annotations == nil ||
			tool.Annotations.OpenWorldHint == nil || !*tool.Annotations.OpenWorldHint || tool.Annotations.ReadOnlyHint {
			t.Fatalf("tool metadata = %#v", tool)
		}
		got, err := json.Marshal(tool.InputSchema)
		if err != nil {
			t.Fatal(err)
		}
		want, err := json.Marshal(schema.ReflectParams[fixtureArguments]())
		if err != nil {
			t.Fatal(err)
		}
		var gotSchema, wantSchema any
		if json.Unmarshal(got, &gotSchema) != nil || json.Unmarshal(want, &wantSchema) != nil {
			t.Fatal("invalid input schema")
		}
		got, err = json.Marshal(gotSchema)
		if err != nil {
			t.Fatal(err)
		}
		want, err = json.Marshal(wantSchema)
		if err != nil || string(got) != string(want) {
			t.Fatalf("input schema = %s, want %s (%v)", got, want, err)
		}
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{refToolName, codeToolName, httpToolName}) {
		t.Fatalf("tools = %v", names)
	}
}

func TestMCP_Admission(t *testing.T) {
	t.Parallel()
	t.Run("busy and wait", testBusy)
	t.Run("failed attempt", testFailedAttempt)
	t.Run("late audit latch", testLateLatch)
	t.Run("request rate", testRequestRate)
}

func testBusy(t *testing.T) {
	t.Parallel()
	started, release := make(chan struct{}), make(chan struct{})
	unblock := atomic.Bool{}
	finish := func() {
		if unblock.CompareAndSwap(false, true) {
			close(release)
		}
	}
	var attempts atomic.Int64
	tool := fixtureTool{name: httpToolName, run: func(context.Context, string) (string, error) {
		close(started)
		<-release
		return "ok", nil
	}}
	cfg := configFor(t, tool)
	cfg.Sink = auditFunc(func(audit.Record) error { attempts.Add(1); return nil })
	server := mcpserver.New(cfg)
	p := connect(t, server, nil)
	t.Cleanup(finish)
	p.tool(t, "first", httpToolName, "{}")
	p.await(t, started)
	p.tool(t, "second", httpToolName, "{}")
	requireReply(t, p.response(t, "second"), "cynative mcp: busy, retry shortly", true)
	if n := attempts.Load(); n != 1 {
		t.Fatalf("records while busy = %d, want one attempt", n)
	}
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	server.StopAdmission()
	if err := server.Wait(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Wait error = %v, want deadline exceeded", err)
	}
	p.tool(t, "third", httpToolName, "{}")
	requireRPCError(t, p.response(t, "third"), -32002, "cynative mcp: shutting down")
	waiting := make(chan struct{})
	waited := make(chan error, 1)
	go func() {
		waited <- server.Wait(observedWaitContext{Context: context.WithoutCancel(t.Context()), waiting: waiting})
	}()
	p.await(t, waiting)
	finish()
	requireRPCError(t, p.response(t, "first"), -32002, "cynative mcp: shutting down")
	if err := <-waited; err != nil {
		t.Fatal(err)
	}
	if err := server.Wait(p.ctx); err != nil {
		t.Fatal(err)
	}
}

type observedWaitContext struct {
	context.Context

	waiting chan struct{}
}

func (ctx observedWaitContext) Done() <-chan struct{} {
	close(ctx.waiting)
	return nil
}

func (p peer) await(t *testing.T, ready <-chan struct{}) {
	t.Helper()
	select {
	case <-ready:
	case <-p.ctx.Done():
		t.Fatal(p.ctx.Err())
	}
}

func testFailedAttempt(t *testing.T) {
	t.Parallel()
	var attempts, sends atomic.Int64
	cfg := configFor(t, fixtureTool{name: httpToolName, run: func(context.Context, string) (string, error) {
		sends.Add(1)
		return "", nil
	}})
	cfg.Sink = auditFunc(func(audit.Record) error {
		attempts.Add(1)
		return fmt.Errorf("%w: fixture failure", audit.ErrLog)
	})
	p := connect(t, mcpserver.New(cfg), nil)
	for _, id := range []string{"first", "retry"} {
		p.tool(t, id, httpToolName, "{}")
		requireRPCError(t, p.response(t, id), -32003, "cynative mcp: audit failed")
	}
	if attempts.Load() != 1 || sends.Load() != 0 {
		t.Fatalf("attempts = %d, sends = %d", attempts.Load(), sends.Load())
	}
}

func testLateLatch(t *testing.T) {
	t.Parallel()
	var reject atomic.Bool
	writer := writeFunc(func(p []byte) (int, error) {
		if reject.Load() {
			return 0, io.ErrShortWrite
		}
		return len(p), nil
	})
	cfg := configFor(t, fixtureTool{name: httpToolName, run: func(context.Context, string) (string, error) {
		return "ok", nil
	}})
	gate := workgate.New(cfg.Root, workgate.Config{})
	sink := audit.New(writer, audit.WithAppendSettlement(gate.StartAppend, time.Second))
	cfg.Sink, cfg.StopReason = sink, gate.Reason
	server := mcpserver.New(cfg)
	p := connect(t, server, nil)
	p.tool(t, "parent", httpToolName, "{}")
	requireReply(t, p.response(t, "parent"), "<tool_output tool=\"http_request\">\nok\n</tool_output>", false)
	reject.Store(true)
	if err := sink.Log(audit.Record{
		CallID: "late-child", ParentCallID: "host-call-1", Phase: audit.PhaseResult,
	}); !errors.Is(err, audit.ErrLog) {
		t.Fatalf("late result append = %v", err)
	}
	server.StopAdmission()
	p.tool(t, "next", httpToolName, "{}")
	requireRPCError(t, p.response(t, "next"), -32003, "cynative mcp: audit failed")
}

func testRequestRate(t *testing.T) {
	t.Parallel()
	var checked atomic.Int64
	cfg := configFor(t, fixtureTool{name: httpToolName, run: func(context.Context, string) (string, error) {
		return "admitted without audit", nil
	}})
	cfg.AllowRequest = func() bool { return checked.Add(1) == 1 }
	cfg.Redact = func(text string) string {
		if text == mcpserver.WireRateText || text == mcpserver.BusyText {
			return "[" + text + "]"
		}
		return text
	}
	p := connect(t, mcpserver.New(cfg), nil)
	p.tool(t, "one", httpToolName, "{}")
	requireReply(
		t,
		p.response(t, "one"),
		"<tool_output tool=\"http_request\">\nadmitted without audit\n</tool_output>",
		false,
	)
	p.tool(t, "two", httpToolName, "{}")
	requireReply(t, p.response(t, "two"), "[cynative mcp: busy, retry shortly]", true)
	p.send(t, "list", "tools/list", "{"+latestMeta+"}")
	requireRPCError(t, p.response(t, "list"), -32001, "[cynative mcp: request rate exceeded]")
}

type writeFunc func([]byte) (int, error)

func (f writeFunc) Write(p []byte) (int, error) { return f(p) }

func TestMCP_SDKCancellation(t *testing.T) {
	t.Parallel()
	t.Run("during attempt", func(t *testing.T) {
		t.Parallel()
		testSDKCancel(t, true)
	})
	t.Run("during tool", func(t *testing.T) {
		t.Parallel()
		testSDKCancel(t, false)
	})
}

func testSDKCancel(t *testing.T, duringAttempt bool) {
	t.Helper()
	started, written := make(chan struct{}), make(chan struct{})
	calls := make(chan audit.Record, 2)
	var ran atomic.Bool
	cfg := configFor(t, fixtureTool{name: httpToolName, run: func(ctx context.Context, _ string) (string, error) {
		ran.Store(true)
		if !duringAttempt {
			close(started)
		}
		<-ctx.Done()
		return "partial", ctx.Err()
	}})
	cfg.Sink = auditFunc(func(rec audit.Record) error {
		calls <- rec
		if duringAttempt && rec.Phase == audit.PhaseAttempt {
			close(started)
			<-rec.AdmissionContext.Done()
		}
		return nil
	})
	var events strings.Builder
	diag := mcpserver.NewDiagnostics(&events)
	cfg.Sink = diag.ObserveCalls(cfg.Sink)
	server := mcpserver.New(cfg)
	var nonceCalls atomic.Int64
	mcpserver.WithRedirectsForTest(server, func(ctx context.Context, nonce string) (context.Context, func() string) {
		nonceCalls.Add(1)
		return transport.WithRedirects(ctx, nonce)
	})
	logger := writeFunc(func(data []byte) (int, error) {
		if strings.HasPrefix(string(data), `write: {"jsonrpc":"2.0","id":"cancelled-call",`) {
			close(written)
		}
		return len(data), nil
	})
	p := connect(t, server, func(tr mcp.Transport) mcp.Transport {
		return &mcp.LoggingTransport{Transport: tr, Writer: logger}
	})
	p.tool(t, "cancelled-call", httpToolName, "{}")
	p.await(t, started)
	p.send(t, nil, "notifications/cancelled", `{"requestId":"cancelled-call","reason":"caller cancellation fixture"}`)
	p.await(t, written)
	p.send(t, "list", "tools/list", "{"+latestMeta+"}")
	_ = decodeResult[mcp.ListToolsResult](t, p.response(t, "list"))
	if len(calls) != 2 {
		t.Fatalf("cancelled call wrote %d records, want 2", len(calls))
	}
	attempt, result := <-calls, <-calls
	if attempt.Phase != audit.PhaseAttempt || result.Phase != audit.PhaseResult ||
		result.Outcome != audit.OutcomeCancelled {
		t.Fatalf("attempt = %#v, result = %#v", attempt, result)
	}
	if err := diag.Flush(t.Context()); err != nil || strings.Contains(events.String(), "cancelled-call") ||
		!strings.Contains(
			events.String(),
			"outcome=cancelled reason=cancelled call_id="+result.CallID+" duration_ms=",
		) {
		t.Fatalf("cancelled call diagnostics = %q, %v", events.String(), err)
	}
	if got := nonceCalls.Load(); got != 1 || ran.Load() == duringAttempt {
		t.Fatalf(
			"redirect allocations = %d, ran tool = %t, cancellation during attempt = %t",
			got,
			ran.Load(),
			duringAttempt,
		)
	}
}

type requestKey struct{}

func TestMCP_RequestContextAndRoot(t *testing.T) {
	t.Parallel()
	root, stop := context.WithCancel(t.Context())
	defer stop()
	started := make(chan struct{})
	callerIDs := make(chan any, 1)
	released := make(chan any, 2)
	var records atomic.Int64
	cfg := configFor(t, fixtureTool{name: httpToolName, run: func(ctx context.Context, _ string) (string, error) {
		callerIDs <- ctx.Value(requestKey{})
		close(started)
		<-ctx.Done()
		return "", ctx.Err()
	}})
	cfg.Root = root
	cfg.Sink = auditFunc(func(audit.Record) error { records.Add(1); return nil })
	cfg.RequestContext = func(ctx context.Context, id jsonrpc.ID) (context.Context, func()) {
		ctx = context.WithValue(ctx, requestKey{}, id.Raw())
		if id.Raw() == "already-expired" {
			expired, cancel := context.WithDeadline(ctx, time.Unix(0, 0))
			ctx = expired
			return ctx, func() {
				cancel()
				released <- id.Raw()
			}
		}
		return ctx, func() { released <- id.Raw() }
	}
	server := mcpserver.New(cfg)
	p := connect(t, server, nil)
	p.tool(t, "already-expired", httpToolName, "{}")
	requireRPCError(t, p.response(t, "already-expired"), jsonrpc.CodeInternalError, "context deadline exceeded")
	if len(released) != 1 {
		t.Fatal("middleware did not release the expired request")
	}
	if id := <-released; id != "already-expired" || records.Load() != 0 {
		t.Fatalf("released %q with %d audit records", id, records.Load())
	}

	p.tool(t, "active-request", httpToolName, "{}")
	p.await(t, started)
	if id := <-callerIDs; id != "active-request" {
		t.Fatalf("tool context value = %q", id)
	}
	stop()
	requireRPCError(t, p.response(t, "active-request"), -32002, "cynative mcp: shutting down")
	if len(released) != 1 {
		t.Fatal("middleware did not release the active request")
	}
	if id := <-released; id != "active-request" || records.Load() != 2 {
		t.Fatalf("released %q with %d audit records", id, records.Load())
	}
}

func TestMCP_DeferredTools(t *testing.T) {
	t.Parallel()
	server, p, records, _ := deferredServer(t)
	p.send(t, "list", "tools/list", "{"+latestMeta+"}")
	if res := decodeResult[mcp.ListToolsResult](t, p.response(t, "list")); len(res.Tools) != 1 {
		t.Fatalf("listed %d tools before Publish, want 1", len(res.Tools))
	}

	cancelled := p.fillOnlySlot(t)
	requireRecord(p.ctx, t, records, audit.PhaseAttempt, "")
	p.send(t, nil, "notifications/cancelled", fmt.Sprintf(`{"requestId":%q}`, cancelled))
	requireRecord(p.ctx, t, records, audit.PhaseResult, audit.OutcomeCancelled)
	if err := server.Wait(p.ctx); err != nil {
		t.Fatalf("cancelled call kept its slot: %v", err)
	}

	released := p.fillOnlySlot(t)
	requireRecord(p.ctx, t, records, audit.PhaseAttempt, "")
	server.Publish([]schema.InvokableTool{
		fixtureTool{name: httpToolName, run: func(context.Context, string) (string, error) { return "published", nil }},
	})
	requireReply(t, p.response(t, released), "<tool_output tool=\"http_request\">\npublished\n</tool_output>", false)
	requireRecord(p.ctx, t, records, audit.PhaseResult, audit.OutcomeOK)
}

func TestMCP_DeferredShutdown(t *testing.T) {
	t.Parallel()
	_, p, records, stop := deferredServer(t)
	waiting := p.fillOnlySlot(t)
	requireRecord(p.ctx, t, records, audit.PhaseAttempt, "")
	stop()
	requireRPCError(t, p.response(t, waiting), -32002, "cynative mcp: shutting down")
	requireRecord(p.ctx, t, records, audit.PhaseResult, audit.OutcomeError)
}

// The stop reason is known before the root context is cancelled.
func TestMCP_DeferredStopBeforePublish(t *testing.T) {
	t.Parallel()
	var stopped atomic.Bool
	server, p, records, _ := deferredServer(t, func(cfg *mcpserver.ServerConfig) {
		cfg.StopReason = func() error {
			if stopped.Load() {
				return workgate.ErrShutdown
			}
			return nil
		}
	})
	waiting := p.fillOnlySlot(t)
	requireRecord(p.ctx, t, records, audit.PhaseAttempt, "")
	stopped.Store(true)
	server.Publish([]schema.InvokableTool{
		fixtureTool{name: httpToolName, run: func(context.Context, string) (string, error) {
			t.Error("ran a tool after the stop")
			return "", nil
		}},
	})
	requireRPCError(t, p.response(t, waiting), -32002, "cynative mcp: shutting down")
	requireRecord(p.ctx, t, records, audit.PhaseResult, audit.OutcomeError)
}

func TestMCP_DeferredMissingTool(t *testing.T) {
	t.Parallel()
	server, p, records, _ := deferredServer(t)
	server.Publish(nil)
	p.tool(t, "call", httpToolName, "{}")
	requireReply(t, p.response(t, "call"), "<tool_output tool=\"http_request\">\n"+
		"Error executing tool \"http_request\": cynative mcp: tool unavailable\n</tool_output>", true)
	requireRecord(p.ctx, t, records, audit.PhaseAttempt, "")
	requireRecord(p.ctx, t, records, audit.PhaseResult, audit.OutcomeError)
}

// deferredServer connects to a server with one slot and one listed tool, and
// reports its audit records. Running the listed definition fails the test.
func deferredServer(t *testing.T, change ...func(*mcpserver.ServerConfig)) (
	*mcpserver.Server, peer, <-chan audit.Record, context.CancelFunc,
) {
	t.Helper()
	root, stop := context.WithCancel(t.Context())
	t.Cleanup(stop)
	cfg := configFor(t, fixtureTool{name: httpToolName, run: func(context.Context, string) (string, error) {
		t.Error("ran a listed definition")
		return "", nil
	}})
	const maxRecords = 8
	records := make(chan audit.Record, maxRecords)
	cfg.Root, cfg.Deferred = root, true
	cfg.Sink = auditFunc(func(rec audit.Record) error { records <- rec; return nil })
	for _, apply := range change {
		apply(&cfg)
	}
	server := mcpserver.New(cfg)

	return server, connect(t, server, nil), records, stop
}

func requireRecord(ctx context.Context, t *testing.T, records <-chan audit.Record, phase, outcome string) {
	t.Helper()
	select {
	case rec := <-records:
		if rec.Phase != phase || rec.Outcome != outcome {
			t.Fatalf("record = %s %q, want %s %q", rec.Phase, rec.Outcome, phase, outcome)
		}
	case <-ctx.Done():
		t.Fatalf("missing %s record", phase)
	}
}

// fillOnlySlot sends two calls to a server with one slot. The busy reply to one
// shows that the other holds the slot. It returns the ID of the call that waits.
func (p peer) fillOnlySlot(t *testing.T) string {
	t.Helper()
	ids := []string{rand.Text(), rand.Text()}
	for _, id := range ids {
		p.tool(t, id, httpToolName, "{}")
	}
	busy, ok := p.receive(t).(*jsonrpc.Response)
	if !ok {
		t.Fatal("expected a busy reply")
	}
	requireReply(t, busy, "cynative mcp: busy, retry shortly", true)
	if busy.ID.Raw() == ids[0] {
		return ids[1]
	}
	return ids[0]
}

type connectFunc func(context.Context) (mcp.Connection, error)

func (f connectFunc) Connect(ctx context.Context) (mcp.Connection, error) { return f(ctx) }

func TestMCP_SessionLifecycle(t *testing.T) {
	t.Parallel()
	srv := mcpserver.New(configFor(t))
	broken := connectFunc(func(context.Context) (mcp.Connection, error) {
		return nil, errors.New("private SDK error")
	})
	if err := srv.Run(t.Context(), broken); err == nil || err.Error() != "cynative mcp: session failed" {
		t.Fatalf("Run error = %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := srv.Run(ctx, broken); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run error = %v, want context cancellation", err)
	}
}

func TestMCP_SubscriptionsListen(t *testing.T) {
	t.Parallel()
	p := connect(t, mcpserver.New(configFor(t)), nil)
	p.send(t, "listen", "subscriptions/listen", "{"+latestMeta+
		`,"notifications":{"toolsListChanged":true,"promptsListChanged":true,"resourcesListChanged":true}}`)
	msg := p.receive(t)
	req, ok := msg.(*jsonrpc.Request)
	if !ok || req.Method != "notifications/subscriptions/acknowledged" {
		t.Fatalf("ack = %#v", msg)
	}
	var ack mcp.SubscriptionsAcknowledgedParams
	if err := json.Unmarshal(req.Params, &ack); err != nil {
		t.Fatal(err)
	}
	if ack.Notifications.ToolsListChanged || ack.Notifications.PromptsListChanged ||
		ack.Notifications.ResourcesListChanged || len(ack.Notifications.ResourceSubscriptions) != 0 {
		t.Fatalf("subscriptions ack = %#v", ack.Notifications)
	}
	_ = decodeResult[mcp.SubscriptionsListenResult](t, p.response(t, "listen"))
}

func TestMCP_ConnectBoundary(t *testing.T) {
	t.Parallel()
	srv := mcpserver.New(configFor(t))
	serverTransport, clientTransport := mcp.NewInMemoryTransports()
	session, err := srv.Connect(t.Context(), serverTransport)
	if err != nil || session == nil {
		t.Fatalf("Connect = %v, %v", session, err)
	}
	client, err := clientTransport.Connect(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if closeErr := session.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if waitErr := session.Wait(); waitErr != nil {
		t.Fatal(waitErr)
	}
}

func TestMCP_ConnectCleanStops(t *testing.T) {
	t.Parallel()
	for _, want := range []error{io.EOF, context.Canceled, workgate.ErrShutdown} {
		t.Run(want.Error(), func(t *testing.T) {
			t.Parallel()
			srv := mcpserver.New(configFor(t))
			tr := connectFunc(func(context.Context) (mcp.Connection, error) { return nil, want })
			if session, err := srv.Connect(t.Context(), tr); session != nil || !errors.Is(err, want) {
				t.Fatalf("Connect = %v, %v, want %v", session, err, want)
			}
		})
	}
}

func TestMCP_UnexpectedAuditFailureStopsSession(t *testing.T) {
	t.Parallel()

	var server *mcpserver.Server
	stops := make(chan error, 2)
	cfg := configFor(t, fixtureTool{name: httpToolName, run: func(context.Context, string) (string, error) {
		return "ok", nil
	}})
	cfg.Sink = auditFunc(func(rec audit.Record) error {
		if rec.Phase == audit.PhaseResult {
			return io.ErrShortWrite
		}
		return nil
	})
	cfg.OnStop = func(err error) {
		server.StopAdmission()
		stops <- err
	}
	server = mcpserver.New(cfg)
	p := connect(t, server, nil)
	for _, id := range []string{"initial", "retry"} {
		p.tool(t, id, httpToolName, "{}")
		requireRPCError(t, p.response(t, id), -32003, "cynative mcp: audit failed")
	}
	if len(stops) != 1 || !errors.Is(<-stops, audit.ErrLog) {
		t.Fatal("expected one fixed audit stop")
	}
}

func TestMCP_ConcurrentCallsAndDrain(t *testing.T) {
	t.Parallel()

	const limit = 2
	start := make(chan struct{}, limit)
	first, second := make(chan struct{}), make(chan struct{})
	cfg := configFor(t, fixtureTool{name: httpToolName, run: func(ctx context.Context, args string) (string, error) {
		unblock := first
		if strings.Contains(args, "second") {
			unblock = second
		}
		start <- struct{}{}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-unblock:
			return "ok", nil
		}
	}})
	cfg.MaxActive = limit
	var events strings.Builder
	cfg.Diagnostics = mcpserver.NewDiagnostics(&events)
	cfg.Sink = cfg.Diagnostics.ObserveCalls(nil)
	server := mcpserver.New(cfg)
	p := connect(t, server, nil)
	p.tool(t, "first", httpToolName, "{}")
	p.tool(t, "second", httpToolName, `{"value":"second"}`)
	p.await(t, start)
	p.await(t, start)
	p.tool(t, "third", httpToolName, "{}")
	busy := requireReply(t, p.response(t, "third"), mcpserver.BusyText, true)
	const key = "io.github.cynative/callId"
	if busy.Meta[key] != nil || busy.Meta["io.github.cynative/script"] != nil {
		t.Fatal("busy response has execution metadata")
	}
	close(first)
	const text = "<tool_output tool=\"http_request\">\nok\n</tool_output>"
	a := requireReply(t, p.response(t, "first"), text, false)

	expired, cancel := context.WithCancel(t.Context())
	cancel()
	if !errors.Is(server.Wait(expired), context.Canceled) {
		t.Fatal("drain finished with the second tool still running")
	}
	close(second)
	b := requireReply(t, p.response(t, "second"), text, false)
	server.StopAdmission()
	if err := server.Wait(p.ctx); err != nil {
		t.Fatal(err)
	}
	if err := cfg.Diagnostics.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if a.Meta[key] == b.Meta[key] || strings.Count(events.String(), " call_id=") != 2 ||
		!strings.Contains(events.String(), "slot_busy=1 rate_limited=0 dropped=0") {
		t.Fatalf("unexpected completion events %q", events.String())
	}
	for _, reply := range []mcp.CallToolResult{a, b} {
		id, _ := reply.Meta[key].(string)
		if !strings.HasPrefix(id, "host-call-") || !strings.Contains(events.String(), "call_id="+id+" duration_ms=") {
			t.Fatal("missing server-generated call ID")
		}
	}
}
