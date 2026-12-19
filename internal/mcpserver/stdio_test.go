package mcpserver_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/mcpserver"
)

const (
	initLegacy  = `{"jsonrpc":"2.0","id":"init","method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}}`
	initNotice  = `{"jsonrpc":"2.0","method":"notifications/initialized"}`
	pingOne     = `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	pingTwo     = `{"jsonrpc":"2.0","id":2,"method":"ping"}`
	resultOne   = `{"jsonrpc":"2.0","id":1,"result":{"unchanged" : [ "<", 1e2 ]}}`
	notice      = `{"jsonrpc":"2.0","method":"notifications/ignored"}`
	discover    = `{"jsonrpc":"2.0","id":"discovery","method":"server/discover","params":{` + latestMeta + `}}`
	badDiscover = `{"jsonrpc":"2.0","id":"discovery","method":"server/discover"}`
)

type stdoutBarrier struct {
	release <-chan struct{}
	started chan struct{}
	frames  []string
}

func (w *stdoutBarrier) Write(p []byte) (int, error) {
	if w.release != nil {
		close(w.started)
		<-w.release
		w.release = nil
	}
	w.frames = append(w.frames, string(p))
	return len(p), nil
}

type stdioPeer struct {
	adapter *mcpserver.Stdio
	in      *io.PipeWriter
	out     *stdoutBarrier
	stop    chan error
}

func newStdioPeer(t *testing.T, cfg mcpserver.StdioConfig, out *stdoutBarrier) stdioPeer {
	t.Helper()
	if out == nil {
		out = new(stdoutBarrier)
	}
	in, peer := io.Pipe()
	stopped := make(chan error, 1)
	cfg.OnStop = func(err error) { stopped <- err }
	adapter := mcpserver.NewStdio(in, out, cfg)
	adapter.Start()
	t.Cleanup(func() {
		if err := peer.Close(); err != nil {
			t.Error(err)
		}
		if err := adapter.Close(); err != nil {
			t.Error(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), peerTimeout)
		defer cancel()
		if err := adapter.Drain(ctx); err != nil {
			t.Error(err)
		}
	})
	return stdioPeer{adapter: adapter, in: peer, out: out, stop: stopped}
}

func (p stdioPeer) send(t *testing.T, frame string) {
	t.Helper()
	if _, err := io.WriteString(p.in, frame+"\n"); err != nil {
		t.Fatal(err)
	}
	synctest.Wait()
}

func (p stdioPeer) read(t *testing.T) string {
	t.Helper()
	buf := make([]byte, 4096)
	n, err := p.adapter.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	return string(buf[:n])
}

func (p stdioPeer) write(t *testing.T, frame string) {
	t.Helper()
	frame += "\n"
	if n, err := p.adapter.Write([]byte(frame)); err != nil || n != len(frame) {
		t.Fatalf("Write = %d, %v", n, err)
	}
	synctest.Wait()
}

func (p stdioPeer) serve(t *testing.T, cfg mcpserver.ServerConfig) *mcpserver.Server {
	t.Helper()
	override := cfg.RequestContext
	cfg.RequestContext = p.adapter.RequestContext
	if override != nil {
		cfg.RequestContext = func(ctx context.Context, id jsonrpc.ID) (context.Context, func()) {
			linked, release := p.adapter.RequestContext(ctx, id)
			request, cleanup := override(linked, id)
			return request, func() {
				cleanup()
				release()
			}
		}
	}
	srv := mcpserver.New(cfg)
	done := make(chan error, 1)
	go func() { done <- srv.Run(t.Context(), p.adapter.Transport()) }()
	t.Cleanup(func() {
		if err := p.adapter.Close(); err != nil {
			t.Error(err)
		}
		<-done
	})
	synctest.Wait()
	return srv
}

func (p stdioPeer) expectStop(t *testing.T, diagnostic string) {
	t.Helper()
	synctest.Wait()
	select {
	case err := <-p.stop:
		if diagnostic == "" && err == nil {
			return
		}
		if err == nil || err.Error() != diagnostic {
			t.Fatalf("OnStop = %v, want %q", err, diagnostic)
		}
	default:
		t.Fatalf("missing stop for %q", diagnostic)
	}
}

func (p stdioPeer) lastReply(t *testing.T) *jsonrpc.Response {
	t.Helper()
	if len(p.out.frames) == 0 {
		t.Fatal("missing reply")
	}
	msg, err := jsonrpc.DecodeMessage([]byte(p.out.frames[len(p.out.frames)-1]))
	if err != nil {
		t.Fatal(err)
	}
	resp, ok := msg.(*jsonrpc.Response)
	if !ok {
		t.Fatalf("expected reply, got %T", msg)
	}
	return resp
}

func (p stdioPeer) counts(t *testing.T, pending, reserved int) {
	t.Helper()
	if a, b := mcpserver.PendingCount(p.adapter), mcpserver.ReservedCount(p.adapter); a != pending || b != reserved {
		t.Fatalf("pending/reserved = %d/%d, want %d/%d", a, b, pending, reserved)
	}
}

func cancelled(id string) string {
	return `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":` + id + `}}`
}

func TestMCP_StdioPump(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		out := &stdoutBarrier{release: release, started: make(chan struct{})}
		p := newStdioPeer(t, mcpserver.StdioConfig{}, out)
		defer close(release)
		p.send(t, pingOne)
		p.send(t, pingTwo)
		p.send(t, cancelled("2"))
		if got := p.read(t); got != pingOne+"\n" {
			t.Fatalf("delivered %q", got)
		}
		id, idErr := jsonrpc.MakeID("active")
		if idErr != nil {
			t.Fatal(idErr)
		}
		p.send(t, strings.Replace(pingOne, `"id":1`, `"id":"active"`, 1))
		p.read(t)
		ctx, done := p.adapter.RequestContext(t.Context(), id)
		defer done()
		p.write(t, resultOne)
		<-out.started
		p.write(t, notice)
		p.send(t, cancelled(`"active"`))
		if !errors.Is(ctx.Err(), context.Canceled) {
			t.Fatalf("request context = %v", ctx.Err())
		}
		if err := p.in.Close(); err != nil {
			t.Fatal(err)
		}
		p.expectStop(t, "")
		p.counts(t, 0, 1)
		ctxDrain, cancelDrain := context.WithTimeout(t.Context(), time.Millisecond)
		defer cancelDrain()
		if err := p.adapter.Drain(ctxDrain); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Drain = %v", err)
		}
	})
}

func TestMCP_StdioStartupEOF(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		p := newStdioPeer(t, mcpserver.StdioConfig{}, nil)
		p.adapter.Start()
		p.send(t, initLegacy)
		p.counts(t, 1, 0)
		if err := p.in.Close(); err != nil {
			t.Fatal(err)
		}
		p.expectStop(t, "")
		p.counts(t, 0, 0)
		p.serve(t, configFor(t))
		if len(p.out.frames) != 0 {
			t.Fatalf("startup EOF produced %q", p.out.frames)
		}
	})
}

func TestMCP_StdioPending(t *testing.T) {
	t.Parallel()
	for _, version := range []string{legacyVersion, latestVersion} {
		t.Run(version, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				testCancellationBurst(t, version)
			})
		})
	}
	for _, queued := range []bool{false, true} {
		t.Run(fmt.Sprintf("queued=%v", queued), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				release := make(chan struct{})
				p := newStdioPeer(
					t,
					mcpserver.StdioConfig{},
					&stdoutBarrier{release: release, started: make(chan struct{})},
				)
				defer close(release)
				p.send(t, pingOne)
				p.read(t)
				if queued {
					p.write(t, resultOne)
					p.counts(t, 0, 1)
				}
				p.send(t, pingOne)
				p.expectStop(t, "cynative mcp: duplicate request ID")
				var one [1]byte
				if n, err := p.adapter.Read(one[:]); n != 0 || !errors.Is(err, io.EOF) {
					t.Fatalf("Read after duplicate = %d, %v", n, err)
				}
			})
		})
	}
	t.Run("reuse after flush", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			p := newStdioPeer(t, mcpserver.StdioConfig{}, nil)
			p.send(t, pingOne)
			p.read(t)
			p.write(t, resultOne)
			p.counts(t, 0, 0)
			p.send(t, pingOne)
			if got := p.read(t); got != pingOne+"\n" {
				t.Fatalf("ID reuse = %q", got)
			}
		})
	})
}

func testCancellationBurst(t *testing.T, version string) {
	t.Helper()
	p := newStdioPeer(t, mcpserver.StdioConfig{AllowRequest: func() bool { return true }}, nil)
	var calls, records atomic.Int64
	cfg := configFor(t, fixtureTool{name: httpToolName, run: func(ctx context.Context, _ string) (string, error) {
		calls.Add(1)
		<-ctx.Done()
		return "", ctx.Err()
	}})
	cfg.Sink = auditFunc(func(audit.Record) error { records.Add(1); return nil })
	p.serve(t, cfg)
	if version == legacyVersion {
		p.send(t, strings.ReplaceAll(initLegacy, "2025-03-26", version))
		p.send(t, initNotice)
	} else {
		p.send(t, discover)
	}
	before := len(p.out.frames)
	// Use more unique IDs than the pending table holds.
	for i := range 65 {
		id := strconv.Itoa(i)
		request := `{"jsonrpc":"2.0","id":%s,"method":"tools/call","params":{"name":"http_request","arguments":{}%s}}`
		var meta string
		if version == latestVersion {
			meta = "," + latestMeta
		}
		p.send(t, fmt.Sprintf(request, id, meta))
		p.send(t, cancelled(id))
		p.counts(t, 0, 0)
	}
	if calls.Load() != 65 || records.Load() != 130 || len(p.out.frames) != before {
		t.Fatalf(
			"calls = %d, audit records = %d, reply frames = %d",
			calls.Load(),
			records.Load(),
			len(p.out.frames)-before,
		)
	}
}

func TestMCP_StdioLegacyBatch(t *testing.T) {
	t.Parallel()
	t.Run("filtered replies", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			p := newStdioPeer(t, mcpserver.StdioConfig{}, nil)
			p.send(t, initLegacy)
			p.read(t)
			p.write(t, `{"jsonrpc":"2.0","id":"init","result":{"protocolVersion":"2025-03-26"}}`)
			batch := "[" + pingOne + "," + pingTwo + "]"
			p.send(t, batch)
			if got := p.read(t); got != batch+"\n" {
				t.Fatalf("forwarded %q", got)
			}
			p.counts(t, 2, 0)
			p.send(t, cancelled("2"))
			p.counts(t, 2, 0)
			p.write(t, "["+strings.Replace(resultOne, `"id":1`, `"id":2`, 1)+","+resultOne+"]")
			if got := p.out.frames[1]; got != "["+resultOne+"]\n" {
				t.Fatalf("batch reply = %q", got)
			}
			p.counts(t, 0, 0)
			p.send(t, "["+pingTwo+"]")
			p.read(t)
			p.send(t, cancelled("2"))
			p.write(t, "["+strings.Replace(resultOne, `"id":1`, `"id":2`, 1)+"]")
			if len(p.out.frames) != 2 {
				t.Fatalf("all-cancelled batch wrote %q", p.out.frames[2:])
			}
			p.counts(t, 0, 0)
		})
	})
	t.Run("discovery and revision latch", testStdioBatchRevisions)
}

func testStdioBatchRevisions(t *testing.T) {
	t.Parallel()
	tests := []batchRevisionCase{
		{name: "before init"},
		{name: "before init reply", version: "2025-03-26", pipeline: true},
		{name: "2025-11-25", version: legacyVersion},
		{name: "2025-06-18", version: "2025-06-18"},
		{name: "2025-03-26", version: "2025-03-26", allowed: true},
		{name: "2024-11-05", version: "2024-11-05", allowed: true},
		{name: "modern without initialize", singleton: discover},
		{name: "modern member", version: "2025-03-26", batch: "[" + discover + "]"},
		{name: "repeated metadata", version: "2025-03-26", batch: "[" +
			strings.Replace(discover, latestMeta, latestMeta+`,"_meta":{}`, 1) + "]"},
		{name: "2025-06-18 member", version: "2025-03-26", batch: "[" + modernList(1, "2025-06-18") + "]"},
		{name: "initialize member", version: "2025-03-26", batch: "[" + initLegacy + "]"},
		{name: "after discover", version: "2025-03-26", singleton: discover},
		{name: "behind discover", version: "2025-03-26", singleton: discover, pipeline: true},
		{name: "errored discover", version: "2025-03-26", singleton: badDiscover},
		{
			name:            "rate-refused discover",
			version:         "2025-03-26",
			singleton:       discover,
			refuseDiscovery: true,
			allowed:         true,
		},
		{name: "later legacy metadata", version: "2025-03-26", singleton: modernList(10, "2025-06-18")},
	}
	for _, tc := range tests {
		for _, rate := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/rate=%v", tc.name, rate), func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					tc.check(t, rate)
				})
			})
		}
	}
}

type batchRevisionCase struct {
	name            string
	version         string
	singleton       string
	batch           string
	pipeline        bool
	refuseDiscovery bool
	allowed         bool
}

func (tc batchRevisionCase) check(t *testing.T, rate bool) {
	t.Helper()
	var refuse bool
	p := newStdioPeer(t, mcpserver.StdioConfig{AllowRequest: func() bool { return !refuse }}, nil)
	if !tc.pipeline {
		p.serve(t, configFor(t))
	}
	tc.initialize(t, p)
	if tc.singleton != "" {
		refuse = tc.refuseDiscovery
		p.send(t, tc.singleton)
		switch {
		case tc.refuseDiscovery:
			requireRPCError(t, p.lastReply(t), mcpserver.CodeWireRate, mcpserver.WireRateText)
		case tc.singleton == badDiscover:
			requireRPCError(t, p.lastReply(t), jsonrpc.CodeMethodNotFound, "method not found")
		case tc.singleton == discover && !tc.pipeline:
			reply := p.lastReply(t)
			if reply.Error != nil || !bytes.Contains(reply.Result, []byte(latestVersion)) {
				t.Fatalf("discovery reply = %+v", reply)
			}
		}
	}

	refuse = rate
	batch := tc.batch
	if batch == "" {
		batch = "[" + pingOne + "]"
	}
	p.send(t, batch)
	if !tc.allowed {
		p.expectStop(t, "cynative mcp: invalid stdio frame")
		return
	}
	if len(p.out.frames) == 0 {
		t.Fatal("accepted batch did not receive a response")
	}
	last := p.out.frames[len(p.out.frames)-1]
	if !strings.HasPrefix(last, "[") || strings.Contains(last, mcpserver.WireRateText) != rate {
		t.Fatalf("batch response = %q", last)
	}
}

func (tc batchRevisionCase) initialize(t *testing.T, p stdioPeer) {
	t.Helper()
	if tc.version == "" {
		return
	}
	p.send(t, strings.ReplaceAll(initLegacy, "2025-03-26", tc.version))
	switch {
	case !tc.pipeline:
		checkNegotiated(t, p.lastReply(t), tc.version)
		p.send(t, initNotice)
	default:
		p.read(t)
		if tc.singleton != "" {
			p.write(t, initReply)
		}
	}
}

func checkNegotiated(t *testing.T, reply *jsonrpc.Response, version string) {
	t.Helper()
	var result mcp.InitializeResult
	if err := json.Unmarshal(reply.Result, &result); err != nil || result.ProtocolVersion != version {
		t.Fatalf("initialize selected %q, wanted %q (%v)", result.ProtocolVersion, version, err)
	}
}

func modernList(id int, revision string) string {
	return fmt.Sprintf(
		`{"jsonrpc":"2.0","id":%d,"method":"tools/list","params":{%s}}`,
		id, strings.ReplaceAll(latestMeta, latestVersion, revision),
	)
}

func TestMCP_StdioLimits(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		limits     mcpserver.StdioLimits
		diagnostic string
		frame      string
	}{
		{"frame", mcpserver.StdioLimits{FrameBytes: 15}, "cynative mcp: stdio frame limit exceeded", pingOne},
		{"inbound frames", mcpserver.StdioLimits{InFrames: 1}, "cynative mcp: stdio inbound buffer limit exceeded", pingTwo},
		{"inbound bytes", mcpserver.StdioLimits{InBytes: len(pingOne) + 1}, "cynative mcp: stdio inbound buffer limit exceeded", pingTwo},
		{"pending", mcpserver.StdioLimits{Pending: 1}, "cynative mcp: stdio pending request limit exceeded", pingTwo},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				p := newStdioPeer(t, mcpserver.StdioConfig{Limits: tc.limits}, nil)
				if tc.name != "frame" {
					p.send(t, pingOne)
				}
				p.send(t, tc.frame)
				p.expectStop(t, tc.diagnostic)
				p.counts(t, 0, 0)
			})
		})
	}
}

func TestMCP_StdioUnterminatedLimit(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		p := newStdioPeer(t, mcpserver.StdioConfig{
			Limits: mcpserver.StdioLimits{FrameBytes: len(pingOne)},
		}, nil)
		if _, err := io.WriteString(p.in, pingOne); err != nil {
			t.Fatal(err)
		}
		p.expectStop(t, "cynative mcp: stdio frame limit exceeded")
	})
}

func TestMCP_StdioEnvelope(t *testing.T) {
	t.Parallel()
	for _, frame := range []string{
		`{"jsonrpc":"2.0","id":"\ud800","method":"ping"}`,
		`{"jsonrpc":"2.0","id":"\udfff","method":"ping"}`,
		"", "{", "{} {}", "null", "[]", "[{}]", "[[]]", `{"jsonrpc":"2.0","method":1}`,
		`{"jsonrpc":"2.0","id":1.0,"method":"ping"}`, `{"jsonrpc":"2.0","id":1e0,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":9223372036854775808,"method":"ping"}`, `{"jsonrpc":"2.0","id":null,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":{},"method":"ping"}`, `{"jsonrpc":"2.0","id":true,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":1,"\u0069d":2,"method":"ping"}`, `{"jsonrpc":"2.0","method":"ping","method":"ping"}`,
		`{"jsonrpc":"2.0","jsonrpc":"2.0","method":"ping"}`, `{"jsonrpc":"2.0","params":{},"params":[]}`,
		`{"jsonrpc":"2.0","result":{},"result":[]}`, `{"jsonrpc":"2.0","error":{},"error":{}}`,
	} {
		t.Run(fmt.Sprintf("%q", frame), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				p := newStdioPeer(
					t,
					mcpserver.StdioConfig{Redact: func(s string) string { return "redacted: " + s }},
					nil,
				)
				p.send(t, frame)
				p.expectStop(t, "redacted: cynative mcp: invalid stdio frame")
			})
		})
	}
	t.Run("drop and rebuild", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			p := newStdioPeer(t, mcpserver.StdioConfig{}, nil)
			for range 70 {
				p.send(t, notice)
				p.send(t, resultOne)
			}
			p.counts(t, 0, 0)
			p.send(t, initNotice)
			p.send(t, initNotice)
			p.send(
				t,
				`{ "jsonrpc":"2.0","id":9007199254740993,"method":"ping","Method":"ignored","params":{ "note" : [1, 2], "html":"<"},"OP":"discard"}`,
			)
			if got := p.read(t); got != initNotice+"\n" {
				t.Fatalf("initialized = %q", got)
			}
			want := `{"jsonrpc":"2.0","id":9007199254740993,"method":"ping","params":{ "note" : [1, 2], "html":"<"}}` + "\n"
			if got := p.read(t); got != want {
				t.Fatalf("rebuilt frame = %q", got)
			}
			p.counts(t, 1, 0)
		})
	})
}

func TestMCP_StdioWrite(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		p := newStdioPeer(t, mcpserver.StdioConfig{Redact: func(s string) string { return "redacted: " + s }}, nil)
		p.send(t, pingOne)
		p.read(t)
		p.write(t, resultOne)
		if got := p.out.frames[0]; got != resultOne+"\n" {
			t.Fatalf("result changed: %s", got)
		}
		p.serve(t, configFor(t))
		p.send(t, modernList(2, "2031-01-01"))
		reply := p.lastReply(t)
		var rpc *jsonrpc.Error
		if !errors.As(reply.Error, &rpc) || rpc.Code != mcp.CodeUnsupportedProtocolVersion ||
			rpc.Message != "redacted: unsupported protocol version" {
			t.Fatalf("version mismatch error = %v", reply.Error)
		}
		const want = `{"supported":["2026-07-28","2025-11-25","2025-06-18","2025-03-26","2024-11-05"],` +
			`"requested":"2031-01-01"}`
		if string(rpc.Data) != want {
			t.Fatalf("version mismatch data = %s", rpc.Data)
		}
		p.send(t, modernList(3, latestVersion))
		retry := p.lastReply(t)
		if retry.ID.Raw() != int64(3) || decodeResult[mcp.ListToolsResult](t, retry).Tools == nil {
			t.Fatalf("tools/list retry = %#v", retry)
		}
	})
	t.Run("stdout failure", testStdioStdoutErrors)
}

func TestMCP_StdioVersionErrorFields(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		p := newStdioPeer(t, mcpserver.StdioConfig{}, nil)
		for _, requested := range []string{`"private"`, `"2031-02-29"`, `42`, `"2031-01-01","requested":"2032-01-01"`} {
			p.send(t, pingOne)
			p.read(t)
			p.write(t, `{"jsonrpc":"2.0","id":1,"error":{"code":-32022,"message":"private","data":{`+
				`"supported":["2026-07-28"],"extra":"private","requested":`+requested+`}}}`)
			rpc, ok := errors.AsType[*jsonrpc.Error](p.lastReply(t).Error)
			if !ok || rpc.Message != "unsupported protocol version" ||
				string(rpc.Data) != `{"supported":["2026-07-28"]}` {
				t.Fatalf("unexpected version error for %s: %#v", requested, rpc)
			}
		}
	})
}

func testStdioStdoutErrors(t *testing.T) {
	t.Parallel()
	for _, stdoutErr := range []error{nil, errors.New("private write error")} {
		t.Run(fmt.Sprint(stdoutErr), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				stopped := make(chan error, 1)
				in, peer := io.Pipe()
				defer peer.Close()
				s := mcpserver.NewStdio(
					in,
					writeFunc(func([]byte) (int, error) { return 0, stdoutErr }),
					mcpserver.StdioConfig{
						OnStop: func(err error) { stopped <- err },
					},
				)
				s.Start()
				if _, err := s.Write([]byte(notice + "\n")); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				if err := <-stopped; err == nil || err.Error() != "cynative mcp: stdout write failed" {
					t.Fatalf("OnStop = %v", err)
				}
				if _, err := s.Write([]byte(notice + "\n")); err == nil {
					t.Fatal("Write after failure succeeded")
				}
			})
		})
	}
}

func TestMCP_WireRate(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var took int
		p := newStdioPeer(t, mcpserver.StdioConfig{
			AllowRequest: func() bool { took++; return took == 1 || took == 3 },
			Redact:       func(text string) string { return "redacted: " + text },
		}, nil)
		cfg := configFor(t)
		var audits atomic.Int64
		cfg.Sink = auditFunc(func(audit.Record) error { audits.Add(1); return nil })
		p.serve(t, cfg)

		p.send(t, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
		requireRPCError(t, p.lastReply(t), jsonrpc.CodeInvalidRequest, "redacted: invalid request")
		p.send(t, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
		requireRPCError(t, p.lastReply(t), mcpserver.CodeWireRate, "redacted: "+mcpserver.WireRateText)
		p.send(t, initLegacy)
		checkNegotiated(t, p.lastReply(t), "2025-03-26")
		p.send(t, initNotice)

		for _, req := range []string{
			`{"jsonrpc":"2.0","id":4,"method":"unknown-secret"}`,
			`{"jsonrpc":"2.0","id":5,"method":"tools/list","params":["wrong"]}`,
			modernList(6, "2031-01-01"),
		} {
			p.send(t, req)
			requireRPCError(t, p.lastReply(t), mcpserver.CodeWireRate, "redacted: "+mcpserver.WireRateText)
		}
		// The last handshake revision forbids batching but still uses legacy results.
		for _, req := range []string{
			`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":"wrong"}`,
			`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"code_execution",` +
				strings.Replace(latestMeta, latestVersion, legacyVersion, 1) + `}}`,
		} {
			p.send(t, req)
			legacy := p.lastReply(t)
			requireReply(t, legacy, "redacted: "+mcpserver.BusyText, true)
			if bytes.Contains(legacy.Result, []byte(`"resultType"`)) {
				t.Fatalf("legacy result = %s", legacy.Result)
			}
		}
		if audits.Load() != 0 || took != 8 {
			t.Fatalf("audits = %d, charges = %d", audits.Load(), took)
		}
	})
}

func TestMCP_StdioModernBusy(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var events strings.Builder
		d := mcpserver.NewDiagnostics(&events)
		var allow bool
		p := newStdioPeer(t, mcpserver.StdioConfig{
			AllowRequest: func() bool { return allow },
			Diagnostics:  d,
		}, nil)
		var calls, records int
		cfg := configFor(t, fixtureTool{name: codeToolName, run: func(context.Context, string) (string, error) {
			calls++
			return "ok", nil
		}})
		cfg.Diagnostics = d
		cfg.Sink = auditFunc(func(audit.Record) error { records++; return nil })
		srv := p.serve(t, cfg)
		const call = `{"jsonrpc":"2.0","id":"%s","method":"tools/call","params":{` +
			`"name":"code_execution","arguments":{},` + latestMeta + `}}`
		checkBusy := func(id string) {
			t.Helper()
			p.send(t, fmt.Sprintf(call, id))
			reply := p.lastReply(t)
			busy := requireReply(t, reply, mcpserver.BusyText, true)
			wire := decodeResult[struct {
				ResultType string `json:"resultType"`
			}](t, reply)
			_, hasID := busy.Meta["io.github.cynative/callId"]
			_, hasScript := busy.Meta["io.github.cynative/script"]
			if reply.ID.Raw() != id || wire.ResultType != "complete" || hasID || hasScript || calls != 0 ||
				records != 0 {
				t.Fatalf("%s refusal = %s, calls = %d, records = %d", id, reply.Result, calls, records)
			}
		}
		checkBusy("rate")
		allow = true
		release, err := mcpserver.AdmitForTest(t.Context(), srv)
		if err != nil {
			t.Fatal(err)
		}
		checkBusy("slot")
		release()

		p.send(t, fmt.Sprintf(call, "retry"))
		retry := p.lastReply(t)
		result := decodeResult[mcp.CallToolResult](t, retry)
		if retry.ID.Raw() != "retry" || result.IsError || result.Meta["io.github.cynative/callId"] != "host-call-1" ||
			calls != 1 || records != 2 {
			t.Fatalf("retry = %s, calls = %d, records = %d", retry.Result, calls, records)
		}
		const want = "cynative mcp: counters slot_busy=0 rate_limited=1 dropped=0\n" +
			"cynative mcp: counters slot_busy=1 rate_limited=0 dropped=0\n"
		if flushErr := d.Flush(t.Context()); flushErr != nil || events.String() != want {
			t.Fatalf("refusal diagnostics = %q, %v", events.String(), flushErr)
		}
	})
}

const initReply = `{"jsonrpc":"2.0","id":"init","result":{"protocolVersion":"2025-03-26"}}`

func (p stdioPeer) observeLegacyInit(t *testing.T) {
	t.Helper()
	p.send(t, initLegacy)
	p.read(t)
	p.write(t, initReply)
}

func TestMCP_StdioLegacyReplyAfterDiscovery(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		p := newStdioPeer(t, mcpserver.StdioConfig{}, nil)
		p.send(t, discover)
		p.read(t)
		p.write(t, `{"jsonrpc":"2.0","id":"discovery","result":{}}`)
		p.observeLegacyInit(t)
		p.send(t, "["+pingOne+"]")
		p.expectStop(t, "cynative mcp: invalid stdio frame")
	})
}

func TestMCP_StdioMixedBatch(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var charged, records int
		p := newStdioPeer(t, mcpserver.StdioConfig{AllowRequest: func() bool {
			charged++
			return charged != 2 && charged != 5
		}}, nil)
		cfg := configFor(t, fixtureTool{name: httpToolName, run: func(ctx context.Context, _ string) (string, error) {
			<-ctx.Done()
			return "", ctx.Err()
		}})
		cfg.Sink = auditFunc(func(audit.Record) error { records++; return nil })
		p.serve(t, cfg)
		p.send(t, initLegacy)
		p.send(t, initNotice)

		const rejected = `{"jsonrpc":"2.0","id":1,"method":"unknown-secret"}`
		const call = `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"http_request","arguments":{}}}`
		const ping = `{"jsonrpc":"2.0","id":3,"method":"ping"}`
		const busy = `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":"wrong"}`
		p.send(t, strings.Join([]string{"[" + rejected, call, ping, busy + "]"}, ","))
		p.counts(t, 2, 2)
		if len(p.out.frames) != 1 || records != 1 {
			t.Fatalf("before cancellation got %d frames and %d records", len(p.out.frames), records)
		}
		p.send(t, cancelled("2"))
		p.counts(t, 0, 0)
		if len(p.out.frames) != 2 || records != 2 || charged != 5 {
			t.Fatalf("got %d frames, %d records and %d charges", len(p.out.frames), records, charged)
		}
		want := `[{"jsonrpc":"2.0","id":1,"error":{"code":-32001,"message":"cynative mcp: request rate exceeded"}},` +
			`{"jsonrpc":"2.0","id":3,"result":{}},{"jsonrpc":"2.0","id":4,"result":` +
			`{"content":[{"type":"text","text":"cynative mcp: busy, retry shortly"}],"isError":true}}]` + "\n"
		if got := p.out.frames[1]; got != want {
			t.Fatalf("mixed batch = %s, want %s", got, want)
		}
	})
}

func TestMCP_StdioBatchContinuesAfterCancellation(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		// Refuse the second ping locally. Cancelling the first leaves no
		// forwarded calls until the third ping arrives in the same frame.
		var charged int
		var events bytes.Buffer
		d := mcpserver.NewDiagnostics(&events)
		p := newStdioPeer(t, mcpserver.StdioConfig{Diagnostics: d, AllowRequest: func() bool {
			charged++
			return charged != 3
		}}, nil)
		p.observeLegacyInit(t)
		const third = `{"jsonrpc":"2.0","id":3,"method":"ping"}`
		p.send(t, "["+pingOne+","+pingTwo+","+cancelled("1")+","+third+"]")
		p.counts(t, 1, 1)
		if got := p.read(t); got != "["+third+"]\n" {
			t.Fatalf("forwarded %q", got)
		}
		const reply = `{"jsonrpc":"2.0","id":3,"result":{}}`
		p.write(t, "["+reply+"]")
		p.counts(t, 0, 0)
		want := `[{"jsonrpc":"2.0","id":2,"error":{"code":-32001,"message":"cynative mcp: request rate exceeded"}},` +
			reply + "]\n"
		if len(p.out.frames) != 2 || p.out.frames[1] != want {
			t.Fatalf("frames = %q, want one combined batch reply %q", p.out.frames, want)
		}
		if err := d.Flush(t.Context()); err != nil ||
			events.String() != "cynative mcp: counters slot_busy=0 rate_limited=1 dropped=0\n" {
			t.Fatalf("rate diagnostics = %q, %v", events.String(), err)
		}
	})
}

func TestMCP_StdioBufferedBatchCancellation(t *testing.T) {
	t.Parallel()
	t.Run("keep surviving requests", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			p := newStdioPeer(t, mcpserver.StdioConfig{}, nil)
			p.observeLegacyInit(t)
			p.send(t, "["+pingOne+","+pingTwo+"]")
			p.send(t, cancelled("2"))
			if got := p.read(t); got != "["+pingOne+"]\n" {
				t.Fatalf("forwarded %q", got)
			}
			p.write(t, "["+resultOne+"]")
			p.counts(t, 0, 0)
			p.send(t, "["+cancelled("1")+","+notice+","+resultOne+"]")
			if len(p.out.frames) != 2 {
				t.Fatalf("all-filtered batch generated a frame: %q", p.out.frames[2:])
			}
			p.send(t, "["+pingOne+","+pingOne+"]")
			p.expectStop(t, "cynative mcp: duplicate request ID")
		})
	})
	for _, sameFrame := range []bool{false, true} {
		t.Run(fmt.Sprintf("held local/same frame=%v", sameFrame), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				var charged int
				p := newStdioPeer(t, mcpserver.StdioConfig{AllowRequest: func() bool {
					charged++
					return charged < 3
				}}, nil)
				p.observeLegacyInit(t)
				sendBufferedMixedBatch(t, p, sameFrame)
				p.counts(t, 0, 0)
				want := `[{"jsonrpc":"2.0","id":2,"error":{"code":-32001,"message":"cynative mcp: request rate exceeded"}}]` + "\n"
				if len(p.out.frames) != 2 || p.out.frames[1] != want {
					t.Fatalf("frames = %q", p.out.frames)
				}
			})
		})
	}
}

func sendBufferedMixedBatch(t *testing.T, p stdioPeer, sameFrame bool) {
	t.Helper()
	if sameFrame {
		p.send(t, "["+pingOne+","+pingTwo+","+cancelled("1")+"]")
		return
	}
	p.send(t, "["+pingOne+","+pingTwo+"]")
	p.counts(t, 1, 1)
	p.send(t, cancelled("1"))
}

func TestMCP_StdioReadEdges(t *testing.T) {
	t.Parallel()
	t.Run("partial reads and ignored cancellations", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			testStdioReadPartial(t)
		})
	})
	t.Run("truncated frame", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			p := newStdioPeer(t, mcpserver.StdioConfig{}, nil)
			if _, err := io.WriteString(p.in, pingOne); err != nil {
				t.Fatal(err)
			}
			if err := p.in.Close(); err != nil {
				t.Fatal(err)
			}
			p.expectStop(t, "cynative mcp: invalid stdio frame")
		})
	})
	t.Run("read failure", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			p := newStdioPeer(t, mcpserver.StdioConfig{}, nil)
			if err := p.in.CloseWithError(errors.New("private read error")); err != nil {
				t.Fatal(err)
			}
			p.expectStop(t, "cynative mcp: stdin read failed")
		})
	})
}

func testStdioReadPartial(t *testing.T) {
	t.Helper()
	p := newStdioPeer(t, mcpserver.StdioConfig{}, nil)
	if n, err := p.adapter.Read(nil); n != 0 || err != nil {
		t.Fatalf("zero-length read = %d, %v", n, err)
	}
	id, idErr := jsonrpc.MakeID(json.Number("1"))
	if idErr != nil {
		t.Fatal(idErr)
	}
	original := t.Context()
	got, release := p.adapter.RequestContext(original, id)
	release()
	if got != original {
		t.Fatal("unknown ID changed the SDK context")
	}
	p.send(t, strings.Repeat(" ", 5000)+pingOne+"\r")
	for _, malformed := range []string{
		cancelled("null"),
		`{"jsonrpc":"2.0","id":1,"method":"notifications/cancelled","params":{"requestId":1}}`,
		`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1,"requestId":"1"}}`,
	} {
		p.send(t, malformed)
	}
	var prefix [1]byte
	if n, err := p.adapter.Read(prefix[:]); n != 1 || err != nil || prefix[0] != '{' {
		t.Fatalf("single-byte read = %d, %v, %q", n, err, prefix)
	}
	p.send(t, cancelled("1"))
	p.send(t, cancelled("1"))
	got, release = p.adapter.RequestContext(original, id)
	defer release()
	if !errors.Is(got.Err(), context.Canceled) || p.read(t) != pingOne[1:]+"\n" {
		t.Fatalf("pre-handler cancellation = %v, or partial frame changed", got.Err())
	}
	p.write(t, resultOne)
	p.counts(t, 0, 0)
	p.send(t, initLegacy)
	p.send(t, cancelled(`"init"`))
	if got := p.read(t); got != initLegacy+"\n" {
		t.Fatalf("cancelled initialize: %q", got)
	}
}

func TestMCP_StdioOutboundLimits(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		limits   mcpserver.StdioLimits
		first    string
		rejected string
	}{
		{"output frames", mcpserver.StdioLimits{OutFrames: 1}, notice, notice},
		{"output bytes", mcpserver.StdioLimits{OutBytes: len(notice) + 1}, notice, notice},
		{"oversized SDK frame", mcpserver.StdioLimits{OutBytes: 1}, "", notice},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				release := make(chan struct{})
				out := &stdoutBarrier{release: release, started: make(chan struct{})}
				p := newStdioPeer(t, mcpserver.StdioConfig{Limits: tc.limits}, out)
				defer close(release)
				if tc.first != "" {
					p.write(t, tc.first)
					<-out.started
				}
				expectWriteError(t, p, tc.rejected, "cynative mcp: stdio outbound queue limit exceeded")
			})
		})
	}
	t.Run("held reply charge", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			var refuse bool
			release := make(chan struct{})
			out := &stdoutBarrier{}
			p := newStdioPeer(t, mcpserver.StdioConfig{
				Limits: mcpserver.StdioLimits{OutFrames: 1}, AllowRequest: func() bool { return !refuse },
			}, out)
			p.observeLegacyInit(t)
			out.release, out.started = release, make(chan struct{})
			defer close(release)
			p.write(t, notice)
			refuse = true
			p.send(t, "["+pingOne+"]")
			p.expectStop(t, "cynative mcp: stdio outbound queue limit exceeded")
		})
	})
}

func expectWriteError(t *testing.T, p stdioPeer, frame, diagnostic string) {
	t.Helper()
	if n, err := p.adapter.Write([]byte(frame + "\n")); n != 0 || err == nil || err.Error() != diagnostic {
		t.Fatalf("Write = %d, %v, want %q", n, err, diagnostic)
	}
	p.expectStop(t, diagnostic)
}

func TestMCP_StdioWriteValidation(t *testing.T) {
	t.Parallel()
	for _, frame := range []string{
		"[]",
		"[" + resultOne + "]",
		`{"jsonrpc":"2.0","id":1,"error":{"code":"not a number","message":"private"}}`,
	} {
		t.Run(frame, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				p := newStdioPeer(t, mcpserver.StdioConfig{}, nil)
				expectWriteError(t, p, frame, "cynative mcp: invalid stdio frame")
			})
		})
	}
	for _, second := range []string{
		`{"jsonrpc":"2.0","id":3,"result":{}}`,
		`{"jsonrpc":"2.0","id":2,"error":{"code":"not a number","message":"private"}}`,
	} {
		t.Run(second, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				p := newStdioPeer(t, mcpserver.StdioConfig{}, nil)
				p.observeLegacyInit(t)
				p.send(t, "["+pingOne+","+pingTwo+"]")
				p.read(t)
				expectWriteError(t, p, "["+resultOne+","+second+"]", "cynative mcp: invalid stdio frame")
			})
		})
	}
	t.Run("SDK close", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			p := newStdioPeer(t, mcpserver.StdioConfig{}, nil)
			p.send(t, pingOne)
			p.read(t)
			if err := p.adapter.Close(); err != nil {
				t.Fatal(err)
			}
			p.expectStop(t, "")
			p.counts(t, 0, 0)
			if _, err := p.adapter.Write([]byte(resultOne)); !errors.Is(err, io.ErrClosedPipe) {
				t.Fatalf("Write after Close = %v", err)
			}
		})
	})
}

func TestMCP_StdioSDKErrorText(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		redact := func(s string) string { return "redacted: " + s }
		p := newStdioPeer(t, mcpserver.StdioConfig{Redact: redact}, nil)
		cfg := configFor(t, fixtureTool{name: httpToolName})
		cfg.RequestContext = func(ctx context.Context, id jsonrpc.ID) (context.Context, func()) {
			if id.Raw() == "known" {
				expired, cancel := context.WithDeadline(ctx, time.Unix(0, 0))
				return expired, cancel
			}
			return ctx, func() {}
		}
		p.serve(t, cfg)
		p.send(t, initLegacy)
		p.send(t, initNotice)
		p.send(
			t,
			`{"jsonrpc":"2.0","id":"known","method":"tools/call","params":{"name":"http_request","arguments":{}}}`,
		)
		requireRPCError(t, p.lastReply(t), jsonrpc.CodeInternalError, "redacted: internal error")
		p.send(t, `{"jsonrpc":"2.0","id":"private-id","method":"unknown-private"}`)
		reply := p.lastReply(t)
		if reply.ID.Raw() != "private-id" {
			t.Fatalf("response ID = %q", reply.ID.Raw())
		}
		requireRPCError(t, reply, jsonrpc.CodeMethodNotFound, "redacted: method not found")
		p.write(
			t,
			`{"jsonrpc":"2.0","id":null,"error":{"code":-32602,"message":"private","data":{"secret":"private"}}}`,
		)
		if got := p.out.frames[len(p.out.frames)-1]; got !=
			`{"jsonrpc":"2.0","id":null,"error":{"code":-32602,"message":"redacted: invalid params"}}`+"\n" {
			t.Fatalf("error rewrite = %q", got)
		}
	})
}

func TestMCP_StdioDefaultRateAndLimits(t *testing.T) {
	t.Parallel()
	limits := mcpserver.DefaultStdioLimits()
	if limits != (mcpserver.StdioLimits{
		FrameBytes: 1 << 20, InFrames: 16, InBytes: 4 << 20, Pending: 64, OutFrames: 16, OutBytes: 24 << 20,
	}) {
		t.Fatalf("default limits = %+v", limits)
	}
	synctest.Test(t, func(t *testing.T) {
		p := newStdioPeer(t, mcpserver.StdioConfig{}, nil)
		p.serve(t, configFor(t))
		for range mcpserver.DefaultRequestBurst {
			p.send(t, pingOne)
			if err := p.lastReply(t).Error; err != nil {
				t.Fatalf("request within burst was refused: %v", err)
			}
		}
		p.send(t, pingOne)
		requireRPCError(t, p.lastReply(t), mcpserver.CodeWireRate, mcpserver.WireRateText)
		time.Sleep(time.Second / mcpserver.DefaultRequestRate)
		p.send(t, pingOne)
		if err := p.lastReply(t).Error; err != nil {
			t.Fatalf("request after refill was refused: %v", err)
		}
	})
}

func TestMCP_StdioDrainAfterCleanStop(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		err  error
	}{
		{name: "short write"},
		{name: "failed write", err: errors.New("private stdout error")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				checkStdioDrainAfterCleanStop(t, tc.err)
			})
		})
	}
}

func checkStdioDrainAfterCleanStop(t *testing.T, writeErr error) {
	t.Helper()

	in, peer := io.Pipe()
	started, release := make(chan struct{}), make(chan struct{})
	stopped := make(chan error, 2)
	stdio := mcpserver.NewStdio(in, writeFunc(func([]byte) (int, error) {
		close(started)
		<-release
		return 0, writeErr
	}), mcpserver.StdioConfig{
		OnStop: func(err error) { stopped <- err },
		Redact: func(s string) string { return "redacted: " + s },
	})
	stdio.Start()
	if _, err := io.WriteString(stdio, notice+"\n"); err != nil {
		t.Error(err)
	}
	<-started
	if err := peer.Close(); err != nil {
		t.Error(err)
	}
	first := <-stopped
	close(release)
	drain := stdio.Drain(t.Context())
	synctest.Wait()
	const want = "redacted: cynative mcp: stdout write failed"
	if first != nil || drain == nil || drain.Error() != want || len(stopped) != 0 {
		t.Fatalf("EOF notification = %v, Drain = %v, later stop notifications = %d", first, drain, len(stopped))
	}
}

func TestMCP_UnicodeIDs(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		p := newStdioPeer(t, mcpserver.StdioConfig{}, nil)
		p.send(t, `{"jsonrpc":"2.0","id":"\ud83e\udd80","method":"ping"}`)
		if got := p.read(t); got != `{"jsonrpc":"2.0","id":"🦀","method":"ping"}`+"\n" {
			t.Fatalf("valid pair = %q", got)
		}
		p.write(t, `{"jsonrpc":"2.0","id":"🦀","result":{}}`)
		const replacement = `{"jsonrpc":"2.0","id":"�","method":"ping"}`
		p.send(t, replacement)
		p.send(t, cancelled(`"\ud800"`))
		p.counts(t, 1, 0)
		if got := p.read(t); got != replacement+"\n" {
			t.Fatalf("malformed cancellation affected valid ID: %q", got)
		}
	})
}
