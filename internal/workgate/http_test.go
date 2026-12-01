package workgate_test

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cynative/cynative/internal/workgate"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestWorkGate_HTTPResends(t *testing.T) {
	t.Parallel()

	t.Run("trace reports two acquisitions", func(t *testing.T) {
		t.Parallel()

		next := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			trace := httptrace.ContextClientTrace(req.Context())
			trace.GotConn(httptrace.GotConnInfo{})
			trace.GotConn(httptrace.GotConnInfo{Reused: true})

			return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody}, nil
		})
		assertResendAccounting(t, next, []bool{false, true})
	})
	t.Run("transport retries a reused connection", func(t *testing.T) {
		t.Parallel()

		assertResendAccounting(t, retryingTransport(t), []bool{true, false})
	})
}

func assertResendAccounting(t *testing.T, next http.RoundTripper, wantReused []bool) {
	t.Helper()

	g, c := newGate(t.Context(), 2)
	commits := 0
	workgate.WithBeforeCommit(g, func() { commits++ })

	var reused []bool
	ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) { reused = append(reused, info.Reused) },
	})
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "http://wire.example/", nil)
	resp, sendErr := g.WrapHTTP(next).RoundTrip(req)
	if sendErr != nil {
		t.Fatal(sendErr)
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatal(err)
	}
	if commits != 1 || !slices.Equal(reused, wantReused) {
		t.Fatalf("commits = %d, GotConn reuse = %v, want 1 and %v", commits, reused, wantReused)
	}

	result := make(chan error, 1)
	go func() {
		release, err := g.Begin(t.Context())
		if err == nil {
			release()
		}
		result <- err
	}()

	select {
	case timer := <-c.timers:
		if timer.delay != time.Second {
			t.Errorf("delay = %s, want two debits leaving the bucket empty", timer.delay)
		}
		c.advance(timer)
		if err := <-result; err != nil {
			t.Fatal(err)
		}
	case err := <-result:
		t.Fatalf("next admission skipped rate wait after one commit and resend: %v", err)
	}
}

// retryingTransport uses the real HTTP/1 transport over in-memory connections.
// The warmed connection closes after receiving the next request, without a response.
func retryingTransport(t *testing.T) *http.Transport {
	t.Helper()

	conns := make(chan net.Conn, 2)
	for _, warm := range []bool{true, false} {
		client, server := net.Pipe()
		t.Cleanup(func() {
			_ = client.Close()
			_ = server.Close()
		})
		conns <- client
		go serveWireConn(server, warm)
	}
	tr := &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		select {
		case conn := <-conns:
			return conn, nil
		default:
			return nil, net.ErrClosed
		}
	}}
	t.Cleanup(tr.CloseIdleConnections)
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://wire.example/", nil)
	resp, sendErr := tr.RoundTrip(req)
	if sendErr != nil {
		t.Fatal(sendErr)
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatal(err)
	}

	return tr
}

func serveWireConn(conn net.Conn, warm bool) {
	defer conn.Close()

	reader := bufio.NewReader(conn)
	if _, err := http.ReadRequest(reader); err != nil {
		return
	}
	_, _ = io.WriteString(conn, "HTTP/1.1 204 No Content\r\n\r\n")
	if warm {
		_, _ = http.ReadRequest(reader)
	}
}

type contextKey struct{}

type testBody struct {
	readErr error
	closes  int
}

func (b *testBody) Read([]byte) (int, error) { return 0, b.readErr }

func (b *testBody) Close() error {
	b.closes++

	return nil
}

func TestWorkGate_HTTPBodyLifetime(t *testing.T) {
	t.Parallel()

	t.Run("root link and body release", testRootLink)
	t.Run("root cancellation during linking", testRootCancelledAtLink)
	t.Run("refusal closes the request body", testRequestRefusal)
	for _, tc := range []struct {
		name         string
		transportErr error
		readErr      error
	}{
		{name: "transport error", transportErr: io.ErrUnexpectedEOF},
		{name: "read EOF", readErr: io.EOF},
		{name: "terminal read error", readErr: io.ErrUnexpectedEOF},
		{name: "early close and repeated close"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			testBodyRelease(t, tc.transportErr, tc.readErr)
		})
	}
}

type cancelOnLink struct {
	context.Context

	cancel context.CancelFunc
}

// Hide the wrapped context's cancellation implementation so [context.AfterFunc]
// uses this type's hook.
func (r cancelOnLink) Value(any) any { return nil }

func (r cancelOnLink) AfterFunc(f func()) func() bool {
	r.cancel()

	return context.AfterFunc(r.Context, f)
}

func testRootCancelledAtLink(t *testing.T) {
	t.Parallel()

	root, cancel := context.WithCancel(t.Context())
	defer cancel()
	g, _ := newGate(cancelOnLink{Context: root, cancel: cancel}, 1)
	next := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return nil, req.Context().Err()
	})
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	if _, err := g.WrapHTTP(next).RoundTrip(req); !errors.Is(err, context.Canceled) {
		t.Fatalf("RoundTrip = %v, want root cancellation on the sent context", err)
	}
}

func testRootLink(t *testing.T) {
	t.Parallel()

	root, cancelRoot := context.WithCancel(t.Context())
	defer cancelRoot()
	g, c := newGate(root, 1)
	deadline := c.Now().Add(time.Minute)
	ctx, cancel := context.WithDeadline(context.WithValue(t.Context(), contextKey{}, "request"), deadline)
	defer cancel()

	sent := make(chan context.Context, 1)
	next := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		sentCtx := req.Context()
		sent <- sentCtx
		got, ok := sentCtx.Deadline()
		if sentCtx.Value(contextKey{}) != "request" || !ok || !got.Equal(deadline) {
			t.Error("request context values or deadline were lost")
		}

		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("ok"))}, nil
	})
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "http://wire.example/", nil)
	resp, sendErr := g.WrapHTTP(next).RoundTrip(req)
	if sendErr != nil {
		t.Fatal(sendErr)
	}
	buf := make([]byte, 2)
	if n, err := resp.Body.Read(buf); err != nil || string(buf[:n]) != "ok" {
		t.Fatalf("body read = %q, %v", buf[:n], err)
	}
	assertWorkPending(t, g)

	cancelRoot()
	sentCtx := <-sent
	<-sentCtx.Done()
	if ctx.Err() != nil {
		t.Fatal("root cancellation propagated to the caller context")
	}
	assertWorkPending(t, g)
	if err := resp.Body.Close(); err != nil {
		t.Fatal(err)
	}
	if err := g.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestWorkGate_HTTPBodylessResponse(t *testing.T) {
	t.Parallel()

	g, _ := newGate(t.Context(), 1)
	tr := g.WrapHTTP(roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusNoContent}, nil
	}))
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://wire.test/", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, sendErr := tr.RoundTrip(req); sendErr != nil {
		t.Fatal(sendErr)
	}
	if waitErr := g.Wait(t.Context()); waitErr != nil {
		t.Fatal(waitErr)
	}
	g.Close(workgate.ErrShutdown)
	if _, sendErr := tr.RoundTrip(req); !errors.Is(sendErr, workgate.ErrShutdown) {
		t.Fatalf("bodyless refusal = %v, want shutdown", sendErr)
	}
}

func testRequestRefusal(t *testing.T) {
	t.Parallel()

	g, _ := newGate(t.Context(), 1)
	g.Close(workgate.ErrShutdown)
	next := roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Error("refused request reached the transport")

		return nil, io.ErrUnexpectedEOF
	})
	body := &testBody{readErr: io.EOF}
	_, err := g.WrapHTTP(next).RoundTrip(httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", body))
	if !errors.Is(err, workgate.ErrShutdown) || body.closes != 1 {
		t.Fatalf("RoundTrip = %v, body closes = %d, want shutdown and one close", err, body.closes)
	}
}

func testBodyRelease(t *testing.T, transportErr, readErr error) {
	t.Helper()

	g, _ := newGate(t.Context(), 2)
	sent := make(chan context.Context, 1)
	next := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		sent <- req.Context()
		if transportErr != nil {
			return nil, transportErr
		}

		return &http.Response{StatusCode: http.StatusOK, Body: &testBody{readErr: readErr}}, nil
	})
	resp, sendErr := g.WrapHTTP(next).RoundTrip(httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil))
	if !errors.Is(sendErr, transportErr) {
		t.Fatalf("RoundTrip = %v, want %v", sendErr, transportErr)
	}
	if transportErr == nil {
		assertWorkPending(t, g)
		completeBody(t, resp.Body, readErr)
	}
	if (<-sent).Err() == nil {
		t.Fatal("terminal path left the request context live")
	}
	if err := g.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	if transportErr == nil {
		assertCloseDoesNotReleaseOtherWork(t, g, resp.Body)
	}
}

func completeBody(t *testing.T, body io.ReadCloser, readErr error) {
	t.Helper()

	if readErr != nil {
		if _, err := io.Copy(io.Discard, body); !errors.Is(err, ioCopyError(readErr)) {
			t.Fatalf("body read = %v, want %v", err, readErr)
		}

		return
	}
	if err := body.Close(); err != nil {
		t.Fatal(err)
	}
}

func ioCopyError(err error) error {
	if errors.Is(err, io.EOF) {
		return nil
	}

	return err
}

func assertCloseDoesNotReleaseOtherWork(t *testing.T, g *workgate.Gate, body io.Closer) {
	t.Helper()

	release, beginErr := g.Begin(t.Context())
	if beginErr != nil {
		t.Fatal(beginErr)
	}
	defer release()
	for range 2 {
		if err := body.Close(); err != nil {
			t.Fatal(err)
		}
		assertWorkPending(t, g)
	}
}

type idleTransport struct {
	roundTripFunc

	closed bool
}

func (tr *idleTransport) CloseIdleConnections() { tr.closed = true }

func TestWorkGate_TransportCleanupAndNilGate(t *testing.T) {
	t.Parallel()

	tr := &idleTransport{roundTripFunc: func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("ok"))}, nil
	}}
	var nilGate *workgate.Gate
	if got := nilGate.WrapHTTP(tr); got != tr {
		t.Fatalf("nil gate wrapped the original transport: %T", got)
	}
	g, _ := newGate(t.Context(), 1)
	(&http.Client{Transport: g.WrapHTTP(tr)}).CloseIdleConnections()
	if !tr.closed {
		t.Fatal("idle cleanup did not reach the wrapped transport")
	}
	(&http.Client{Transport: g.WrapHTTP(tr.roundTripFunc)}).CloseIdleConnections()
}
