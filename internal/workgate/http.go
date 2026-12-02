package workgate

import (
	"context"
	"io"
	"net/http"
	"net/http/httptrace"
	"sync"
	"sync/atomic"
)

// WrapHTTP accounts for sends at the finished transport. It leaves the
// original transport in place when no gate is attached.
func (g *Gate) WrapHTTP(next http.RoundTripper) http.RoundTripper {
	if g == nil {
		return next
	}

	return &chargedTransport{gate: g, next: next}
}

type chargedTransport struct {
	gate *Gate
	next http.RoundTripper
}

func (tr *chargedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	release, err := tr.gate.Begin(req.Context())
	if err != nil {
		if req.Body != nil {
			_ = req.Body.Close()
		}

		return nil, err
	}

	ctx, cleanup := tr.gate.linkRequest(req.Context())
	done := sync.OnceFunc(func() {
		cleanup()
		release()
	})
	resp, err := tr.next.RoundTrip(req.WithContext(ctx))
	if err != nil || resp.Body == nil {
		done()

		return resp, err
	}
	resp.Body = &chargedBody{ReadCloser: resp.Body, done: done}

	return resp, nil
}

// CloseIdleConnections preserves the finished transport's cleanup.
func (tr *chargedTransport) CloseIdleConnections() {
	if closer, ok := tr.next.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

func (g *Gate) linkRequest(caller context.Context) (context.Context, func()) {
	ctx, cancel := context.WithCancel(caller)
	stop := context.AfterFunc(g.root, cancel)
	if g.root.Err() != nil {
		cancel()
	}

	var acquired atomic.Bool
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(httptrace.GotConnInfo) {
			if acquired.Swap(true) {
				// The acquisition is already underway. Record its debit without waiting.
				g.limiter.ReserveN(g.clock.Now(), 1)
			}
		},
	})

	return ctx, func() {
		stop()
		cancel()
	}
}

type chargedBody struct {
	io.ReadCloser

	done func()
}

func (b *chargedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil {
		b.done()
	}

	return n, err
}

func (b *chargedBody) Close() error {
	defer b.done()

	return b.ReadCloser.Close()
}
