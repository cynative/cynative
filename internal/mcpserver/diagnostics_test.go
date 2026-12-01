package mcpserver_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/synctest"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/cynative/cynative/internal/mcpserver"
)

func TestMCP_Diagnostics(t *testing.T) {
	t.Parallel()

	t.Run("redact whole lines and bound output", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, testDiagnosticLines)
	})
	t.Run("stalled peer and full queue", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, testDiagnosticOverflow)
	})
}

func testDiagnosticLines(t *testing.T) {
	t.Helper()

	var peer bytes.Buffer
	d := mcpserver.NewDiagnostics(&peer, func(s string) string {
		s = strings.ReplaceAll(s, "SECRET", "[redacted]\n")
		if s == "expand" {
			return strings.Repeat("界", mcpserver.DiagnosticLineBytes)
		}
		return s
	})

	writeDiagnostic(t, d, "SEC")
	if err := d.Flush(t.Context()); err != nil || peer.Len() != 0 {
		t.Fatalf("partial line flush = %v, bytes = %d", err, peer.Len())
	}
	writeDiagnostic(t, d, "RET\x1b\u0085\u2028\u2029"+"\u202e"+"\xff\n")
	writeDiagnostic(t, d, "unsafe-prefix"+strings.Repeat("x", mcpserver.DiagnosticLineBytes))
	writeDiagnostic(t, d, "unsafe-suffix\nrecovered\nexpand\n")
	if err := d.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}

	lines := strings.Split(strings.TrimSuffix(peer.String(), "\n"), "\n")
	if len(lines) != 3 || lines[0] != "[redacted]      �" || lines[1] != "recovered" {
		t.Fatalf("assembled output = %q", peer.String())
	}
	for _, line := range lines {
		if len(line)+1 > mcpserver.DiagnosticLineBytes || !utf8.ValidString(line) ||
			strings.ContainsFunc(line, func(r rune) bool {
				return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)
			}) {
			t.Fatalf("unsafe diagnostic line: %q", line)
		}
	}
	if len(lines[2]) != mcpserver.DiagnosticLineBytes-1 {
		t.Fatalf("clipped line = %d bytes", len(lines[2]))
	}
}

func testDiagnosticOverflow(t *testing.T) {
	t.Helper()

	var peer bytes.Buffer
	started, release := make(chan struct{}), make(chan struct{})
	d := mcpserver.NewDiagnostics(writeFunc(func(p []byte) (int, error) {
		if peer.Len() == 0 {
			close(started)
			<-release
		}
		return peer.Write(p)
	}), nil)
	defer closeIfOpen(release)

	writeDiagnostic(t, d, "first\n")
	<-started
	writeDiagnostic(t, d, strings.Repeat("queued\n", mcpserver.DiagnosticLines))
	writeDiagnostic(t, d, "overflow\n")
	ctx, cancel := context.WithTimeout(t.Context(), mcpserver.DiagnosticFlush)
	defer cancel()
	start := time.Now()
	if err := d.Flush(ctx); !errors.Is(err, context.DeadlineExceeded) ||
		time.Since(start) != mcpserver.DiagnosticFlush {
		t.Fatalf("stalled flush = %v after %v", err, time.Since(start))
	}
	close(release)
	if err := d.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	want := "first\n" + strings.Repeat("queued\n", mcpserver.DiagnosticLines)
	if peer.String() != want {
		t.Fatalf("queue output = %q", peer.String())
	}
}

func writeDiagnostic(t *testing.T, d io.Writer, line string) {
	t.Helper()
	if n, err := io.WriteString(d, line); n != len(line) || err != nil {
		t.Fatalf("diagnostic write = %d, %v", n, err)
	}
}

func closeIfOpen(ch chan struct{}) {
	select {
	case <-ch:
	default:
		close(ch)
	}
}
