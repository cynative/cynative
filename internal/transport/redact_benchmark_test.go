package transport_test

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/cynative/cynative/internal/redact"
	"github.com/cynative/cynative/internal/transport"
)

const (
	benchBodyBytes = 32 << 10
	benchMaxBytes  = 1 << 20
)

// benchBody repeats unit and cuts the result to exactly benchBodyBytes.
func benchBody(unit string) string {
	return strings.Repeat(unit, benchBodyBytes/len(unit)+1)[:benchBodyBytes]
}

// BenchmarkFormatResponse32KiB times FormatResponse with the real redactor on exact 32 KiB bodies. It runs outside
// make check, which never passes -bench.
func BenchmarkFormatResponse32KiB(b *testing.B) {
	bodies := map[string]string{
		"json": benchBody(`{"name":"item","password":"CANARYsecret0001","region":"us-east-1","tags":["a","b"]},`),
		"yaml": benchBody("- name: item\n  password: CANARYsecret0001\n  region: us-east-1\n"),
		"text": benchBody("2026-12-15 INFO request served password=CANARYsecret0001 region=us-east-1\n"),
	}
	r := redact.New()
	for _, name := range []string{"json", "yaml", "text"} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for range b.N {
				b.StopTimer()
				resp := &http.Response{
					StatusCode: http.StatusOK, Status: "200 OK", ProtoMajor: 1, ProtoMinor: 1,
					Header: http.Header{"Content-Type": {"text/plain"}, "X-Request-Id": {"abc"}},
					Body:   io.NopCloser(strings.NewReader(bodies[name])),
				}
				b.StartTimer()
				out, err := transport.FormatResponse(resp, benchMaxBytes, r)
				if err != nil || strings.Contains(out, "[Response truncated") {
					b.Fatalf("FormatResponse: truncated or failed: %v", err)
				}
			}
		})
	}
}
