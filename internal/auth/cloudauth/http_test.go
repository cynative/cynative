package cloudauth_test

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/cynative/cynative/internal/auth/cloudauth"
)

func TestHTTP_BoundedBody(t *testing.T) {
	t.Parallel()

	const limit = 4
	readErr := errors.New("body read failed")
	tests := []struct {
		name string
		body io.Reader
		want string
		err  error
	}{
		{name: "exact EOF", body: strings.NewReader("1234"), want: "1234"},
		{name: "extra bytes", body: strings.NewReader("123456"), err: cloudauth.ErrBodyTooLarge},
		{name: "read error", body: iotest.ErrReader(readErr), err: readErr},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			body, err := cloudauth.ReadBounded(tt.body, limit)
			if string(body) != tt.want || !errors.Is(err, tt.err) {
				t.Fatalf("ReadBounded = %q, %v, want %q, %v", body, err, tt.want, tt.err)
			}
			if reader, ok := tt.body.(*strings.Reader); errors.Is(tt.err, cloudauth.ErrBodyTooLarge) &&
				(!ok || reader.Len() != 1) {
				t.Fatal("ReadBounded read beyond the first excess byte")
			}
		})
	}

	t.Run("inflated JSON", testInflatedJSON)
	t.Run("raw HTTP body", testRawHTTPBody)
}

func testRawHTTPBody(t *testing.T) {
	t.Parallel()

	const limit = 4
	const bearer = "fixture"
	for _, tt := range []struct {
		name       string
		body       string
		bearer     string
		wantHeader string
		want       string
		err        error
	}{
		{name: "exact EOF", body: "1234", bearer: bearer, wantHeader: "Bearer " + bearer, want: "1234"},
		{name: "extra byte", body: "12345", err: cloudauth.ErrBodyTooLarge},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			client := &http.Client{Transport: httpRoundTripper(func(req *http.Request) (*http.Response, error) {
				if req.Header.Get("Authorization") != tt.wantHeader {
					t.Error("unexpected Authorization header")
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(tt.body))}, nil
			})}
			body, err := cloudauth.GetBytes(t.Context(), client, "https://metadata.example", tt.bearer, limit)
			if string(body) != tt.want || !errors.Is(err, tt.err) {
				t.Fatalf("GetBytes = %q, %v, want %q, %v", body, err, tt.want, tt.err)
			}
		})
	}
}

// testInflatedJSON supplies a body already decompressed by the transport.
func testInflatedJSON(t *testing.T) {
	t.Parallel()

	const url = "https://metadata.example"
	const limit = 128
	exact := "{}" + strings.Repeat(" ", limit-len("{}"))
	for _, tt := range []struct {
		name string
		body string
		err  error
	}{
		{name: "exact EOF", body: exact},
		{name: "extra byte", body: exact + " ", err: cloudauth.ErrBodyTooLarge},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var compressed bytes.Buffer
			writer := gzip.NewWriter(&compressed)
			if _, err := io.WriteString(writer, tt.body); err != nil {
				t.Fatal(err)
			}
			if err := writer.Close(); err != nil {
				t.Fatal(err)
			}
			if compressed.Len() >= limit {
				t.Fatal("expected compressed body below the limit")
			}
			body, err := gzip.NewReader(&compressed)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = body.Close() }()
			client := &http.Client{Transport: httpRoundTripper(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusOK, Body: body, Uncompressed: true, ContentLength: -1}, nil
			})}
			_, status, err := cloudauth.GetJSON[struct{}](t.Context(), client, url, limit)
			if status != http.StatusOK || !errors.Is(err, tt.err) {
				t.Fatalf("GetJSON = status %d, error %v, want 200, %v", status, err, tt.err)
			}
		})
	}
}

type httpRoundTripper func(*http.Request) (*http.Response, error)

func (rt httpRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) { return rt(req) }
