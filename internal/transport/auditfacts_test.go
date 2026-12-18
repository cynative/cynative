package transport_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/auth/authreq"
	"github.com/cynative/cynative/internal/redact"
)

func TestMCP_AuditHTTPResponseFacts(t *testing.T) {
	t.Parallel()
	const limit = 128
	for _, tc := range []struct {
		name     string
		response func() io.Reader
		dispatch error
		want     audit.ResultFacts
	}{
		{
			"reply", func() io.Reader { return strings.NewReader("reply") }, nil,
			audit.ResultFacts{Status: 404, ResponseBytes: len("reply")},
		},
		{
			"clipped", func() io.Reader { return strings.NewReader(strings.Repeat("x", limit+1)) }, nil,
			audit.ResultFacts{Status: 404, ResponseBytes: limit, Truncated: true},
		},
		{
			"read error", func() io.Reader { return iotest.ErrReader(io.ErrUnexpectedEOF) }, nil,
			audit.ResultFacts{Status: 404, Reason: audit.ReasonTransportError},
		},
		{
			"dispatch error", nil, errors.New("synthetic wire failure"),
			audit.ResultFacts{Reason: audit.ReasonTransportError},
		},
		{"dial refusal", nil, auth.ErrAddrNotAuthorized, audit.ResultFacts{Reason: audit.ReasonRefused}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			for _, run := range []struct {
				name       string
				structured bool
			}{{"direct", false}, {"structured", true}} {
				t.Run(run.name, func(t *testing.T) {
					t.Parallel()
					ctx, result := audit.WithResult(t.Context())
					c := newLocationClient(
						redact.NewMCP(auth.IsSignedRedirectHost),
						func(*http.Request) (*http.Response, error) {
							if tc.dispatch != nil {
								return nil, tc.dispatch
							}
							return &http.Response{
								StatusCode: http.StatusNotFound, Header: make(http.Header),
								Body: io.NopCloser(tc.response()),
							}, nil
						},
					)
					_, err := executeLocation(ctx, c, requestArgsForLocation(t, locationIssuer, limit),
						&locationProvider{}, run.structured)
					got := result.Facts()
					if got != tc.want || (err != nil) != (tc.want.Reason != "") {
						t.Fatalf("typed facts = %+v, want %+v, error = %v", got, tc.want, err)
					}
				})
			}
		})
	}
}

func TestMCP_AuditActionGateReason(t *testing.T) {
	t.Parallel()
	ctx, result := audit.WithResult(audit.WithScope(t.Context(), audit.Scope{Origin: "mcp"}))
	authreq.RecordOperation(ctx, "outside:request")
	denial := errors.New("synthetic action denial")
	provider := &locationProvider{
		authorize: func(ctx context.Context, _ authreq.View, _ authreq.ProviderArgs) error {
			authreq.RecordOperation(ctx, "example:Read")
			return denial
		},
	}
	c := newLocationClient(redact.NewMCP(auth.IsSignedRedirectHost), func(*http.Request) (*http.Response, error) {
		t.Error("dispatched after action denial")
		return nil, denial
	})
	_, err := executeLocation(ctx, c, requestArgsForLocation(t, locationIssuer, 128), provider, false)
	if !errors.Is(err, denial) || result.Facts().Reason != audit.ReasonGateDenied {
		t.Fatalf("reason = %q, error = %v", result.Facts().Reason, err)
	}
	if ops, truncated := result.Facts().Operations(); truncated || !slices.Equal(ops, []string{"example:Read"}) {
		t.Fatalf("denied operations = %q, truncated = %v", ops, truncated)
	}
}
