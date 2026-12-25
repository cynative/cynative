package transport_test

import (
	"context"
	"errors"
	"fmt"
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

func TestExecute_MarksProviderAnswers(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		status int
		header http.Header
		want   int
	}{
		{"absent", http.StatusNotFound, nil, 1},
		{"empty repository", http.StatusConflict, nil, 1},
		{"gone", http.StatusGone, nil, 1},
		{"out of reach", http.StatusForbidden, http.Header{"X-Ratelimit-Remaining": {"12"}}, 1},
		{"primary rate limit", http.StatusForbidden, http.Header{"X-Ratelimit-Remaining": {"0"}}, 0},
		{"secondary rate limit", http.StatusForbidden, http.Header{"Retry-After": {"60"}}, 0},
		{"read", http.StatusOK, nil, 0},
		{"bad request", http.StatusBadRequest, nil, 0},
		{"bad credential", http.StatusUnauthorized, nil, 0},
		{"throttled", http.StatusTooManyRequests, nil, 0},
		{"service error", http.StatusServiceUnavailable, nil, 0},
	} {
		for _, structured := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/structured=%v", tc.name, structured), func(t *testing.T) {
				t.Parallel()
				header := tc.header.Clone()
				if header == nil {
					header = make(http.Header)
				}
				c := newLocationClient(redact.New(), func(*http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode: tc.status, Header: header, Body: io.NopCloser(strings.NewReader("reply")),
					}, nil
				})
				ctx, outcomes := audit.WithFailure(t.Context())
				args := requestArgsForLocation(t, locationIssuer, 0)
				if _, err := executeLocation(ctx, c, args, &locationProvider{}, structured); err != nil {
					t.Fatal(err)
				}
				if got := len(outcomes.Answers()); got != tc.want {
					t.Errorf("answered = %d, want %d", got, tc.want)
				}
			})
		}
	}
}

// A refusal before dispatch or a lost body is never an answer, whatever the status line said.
func TestExecute_UndeliveredResponseIsNotAnAnswer(t *testing.T) {
	t.Parallel()
	for _, structured := range []bool{false, true} {
		for name, provider := range map[string]*locationProvider{
			"lost body": {},
			"denied": {authorize: func(context.Context, authreq.View, authreq.ProviderArgs) error {
				return errors.New("synthetic action denial")
			}},
		} {
			t.Run(fmt.Sprintf("%s/structured=%v", name, structured), func(t *testing.T) {
				t.Parallel()
				c := newLocationClient(redact.New(), func(*http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode: http.StatusNotFound, Header: make(http.Header),
						Body: io.NopCloser(iotest.ErrReader(io.ErrUnexpectedEOF)),
					}, nil
				})
				ctx, outcomes := audit.WithFailure(t.Context())
				_, err := executeLocation(ctx, c, requestArgsForLocation(t, locationIssuer, 0), provider, structured)
				if err == nil || len(outcomes.Answers()) != 0 {
					t.Errorf("answers = %q, error = %v", outcomes.Answers(), err)
				}
			})
		}
	}
}

// The key must match for the same question and differ for any other, because a repeat
// counts toward the failure streak and a new question does not.
func TestExecute_AnswerKeyIdentifiesTheRequest(t *testing.T) {
	t.Parallel()
	const first = `{"method":"GET","url":"https://example.com/a","auth_provider":"loopback"}`
	for name, tc := range map[string]struct {
		args string
		same bool
	}{
		"reordered": {`{ "auth_provider":"loopback", "url":"https://example.com/a", "method":"GET" }`, true},
		"other limits": {
			`{"method":"GET","url":"https://example.com/a","auth_provider":"loopback",` +
				`"timeout_seconds":5,"max_response_body_size":4096}`, true,
		},
		"other url":    {`{"method":"GET","url":"https://example.com/b","auth_provider":"loopback"}`, false},
		"other method": {`{"method":"HEAD","url":"https://example.com/a","auth_provider":"loopback"}`, false},
		"other body":   {`{"method":"GET","url":"https://example.com/a","auth_provider":"loopback","body":"x"}`, false},
		"other header": {
			`{"method":"GET","url":"https://example.com/a","auth_provider":"loopback",` +
				`"headers":[{"key":"X-Amz-Target","value":"Get"}]}`, false,
		},
	} {
		for _, structured := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/structured=%v", name, structured), func(t *testing.T) {
				t.Parallel()
				c := newLocationClient(redact.New(), func(*http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode: http.StatusNotFound,
						Header:     make(http.Header),
						Body:       http.NoBody,
					}, nil
				})
				ctx, outcomes := audit.WithFailure(t.Context())
				for _, args := range []string{first, tc.args} {
					if _, err := executeLocation(ctx, c, args, &locationProvider{}, structured); err != nil {
						t.Fatal(err)
					}
				}
				keys := outcomes.Answers()
				if len(keys) != 2 || (keys[0] == keys[1]) != tc.same {
					t.Errorf("keys = %x, want same = %v", keys, tc.same)
				}
			})
		}
	}
}
