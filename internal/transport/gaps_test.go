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
	githubhardening "github.com/cynative/cynative/internal/auth/github"
	"github.com/cynative/cynative/internal/redact"
	"github.com/cynative/cynative/internal/transport"
)

// gapProvider is a locationProvider under a real connector name, because only those leave a gap.
type gapProvider struct{ *locationProvider }

func (gapProvider) Name() string { return "github" }

// gapProviderAs is a gapProvider for another connector.
type gapProviderAs struct {
	gapProvider

	name string
}

func (p gapProviderAs) Name() string { return p.name }

const gapArgs = `{"method":"GET","url":"https://example.com/a","auth_provider":"github"}`

func readsContents(ctx context.Context, _ authreq.View, _ authreq.ProviderArgs) error {
	authreq.RecordOperation(ctx, "contents")

	return nil
}

func replyWith(status int, header http.Header, body io.Reader) locationRoundTrip {
	return func(*http.Request) (*http.Response, error) {
		sent := header.Clone()
		if sent == nil {
			sent = make(http.Header)
		}

		return &http.Response{StatusCode: status, Header: sent, Body: io.NopCloser(body)}, nil
	}
}

// deniedThen refuses the first request and passes the others to next.
func deniedThen(next locationRoundTrip) locationRoundTrip {
	denied := false

	return func(req *http.Request) (*http.Response, error) {
		if denied {
			return next(req)
		}
		denied = true

		return replyWith(http.StatusForbidden, nil, http.NoBody)(req)
	}
}

// eachForm runs check for the direct and the script form, on the client of each surface.
func eachForm(
	t *testing.T,
	trip func() locationRoundTrip,
	check func(t *testing.T, c *transport.Client, structured bool),
) {
	t.Helper()

	for _, structured := range []bool{false, true} {
		for _, surface := range []string{"cli", "mcp"} {
			t.Run(fmt.Sprintf("%s/structured=%v", surface, structured), func(t *testing.T) {
				t.Parallel()

				wire := trip()
				c := newLocationClient(redact.NewMCP(auth.IsSignedRedirectHost), wire)
				if surface == "cli" {
					c = transport.NewClient(transport.WithRedactor(redact.New()), transport.WithResponseTransport(
						func(http.RoundTripper) http.RoundTripper { return wire },
					))
				}
				check(t, c, structured)
			})
		}
	}
}

func TestExecute_Gaps(t *testing.T) {
	t.Parallel()

	refused := func(err error) func(context.Context, authreq.View, authreq.ProviderArgs) error {
		return func(ctx context.Context, v authreq.View, args authreq.ProviderArgs) error {
			return errors.Join(readsContents(ctx, v, args), err)
		}
	}
	accepted := http.Header{"X-Accepted-Github-Permissions": {"contents=read"}}
	text := func(s string) func() io.Reader { return func() io.Reader { return strings.NewReader(s) } }
	for name, tc := range map[string]struct {
		authorize func(context.Context, authreq.View, authreq.ProviderArgs) error
		status    int
		header    http.Header
		body      func() io.Reader
		dispatch  error
		want      audit.Gap // The zero value expects no gap.
	}{
		"success":      {status: http.StatusOK, body: text("ok")},
		"redirect":     {status: http.StatusFound, body: text("")},
		"bad request":  {status: http.StatusBadRequest, body: text("bad")},
		"denied":       {status: http.StatusForbidden, body: text("x"), want: audit.Gap{Reason: audit.GapDenied}},
		"not found":    {status: http.StatusNotFound, body: text("x"), want: audit.Gap{Reason: audit.GapNotFound}},
		"server error": {status: http.StatusBadGateway, body: text("x"), want: audit.Gap{Reason: audit.GapNoReply}},
		"named permission": {
			status: http.StatusForbidden, header: accepted, body: text("x"),
			want: audit.Gap{Reason: audit.GapDenied, Permission: "contents=read"},
		},
		"success that broke off": {
			status: http.StatusOK, body: func() io.Reader { return iotest.ErrReader(io.ErrUnexpectedEOF) },
			want: audit.Gap{Reason: audit.GapNoReply},
		},
		"denial that broke off": {
			status: http.StatusForbidden, body: func() io.Reader { return iotest.ErrReader(io.ErrUnexpectedEOF) },
			want: audit.Gap{Reason: audit.GapDenied},
		},
		"no response":  {dispatch: errors.New("synthetic wire failure"), want: audit.Gap{Reason: audit.GapNoReply}},
		"dial refusal": {dispatch: auth.ErrAddrNotAuthorized, want: audit.Gap{Reason: audit.GapNotSent}},
		"access policy": {
			authorize: refused(githubhardening.ErrExposureExceeded), want: audit.Gap{Reason: audit.GapPolicy},
		},
		"unknown request": {
			authorize: refused(errors.New("no such route")), want: audit.Gap{Reason: audit.GapNotSent},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			trip := func() locationRoundTrip {
				if tc.body == nil {
					return func(*http.Request) (*http.Response, error) { return nil, tc.dispatch }
				}

				return replyWith(tc.status, tc.header, tc.body())
			}
			eachForm(t, trip, func(t *testing.T, c *transport.Client, structured bool) {
				t.Helper()

				authorize := tc.authorize
				if authorize == nil {
					authorize = readsContents
				}
				ctx, failure := audit.WithFailure(t.Context())
				_, _ = executeLocation(
					ctx,
					c,
					gapArgs,
					gapProvider{&locationProvider{authorize: authorize}},
					structured,
				)

				var want []audit.GapGroup
				if tc.want.Reason != audit.GapNone {
					gap := tc.want
					gap.Connector, gap.Operation = "GitHub", "contents"
					want = []audit.GapGroup{{Gap: gap, Targets: 1}}
				}
				if gaps := failure.Gaps(); !slices.Equal(gaps.Groups(), want) {
					t.Errorf("gaps = %+v, want %+v", gaps.Groups(), want)
				}
			})
		})
	}
}

// Requests refused before the connector handles them name no connector or no target.
func TestExecute_NoGapWithoutATarget(t *testing.T) {
	t.Parallel()

	for name, args := range map[string]string{
		"invalid arguments": `{`,
		"wrong scheme":      `{"method":"GET","url":"http://example.com/a","auth_provider":"github"}`,
		"unknown connector": `{"method":"GET","url":"https://example.com/a","auth_provider":"unlisted"}`,
		"supplied credential": `{"method":"GET","url":"https://example.com/a","auth_provider":"github",` +
			`"headers":[{"key":"Authorization","value":"Bearer synthetic"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			trip := func() locationRoundTrip { return replyWith(http.StatusForbidden, nil, http.NoBody) }
			eachForm(t, trip, func(t *testing.T, c *transport.Client, structured bool) {
				t.Helper()

				ctx, failure := audit.WithFailure(t.Context())
				if _, err := executeLocation(ctx, c, args, gapProvider{&locationProvider{}}, structured); err == nil {
					t.Fatal("request was not refused")
				}
				if gaps := failure.Gaps(); len(gaps.Groups()) != 0 {
					t.Errorf("gaps = %+v, want none", gaps.Groups())
				}
			})
		})
	}
}

// A success clears the gap only when it asked for the same thing.
func TestExecute_RetryClearsGap(t *testing.T) {
	t.Parallel()

	const denied = `{"method":"GET","url":"https://example.com/a?page=1","auth_provider":"github",` +
		`"headers":[{"key":"Accept","value":"text/plain"}]}`
	for name, tc := range map[string]struct {
		retry  string
		clears bool
	}{
		"same request": {denied, true},
		"other format, limits and port": {
			`{"method":"GET","url":"https://EXAMPLE.com:443/a?page=1","auth_provider":"GitHub",` +
				`"timeout_seconds":5,"max_response_body_size":4096}`, true,
		},
		"other path":   {`{"method":"GET","url":"https://example.com/b?page=1","auth_provider":"github"}`, false},
		"other query":  {`{"method":"GET","url":"https://example.com/a?page=2","auth_provider":"github"}`, false},
		"other method": {`{"method":"HEAD","url":"https://example.com/a?page=1","auth_provider":"github"}`, false},
		"other body": {
			`{"method":"GET","url":"https://example.com/a?page=1","auth_provider":"github","body":"x"}`, false,
		},
		"other operation header": {
			`{"method":"GET","url":"https://example.com/a?page=1","auth_provider":"github",` +
				`"headers":[{"key":"X-Amz-Target","value":"Get"}]}`, false,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			trip := func() locationRoundTrip { return deniedThen(replyWith(http.StatusOK, nil, http.NoBody)) }
			eachForm(t, trip, func(t *testing.T, c *transport.Client, structured bool) {
				t.Helper()

				ctx, failure := audit.WithFailure(t.Context())
				for _, args := range []string{denied, tc.retry} {
					if _, err := executeLocation(
						ctx,
						c,
						args,
						gapProvider{&locationProvider{}},
						structured,
					); err != nil {
						t.Fatal(err)
					}
				}
				if gaps := failure.Gaps(); (len(gaps.Groups()) == 0) != tc.clears {
					t.Errorf("gaps = %+v, want cleared = %v", gaps.Groups(), tc.clears)
				}
			})
		})
	}
}

// A success that did not deliver its result leaves an earlier gap open and adds none.
func TestExecute_UndeliveredSuccessKeepsGap(t *testing.T) {
	t.Parallel()

	const limit = 96
	document := `{"items":["` + strings.Repeat("x", limit) + `"]}`
	for name, tc := range map[string]struct {
		status       int
		content, out string
		clears       bool
	}{
		"delivered":       {http.StatusOK, "application/json", `{"items":[]}`, true},
		"clipped text":    {http.StatusOK, "text/plain", strings.Repeat("word ", limit), true},
		"cut document":    {http.StatusOK, "application/json", document, false},
		"broken document": {http.StatusOK, "application/json", `{"items":`, false},
		"pending":         {http.StatusAccepted, "application/json", `{"items":[]}`, false},
		"upgrade":         {http.StatusSwitchingProtocols, "text/plain", "", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			trip := func() locationRoundTrip {
				retry := replyWith(tc.status, http.Header{"Content-Type": {tc.content}}, strings.NewReader(tc.out))

				return deniedThen(retry)
			}
			eachForm(t, trip, func(t *testing.T, c *transport.Client, structured bool) {
				t.Helper()

				args := fmt.Sprintf(`{"method":"GET","url":"https://example.com/a","auth_provider":"github",`+
					`"max_response_body_size":%d}`, limit)
				ctx, failure := audit.WithFailure(t.Context())
				for range 2 {
					if _, err := executeLocation(
						ctx,
						c,
						args,
						gapProvider{&locationProvider{}},
						structured,
					); err != nil {
						t.Fatal(err)
					}
				}
				gaps := failure.Gaps()
				groups := gaps.Groups()
				if tc.clears != (len(groups) == 0) || !tc.clears && groups[0].Reason != audit.GapDenied {
					t.Errorf("gaps = %+v, want cleared = %v", groups, tc.clears)
				}
			})
		})
	}
}

// The direct form clips the headers and the body together, so a small limit can end before the body starts. Both forms
// can also cut a body inside its first character.
func TestExecute_BodyCutBeforeItStartsKeepsGap(t *testing.T) {
	t.Parallel()

	const args = `{"method":"GET","url":"https://example.com/a","auth_provider":"github","max_response_body_size":%d}`
	headers := len("HTTP/0.0 200 OK\r\nContent-Length: 3\r\nContent-Type: text/plain\r\n\r\n")
	for name, tc := range map[string]struct {
		body               string
		limit              int
		direct, structured bool // Whether the retry clears the gap.
	}{
		"limit inside the headers":       {"abc", 10, false, true},
		"limit at the end of headers":    {"abc", headers, false, true},
		"one byte of the body":           {"abc", headers + 1, true, true},
		"limit inside a character":       {"\u20ac", headers + 1, false, true},
		"one byte of a longer character": {"\u20ac", 1, false, false},
		"no body to deliver":             {"", len("HTTP/0.0 200 OK\r\n"), true, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			trip := func() locationRoundTrip {
				header := http.Header{"Content-Type": {"text/plain"}}

				return deniedThen(replyWith(http.StatusOK, header, strings.NewReader(tc.body)))
			}
			eachForm(t, trip, func(t *testing.T, c *transport.Client, structured bool) {
				t.Helper()

				ctx, failure := audit.WithFailure(t.Context())
				for range 2 {
					request := fmt.Sprintf(args, tc.limit)
					if _, err := executeLocation(
						ctx,
						c,
						request,
						gapProvider{&locationProvider{}},
						structured,
					); err != nil {
						t.Fatal(err)
					}
				}
				clears := tc.direct
				if structured {
					clears = tc.structured
				}
				if gaps := failure.Gaps(); (len(gaps.Groups()) == 0) != clears {
					t.Errorf("gaps = %+v, want cleared = %v", gaps.Groups(), clears)
				}
			})
		})
	}
}

// S3 says that a bucket has no policy with a 404, which answers the question as well as a success does.
func TestExecute_ConfirmedAbsenceClearsGap(t *testing.T) {
	t.Parallel()

	const args = `{"method":"GET","url":"https://example.com/?policy","auth_provider":"aws","aws_auth":{"service":"s3"}}`
	for code, clears := range map[string]bool{"NoSuchBucketPolicy": true, "NoSuchDistribution": false} {
		t.Run(code, func(t *testing.T) {
			t.Parallel()

			trip := func() locationRoundTrip {
				return deniedThen(replyWith(
					http.StatusNotFound, http.Header{"Content-Type": {"application/xml"}},
					strings.NewReader("<Error><Code>"+code+"</Code></Error>"),
				))
			}
			eachForm(t, trip, func(t *testing.T, c *transport.Client, structured bool) {
				t.Helper()

				ctx, failure := audit.WithFailure(t.Context())
				p := gapProviderAs{gapProvider{&locationProvider{}}, "aws"}
				for range 2 {
					if _, err := executeLocation(ctx, c, args, p, structured); err != nil {
						t.Fatal(err)
					}
				}
				if gaps := failure.Gaps(); (len(gaps.Groups()) == 0) != clears {
					t.Errorf("gaps = %+v, want cleared = %v", gaps.Groups(), clears)
				}
			})
		})
	}
}

// Private endpoints of two clusters can share an address, so reading one says nothing about the other.
func TestExecute_ClusterIsPartOfTheTarget(t *testing.T) {
	t.Parallel()

	const args = `{"method":"GET","url":"https://10.0.0.2/api/v1/namespaces","auth_provider":"%s","%s_auth":%s}`
	for connector, blocks := range map[string][2]string{
		"eks": {`{"cluster_name":"a","region":"us-east-1"}`, `{"cluster_name":"b","region":"us-east-1"}`},
		"gke": {
			`{"cluster_name":"c","location":"us-central1","project":"project-a"}`,
			`{"cluster_name":"c","location":"us-central1","project":"project-b"}`,
		},
		"aks": {
			`{"cluster_name":"c","resource_group":"a","subscription_id":"00000000-0000-0000-0000-000000000000"}`,
			`{"cluster_name":"c","resource_group":"b","subscription_id":"00000000-0000-0000-0000-000000000000"}`,
		},
	} {
		// The connector reads only the lower-case key, so the other one must not choose the target.
		decoy := blocks[1] + `,"` + strings.ToUpper(connector) + `_AUTH":` + blocks[0]
		for name, retry := range map[string]string{
			"same cluster": blocks[0], "other cluster": blocks[1], "other cluster with a decoy": decoy,
		} {
			t.Run(connector+"/"+name, func(t *testing.T) {
				t.Parallel()

				trip := func() locationRoundTrip { return deniedThen(replyWith(http.StatusOK, nil, http.NoBody)) }
				eachForm(t, trip, func(t *testing.T, c *transport.Client, structured bool) {
					t.Helper()

					ctx, failure := audit.WithFailure(t.Context())
					p := gapProviderAs{gapProvider{&locationProvider{}}, connector}
					for _, block := range []string{blocks[0], retry} {
						request := fmt.Sprintf(args, connector, connector, block)
						if _, err := executeLocation(ctx, c, request, p, structured); err != nil {
							t.Fatal(err)
						}
					}
					if gaps := failure.Gaps(); (len(gaps.Groups()) == 0) != (retry == blocks[0]) {
						t.Errorf("gaps = %+v", gaps.Groups())
					}
				})
			})
		}
	}
}

// Without a complete block, a managed cluster request names no cluster. The corrected request must not leave a stale
// gap.
func TestExecute_UnnamedClusterLeavesNoGap(t *testing.T) {
	t.Parallel()

	for connector, blocks := range map[string][]string{
		"eks": {"", "null", "{}", `{"region":"us-east-1"}`, `{"cluster_name":"a","region":"nowhere"}`},
		"gke": {"", "null", "{}", `{"cluster_name":"c"}`, `{"cluster_name":"c","location":"us-central1","project":"P"}`},
		"aks": {"", "null", "{}", `{"cluster_name":"c","resource_group":"a"}`},
	} {
		t.Run(connector, func(t *testing.T) {
			t.Parallel()

			trip := func() locationRoundTrip { return replyWith(http.StatusForbidden, nil, http.NoBody) }
			eachForm(t, trip, func(t *testing.T, c *transport.Client, structured bool) {
				t.Helper()

				p := gapProviderAs{gapProvider{&locationProvider{}}, connector}
				for _, block := range blocks {
					if block != "" {
						block = fmt.Sprintf(`,"%s_auth":%s`, connector, block)
					}
					args := fmt.Sprintf(
						`{"method":"GET","url":"https://10.0.0.2/api","auth_provider":"%s"%s}`,
						connector,
						block,
					)
					ctx, failure := audit.WithFailure(t.Context())
					if _, err := executeLocation(ctx, c, args, p, structured); err != nil {
						t.Fatal(err)
					}
					if gaps := failure.Gaps(); len(gaps.Groups()) != 0 {
						t.Errorf("%s: gaps = %+v, want none", args, gaps.Groups())
					}
				}
			})
		})
	}
}

// Dispatch folds case as Unicode does, so a long s in the name still reaches the connector. The gap must follow it.
func TestExecute_FoldedConnectorName(t *testing.T) {
	t.Parallel()

	const args = `{"method":"GET","url":"https://10.0.0.2/api","auth_provider":"%s","eks_auth":{"cluster_name":"a"}}`
	trip := func() locationRoundTrip { return deniedThen(replyWith(http.StatusOK, nil, http.NoBody)) }
	eachForm(t, trip, func(t *testing.T, c *transport.Client, structured bool) {
		t.Helper()

		ctx, failure := audit.WithFailure(t.Context())
		p := gapProviderAs{gapProvider{&locationProvider{}}, "eks"}
		for i, name := range []string{"ek\u017f", "eks"} {
			if _, err := executeLocation(ctx, c, fmt.Sprintf(args, name), p, structured); err != nil {
				t.Fatal(err)
			}
			gaps := failure.Gaps()
			groups := gaps.Groups()
			if i == 0 && (len(groups) != 1 || groups[0].Connector != "EKS") || i == 1 && len(groups) != 0 {
				t.Errorf("gaps after %q = %+v", name, groups)
			}
		}
	})
}

// A 404 that names an absence clears nothing if its body was withheld. The body alone fits the limit here, so the
// direct form withholds it only while formatting.
func TestExecute_WithheldAbsenceKeepsGap(t *testing.T) {
	t.Parallel()

	const (
		body = "<Error><Code>NoSuchBucketPolicy</Code></Error>"
		args = `{"method":"GET","url":"https://example.com/?policy","auth_provider":"aws","aws_auth":{"service":"s3"},` +
			`"max_response_body_size":%d}`
	)
	trip := func() locationRoundTrip {
		return deniedThen(replyWith(
			http.StatusNotFound, http.Header{"Content-Type": {"application/xml"}}, strings.NewReader(body),
		))
	}
	eachForm(t, trip, func(t *testing.T, c *transport.Client, structured bool) {
		t.Helper()

		limit := len(body)
		if structured {
			limit--
		}
		ctx, failure := audit.WithFailure(t.Context())
		p := gapProviderAs{gapProvider{&locationProvider{}}, "aws"}
		for range 2 {
			if _, err := executeLocation(ctx, c, fmt.Sprintf(args, limit), p, structured); err != nil {
				t.Fatal(err)
			}
		}
		if gaps := failure.Gaps(); len(gaps.Groups()) != 1 {
			t.Errorf("gaps = %+v, want one", gaps.Groups())
		}
	})
}

// The names come from the gate, but a catalog can hold token-shaped text and one request can match many routes.
func TestExecute_GapOperations(t *testing.T) {
	t.Parallel()

	authorize := func(ctx context.Context, _ authreq.View, _ authreq.ProviderArgs) error {
		for _, name := range []string{"issues", "contents", "not a name", "issues", "pulls", "actions"} {
			authreq.RecordOperation(ctx, name)
		}

		return nil
	}
	trip := func() locationRoundTrip { return replyWith(http.StatusForbidden, nil, http.NoBody) }
	eachForm(t, trip, func(t *testing.T, c *transport.Client, structured bool) {
		t.Helper()

		ctx, failure := audit.WithFailure(t.Context())
		if _, err := executeLocation(
			ctx, c, gapArgs, gapProvider{&locationProvider{authorize: authorize}}, structured,
		); err != nil {
			t.Fatal(err)
		}
		gaps := failure.Gaps()
		if got := gaps.Groups(); len(got) != 1 || got[0].Operation != "actions or contents or issues" {
			t.Errorf("gaps = %+v", got)
		}
	})
}
