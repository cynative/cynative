package transport_test

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/redact"
	"github.com/cynative/cynative/internal/toolcall"
	"github.com/cynative/cynative/internal/transport"
)

func redactionResponse(contentType, body string) *transport.Client {
	wire := fmt.Sprintf("HTTP/1.1 200 private-phrase\r\nContent-Type: %s\r\nContent-Length: %d\r\n"+
		"Set-Cookie: private-cookie\r\nX-Info: {\"password\":\"private-header\",\"id\":42}\r\n\r\n%s",
		contentType, len(body), body)
	return newLocationClient(redact.NewMCP(auth.IsSignedRedirectHost), rawLocationWire(wire))
}

func TestResponse_KeepsCompleteDataOnBothExits(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ media, body, safe string }{
		{
			"application/json", `{"value":"private-data","name":"DB_PASSWORD","nextPageToken":"cursor=="}`,
			`{"value":"[REDACTED:credential-field]","name":"DB_PASSWORD","nextPageToken":"cursor=="}`,
		},
		{
			"application/xml", `<List><Token>private-data</Token><IsTruncated>false</IsTruncated></List>`,
			`<List><Token>[REDACTED:credential-field]</Token><IsTruncated>false</IsTruncated></List>`,
		},
		{
			"application/vnd.github.raw+json", "- name: DB_PASSWORD\n  value: private-data\n- name: DB_HOST\n  value: db\n",
			"- name: DB_PASSWORD\n  value: '[REDACTED:credential-field]'\n- name: DB_HOST\n  value: db\n",
		},
		{"text/plain", "hello\xffworld", "hello�world"},
		{"application/json", `{"name":"a�b"}`, `{"name":"a�b"}`},
		{"application/json", "", ""},
	} {
		t.Run(tc.media, func(t *testing.T) {
			t.Parallel()
			providers := []auth.Provider{&locationProvider{}}
			c := redactionResponse(tc.media, tc.body)
			args := requestArgsForLocation(t, locationIssuer, 1024)
			resp, err := c.ExecuteStructured(t.Context(), args, providers)
			if err != nil || resp.Truncated || resp.Reason != "" || resp.Body != tc.safe ||
				resp.StatusText != "200 OK" {
				t.Fatalf("structured response = %+v (%v)", resp, err)
			}
			h := http.Header(resp.Headers)
			if h.Get("Content-Length") != strconv.Itoa(len(tc.safe)) || h.Get("Set-Cookie") != "[REDACTED:header]" ||
				h.Get("X-Info") != `{"password":"[REDACTED:credential-field]","id":42}` {
				t.Errorf("response headers = %v", h)
			}
			dump, status, err := c.Execute(t.Context(), args, providers)
			_, delivered, ok := strings.Cut(dump, "\r\n\r\n")
			if !ok || delivered != tc.safe || err != nil || status != 200 || !strings.Contains(dump, "200 OK") ||
				strings.Contains(dump, "private-") || !strings.Contains(dump, `"id":42`) {
				t.Fatalf("direct response = %q (%v)", dump, err)
			}
		})
	}
}

func TestResponse_WithholdsIncompleteDocuments(t *testing.T) {
	t.Parallel()
	padding := strings.Repeat("x", 512)
	for _, tc := range []struct {
		name, media, body, reason string
		limit                     int
	}{
		{"cut before JSON name", "application/json", `{"value":"private-data","meta":"` + padding + `","name":"API_KEY"}`, "cut", 256},
		{"cut before YAML name", "text/plain", "value: private-data\nmeta: " + padding + "\nname: DB_PASSWORD", "cut", 256},
		{"cut XML", "application/xml", "<List><Token>private-data</Token>" + padding + "</List>", "cut", 256},
		{"broken JSON", "application/json", `{"value":"private-data"} unexpected`, "parse", 256},
		{"invalid UTF-8 in JSON", "application/json", "{\"name\":\"a\xffb\"}", "parse", 256},
		{"invalid UTF-8 in detected JSON", "text/plain", "{\"name\":\"a\xffb\"}", "parse", 256},
		{"broken XML", "application/xml", "<a><x>private-data</a>", "parse", 256},
		{"broken YAML", "text/yaml", "x: [private-data", "parse", 256},
		{"no room for marker", "application/json", `{"token":"private-data"}`, "cut", 5},
		{"grew during redaction", "application/json", "{" + strings.Repeat(`"token":"x",`, 18) + `"a":1}`, "cut", 256},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			const marker = "[REDACTED:unparsed]"
			want := marker
			if tc.limit < len(marker) {
				want = ""
			}
			c := redactionResponse(tc.media, tc.body)
			args := requestArgsForLocation(t, locationIssuer, tc.limit)
			providers := []auth.Provider{&locationProvider{}}
			ctx, result := audit.WithResult(t.Context())
			resp, err := c.ExecuteStructured(ctx, args, providers)
			if err != nil || !resp.Truncated || resp.Reason != tc.reason || resp.Body != want ||
				!result.Facts().Truncated {
				t.Fatalf("structured response = %+v (%v), audit = %+v", resp, err, result.Facts())
			}
			ctx, result = audit.WithResult(t.Context())
			dump, _, err := c.Execute(ctx, args, providers)
			if err != nil || strings.Contains(dump, "private-") || !strings.Contains(dump, want) ||
				!strings.Contains(dump, "[body withheld: "+tc.reason+"]") ||
				!strings.Contains(dump, "[Response truncated at") || !result.Facts().Truncated {
				t.Fatalf("direct response = %q (%v), audit = %+v", dump, err, result.Facts())
			}
		})
	}
}

func TestResponse_DumpOverheadDoesNotSplitJSON(t *testing.T) {
	t.Parallel()
	const limit = 256
	body := `{"message":"` + strings.Repeat("x", 180) + `"}`
	c := redactionResponse("application/json", body)
	args := requestArgsForLocation(t, locationIssuer, limit)
	providers := []auth.Provider{&locationProvider{}}
	structured, err := c.ExecuteStructured(t.Context(), args, providers)
	if err != nil || structured.Body != body || structured.Truncated {
		t.Fatalf("structured response = %+v (%v)", structured, err)
	}
	ctx, result := audit.WithResult(t.Context())
	dump, _, err := c.Execute(ctx, args, providers)
	if err != nil || strings.Contains(dump, `{"message"`) || !strings.Contains(dump, "[body withheld: cut]") ||
		!result.Facts().Truncated {
		t.Fatalf("direct response = %q (%v), audit = %+v", dump, err, result.Facts())
	}
}

func TestResponse_ClipsExpandedProse(t *testing.T) {
	t.Parallel()
	const limit = 24
	const full = "password=[REDACTED:credential-field]"
	c := redactionResponse("text/plain", "password=private-value")
	ctx, result := audit.WithResult(t.Context())
	resp, err := c.ExecuteStructured(
		ctx,
		requestArgsForLocation(t, locationIssuer, limit),
		[]auth.Provider{&locationProvider{}},
	)
	if err != nil || !resp.Truncated || resp.Reason != "" || resp.Body != full[:limit] ||
		!result.Facts().Truncated ||
		result.Facts().ResponseBytes != limit {
		t.Fatalf("response = %+v (%v), audit = %+v", resp, err, result.Facts())
	}
}

func TestResponse_ChunkedWorkflowReachesModel(t *testing.T) {
	t.Parallel()

	const body = "permissions:\n  id-token: write\nenv:\n  TOKEN: ${{ secrets.CI }}\n  DB_PASSWORD: private-value\n" +
		"steps:\n  - run: echo a && echo b\n"
	wire := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/vnd.github.raw+json\r\n"+
		"Transfer-Encoding: chunked\r\nTrailer: X-Info, Set-Cookie\r\n\r\n%x\r\n%s\r\n0\r\n"+
		"X-Info: west\r\nSet-Cookie: private-cookie\r\n\r\n", len(body), body)
	r := redact.NewMCP(auth.IsSignedRedirectHost)
	c := newLocationClient(r, rawLocationWire(wire))
	dump, _, err := c.Execute(
		t.Context(),
		requestArgsForLocation(t, locationIssuer, 2048),
		[]auth.Provider{&locationProvider{}},
	)
	if err != nil {
		t.Fatal(err)
	}
	front, delivered, _ := strings.Cut(dump, "\r\n\r\n")
	want := strings.ReplaceAll(body, "private-value", "'[REDACTED:credential-field]'")
	if delivered != want || !strings.Contains(front, "Trailer-X-Info: west") ||
		!strings.Contains(front, "Trailer-Set-Cookie: [REDACTED:header]") || strings.Contains(dump, "private-") ||
		strings.Contains(front, "chunked") {
		t.Fatalf("response = %q", dump)
	}
	fenced := toolcall.WrapUntrusted("http_request", dump)
	if got := toolcall.RedactMessage(fenced, redact.New().Redact); got != fenced || r.Redact(dump) != dump {
		t.Errorf("workflow changed at the model or MCP boundary, got %q", got)
	}
}

func TestResponse_PreservesRepresentationLength(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct{ method, status string }{
		{http.MethodHead, "200 OK"},
		{http.MethodGet, "304 Not Modified"},
	} {
		c := newCLILocationClient(rawLocationWire("HTTP/1.1 " + tc.status + "\r\nContent-Length: 1234\r\n\r\n"))
		args := strings.Replace(requestArgsForLocation(t, locationIssuer, 1024), `"GET"`, `"`+tc.method+`"`, 1)
		resp, err := c.ExecuteStructured(t.Context(), args, []auth.Provider{&locationProvider{}})
		if err != nil || resp.Body != "" || resp.Truncated ||
			http.Header(resp.Headers).Get("Content-Length") != "1234" {
			t.Errorf("%s %s response = %+v (%v)", tc.method, tc.status, resp, err)
		}
		dump, _, err := c.Execute(t.Context(), args, []auth.Provider{&locationProvider{}})
		if err != nil || !strings.Contains(dump, "Content-Length: 1234\r\n") {
			t.Errorf("%s %s dump = %q (%v)", tc.method, tc.status, dump, err)
		}
	}
}
