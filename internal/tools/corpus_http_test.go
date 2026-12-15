package tools_test

import (
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/auth/authtest"
	"github.com/cynative/cynative/internal/redact"
	"github.com/cynative/cynative/internal/redact/corpustest"
	"github.com/cynative/cynative/internal/schema"
	"github.com/cynative/cynative/internal/tools"
	"github.com/cynative/cynative/internal/transport"
)

const (
	corpusBigCap  = 1 << 20
	corpusPartial = "CANARYcut" // the retained bytes of a plant that a cap cuts.
)

// corpusTokens parses a complete body with the row's own parser and returns its typed string values.
func corpusTokens(t *testing.T, row, body string) []string {
	t.Helper()
	switch {
	case strings.HasPrefix(row, "json-"):
		if _, err := corpustest.Strings(body); err != nil {
			t.Errorf("JSON does not parse: %v\n%s", err, body)
		}

		return corpustest.Views(body)
	case strings.HasPrefix(row, "xml-"):
		return corpusXMLTokens(t, body)
	default:
		var doc any
		if err := yaml.Unmarshal([]byte(body), &doc); err != nil {
			t.Errorf("YAML does not parse: %v\n%s", err, body)
		}

		return []string{body}
	}
}

// corpusXMLTokens returns the character data and attribute values of a complete XML body.
func corpusXMLTokens(t *testing.T, body string) []string {
	t.Helper()
	var toks []string
	dec := xml.NewDecoder(strings.NewReader(body))
	for {
		tok, err := dec.Token()
		if err != nil {
			if !errors.Is(err, io.EOF) {
				t.Errorf("XML does not parse: %v\n%s", err, body)
			}

			return toks
		}
		switch v := tok.(type) {
		case xml.CharData:
			toks = append(toks, string(v))
		case xml.StartElement:
			for _, a := range v.Attr {
				toks = append(toks, a.Value)
			}
		}
	}
}

// corpusServer serves body with the content type and counts its requests.
func corpusServer(t *testing.T, ctype, body string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", ctype)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)

	return srv, &hits
}

// corpusHTTPTool is the real http_request tool trusting the server's certificate through the loopback provider.
func corpusHTTPTool(t *testing.T, srv *httptest.Server) schema.InvokableTool {
	t.Helper()

	return tools.NewHTTPRequestTool([]auth.Provider{&authtest.LoopbackProvider{CACert: tlsCertBase64(t, srv)}}, nil)
}

type corpusReply struct {
	out, body string
	truncated bool
	size      int // bytes the cap bounds: the dump before its marker, or the structured body.
}

// corpusRequest runs the real http_request tool once against a loopback TLS server and checks its audit marks.
func corpusRequest(t *testing.T, ctype, input string, capBytes int, structured bool) corpusReply {
	t.Helper()
	srv, hits := corpusServer(t, ctype, input)
	tool := corpusHTTPTool(t, srv)
	args, _ := json.Marshal(map[string]any{
		"method": "GET", "url": srv.URL, "auth_provider": "loopback", "max_response_body_size": capBytes,
	})
	ctx, fail := audit.WithFailure(t.Context())
	var reply corpusReply
	var err error
	if structured {
		reply.out, err = tool.(schema.StructuredRunner).StructuredRun(ctx, string(args))
	} else {
		reply.out, err = tool.Run(ctx, string(args))
	}
	if err != nil {
		t.Fatalf("tool error: %v", err)
	}
	if hits.Load() != 1 || fail.Failed() || fail.Progress() != 1 {
		t.Fatalf("requests=%d failed=%v progress=%d, want 1, false, 1\n%s", hits.Load(), fail.Failed(),
			fail.Progress(), reply.out)
	}
	if structured {
		var resp transport.Response // inspected here, before any sandbox ingress.
		if err = json.Unmarshal([]byte(reply.out), &resp); err != nil || resp.Status != http.StatusOK {
			t.Fatalf("structured result: status %d, err %v\n%s", resp.Status, err, reply.out)
		}
		reply.body, reply.truncated, reply.size = resp.Body, resp.Truncated, len(resp.Body)

		return reply
	}
	head, body, _ := strings.Cut(reply.out, "\r\n\r\n")
	if !strings.HasPrefix(head, "HTTP/1.1 200") {
		t.Fatalf("dump status line: %q", head)
	}
	reply.body, reply.truncated = strings.CutSuffix(
		body,
		"\n\n... [Response truncated at "+strconv.Itoa(capBytes)+" bytes]",
	)
	reply.size = len(head) + len("\r\n\r\n") + len(reply.body)

	return reply
}

func corpusType(row string) string {
	switch {
	case strings.HasPrefix(row, "json-"):
		return "application/json"
	case strings.HasPrefix(row, "xml-"):
		return "application/xml"
	case strings.HasPrefix(row, "yaml-"):
		return "application/yaml"
	}

	return "text/plain"
}

// corpusCuts returns the (dump, structured) caps of the cut body row: each lands after the first nine bytes of CutAfter.
func corpusCuts(t *testing.T, srvInput, ctype string) (int, int) {
	t.Helper()
	at := strings.Index(srvInput, corpustest.CutAfter) + len(corpusPartial)
	if strings.Index(srvInput, corpustest.CutBefore)+len(corpustest.CutBefore) >= at {
		t.Fatal("the full plant must sit before the cap")
	}
	srv, _ := corpusServer(t, ctype, srvInput)
	resp, err := srv.Client().Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	dump, _ := httputil.DumpResponse(resp, true)

	return len(dump) - len(srvInput) + at, at
}

// corpusCall describes one request: the cap and the result mode.
type corpusCall struct {
	capBytes   int
	structured bool
}

func TestCorpusHTTP(t *testing.T) {
	t.Parallel()
	corpustest.Run(t, "TestCorpusHTTP", func(t *testing.T, n *corpustest.Named) {
		ctype := corpusType(n.Row)
		calls := []corpusCall{{corpusBigCap, false}, {corpusBigCap, true}}
		switch {
		case n.Row == "json-cut-body":
			dump, body := corpusCuts(t, n.Input, ctype)
			cuts := map[string]corpusCall{
				"body-cap": {body, true}, "dump-cap": {dump, false}, "structured-oversized": {len(n.Input), true},
			}
			c, ok := cuts[n.Name]
			if !ok {
				t.Fatalf("unknown scenario %s/%s", n.Row, n.Name)
			}
			calls = []corpusCall{c}
		case ctype == "text/plain" && !strings.HasPrefix(n.Row, "text-") && n.Row != "b-signed-hosts":
			t.Fatalf("unknown scenario %s/%s", n.Row, n.Name)
		}
		for _, c := range calls {
			corpusCheck(t, n, corpusRequest(t, ctype, n.Input, c.capBytes, c.structured), c)
		}
	})
}

// corpusOver pins today's over-redaction of a Pending kept value, so the item that fixes it must update the pin.
var corpusOver = map[string]string{ //nolint:gochecknoglobals // immutable pin table.
	"text-prose-kept/bearer-prose": "Send the header as Bearer <token>[REDACTED:credential-field]",
}

// corpusCheck applies delivery, preservation, disclosure and the second pass to one reply.
func corpusCheck(t *testing.T, n *corpustest.Named, got corpusReply, c corpusCall) {
	t.Helper()
	if cut := n.Row == "json-cut-body"; got.truncated != cut || (cut && got.size != c.capBytes) {
		t.Errorf("truncated=%v size=%d, want %v at cap %d\n%s", got.truncated, got.size, cut, c.capBytes, got.out)
	}
	toks := []string{got.body}
	if complete := !strings.Contains(n.Row+n.Name, "cut") && !strings.Contains(n.Row, "malformed") &&
		!strings.HasPrefix(n.Row, "text-") && n.Row != "b-signed-hosts"; complete {
		toks = append(toks, corpusTokens(t, n.Row, got.body)...)
	}
	for _, keep := range n.Keep {
		if over, ok := corpusOver[n.Row+"/"+n.Name]; ok && n.State == corpustest.Pending {
			keep = over
		}
		if !slices.ContainsFunc(toks, func(tok string) bool { return strings.Contains(tok, keep) }) {
			t.Errorf("keep %q missing\n%s", keep, got.out)
		}
	}
	subject := got.out
	if c.structured {
		subject = got.body
	}
	corpustest.Check(t, n, subject, corpustest.Pins(n, 1))
	// A cut body ends inside a placeholder, so only an uncut body is a fixed point.
	if again := redact.New().Redact(got.body); !got.truncated && again != got.body {
		t.Errorf("second pass changed the body:\n%q\n%q", got.body, again)
	}
}
