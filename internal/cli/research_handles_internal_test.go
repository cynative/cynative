package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/auth/authreq"
	"github.com/cynative/cynative/internal/auth/authtest"
	"github.com/cynative/cynative/internal/config"
	"github.com/cynative/cynative/internal/schema"
	"github.com/cynative/cynative/internal/transport"
)

const (
	plantedSig  = "PLANTEDSIG"
	reasonURL   = "https://user:fixture-pass@codeload.github.com/o/r?token=fixture-opaque"
	brokenIssue = "/issue?case=broken"
	signedURI   = "/signed?sig=" + plantedSig
	brokenURI   = "/broken?sig=" + plantedSig
)

type handleProvider struct{ authtest.LoopbackProvider }

func (*handleProvider) EligibleRedirect(_ context.Context, view authreq.View, status int, _ string) bool {
	return status == http.StatusFound && view.Path == "/issue"
}

type transcriptModel func([]*schema.Message) *schema.Message

func (m transcriptModel) Generate(
	_ context.Context, msgs []*schema.Message, _ []*schema.ToolInfo,
) (schema.Generation, error) {
	return schema.Generation{Message: m(msgs)}, nil
}

func (transcriptModel) Shutdown() {}

func TestResearch_RedirectHandlesAcrossTurns(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	var uris []string
	var origin string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uri := r.URL.RequestURI()
		mu.Lock()
		uris = append(uris, uri)
		mu.Unlock()
		switch uri {
		case "/issue", brokenIssue:
			target := map[string]string{"/issue": signedURI, brokenIssue: brokenURI}[uri]
			w.Header().Set("Location", origin+target)
			w.WriteHeader(http.StatusFound)
		case brokenURI, "/reason":
			conn, buf, err := http.NewResponseController(w).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			wire := "HTTP/1.1 " + plantedSig + "\r\n\r\n"
			if uri == "/reason" {
				wire = "HTTP/1.1 302 " + reasonURL + "\r\nContent-Location: " + reasonURL +
					"\r\nConnection: close\r\n\r\nhttps%3A%2F%2Fu%3Apa%252Fss%40h.test%2Fx"
			}
			_, _ = buf.WriteString(wire)
			if flushErr := buf.Flush(); flushErr != nil {
				t.Error(flushErr)
			}
		case signedURI:
			w.WriteHeader(http.StatusOK)
		}
	}))
	origin = "https://" + srv.Listener.Addr().String()
	srv.StartTLS()
	t.Cleanup(srv.Close)

	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	provider := &handleProvider{authtest.LoopbackProvider{CACert: base64.StdEncoding.EncodeToString(cert)}}
	var auditBuf, verbose, out bytes.Buffer
	d := testDeps()
	d.ui, d.errOut, d.out = &fakeUI{inputs: []string{"second turn"}}, &verbose, &out
	d.getProviders = func(_ auth.HardeningConfig, _ bool, onStatus func(auth.ConnectorStatus)) []auth.Provider {
		providers := loopbackProviders(onStatus)
		providers[0] = provider
		return providers
	}
	d.newAuditSink = func(config.Config, *audit.AgentProvenance) (audit.Sink, func() error, error) {
		return audit.New(&auditBuf, auditRedactors()...), func() error { return nil }, nil
	}
	model, handles := redirectTranscript(t, origin)
	d.newChatModel = func(context.Context, config.Config, func(schema.Usage)) (chatModel, error) {
		return model, nil
	}
	flags := researchFlags{interactive: true, verbose: true}
	if err := d.runResearch(t.Context(), taskReq("first turn"), validCfg(), flags); err != nil {
		t.Fatal(err)
	}
	srv.Close()
	want := []string{"/issue", signedURI, brokenIssue, brokenURI, brokenURI, "/reason", "/issue"}
	if !slices.Equal(uris, want) || !strings.Contains(out.String(), "second done") {
		t.Errorf("wire requests = %q, want %q, output = %q", uris, want, out.String())
	}
	if !strings.Contains(verbose.String(), "🔧 http_request\n") ||
		strings.Contains(verbose.String(), transport.HandlePrefix) || strings.Contains(verbose.String(), plantedSig) {
		t.Errorf("unexpected verbose output: %q", verbose.String())
	}
	if strings.Contains(auditBuf.String(), plantedSig) {
		t.Error("audit JSONL contains the planted signature")
	}
	for _, handle := range (*handles)[:min(len(*handles), 2)] {
		if !strings.Contains(auditBuf.String(), `"arguments":{"url":"`+handle+`"`) {
			t.Errorf("audit arguments.url lacks %q", handle)
		}
	}
}

func redirectTranscript(t *testing.T, origin string) (transcriptModel, *[]string) {
	t.Helper()
	var handles []string
	readHandle := func(result, index string, remember bool) string {
		t.Helper()
		re := regexp.MustCompile(transport.HandlePrefix + `[a-z2-7]+:` + index + `:127\.0\.0\.1`)
		handle := re.FindString(result)
		if handle == "" {
			t.Fatalf("tool result %q lacks an index-%s handle", result, index)
		}
		if remember {
			handles = append(handles, handle)
		}
		return handle
	}
	check := func(got, want string) {
		t.Helper()
		if got != want {
			t.Errorf("tool payload = %q, want %q", got, want)
		}
	}
	args := func(url string) string {
		return fmt.Sprintf(`{"url":%q,"method":"GET","auth_provider":"loopback"}`, url)
	}
	mint := func(path string) string {
		return `console.log((await http_request(` + args(origin+path) + `)).headers.Location[0]);`
	}
	var step int
	call := func(name, args string) *schema.Message {
		block := schema.ToolCallBlock{ID: strconv.Itoa(step), Name: name, Arguments: args}
		return schema.AssistantMessage("", []schema.ToolCallBlock{block})
	}
	script := func(code string) *schema.Message { return call("code_execution", scriptArgs(t, code)) }
	request := func(url string) *schema.Message { return call("http_request", args(url)) }
	steps := []func(string) *schema.Message{
		func(string) *schema.Message { return call("task", `{"description":"mint in a sub-run"}`) },
		func(string) *schema.Message { return script(mint("/issue")) },
		func(result string) *schema.Message { return assistantMsg(readHandle(result, "1", true)) },
		func(result string) *schema.Message { return request(readHandle(result, "1", false)) },
		func(string) *schema.Message { return script(mint(brokenIssue)) },
		func(result string) *schema.Message { return request(readHandle(result, "2", true)) },
		func(result string) *schema.Message {
			check(result, "Error executing tool: http request failed")
			return script(`try { await http_request(` + args(handles[1]) + `); } catch (e) { console.log(e.message); }`)
		},
		func(result string) *schema.Message {
			check(result, "http request failed\n")
			return request(origin + "/reason")
		},
		func(result string) *schema.Message {
			check(
				result,
				"HTTP/1.1 302 Found\r\nContent-Length: 42\r\nContent-Location: https://redacted-userinfo@codeload.github.com/o/r [redacted Location data]\r\n\r\nhttps%3A%2F%2Fredacted-userinfo@h.test%2Fx",
			)
			return assistantMsg("first done")
		},
		func(string) *schema.Message { return request(origin + "/issue") },
		func(result string) *schema.Message {
			readHandle(result, "1", true)
			return request(handles[0])
		},
		func(result string) *schema.Message {
			check(result, "Error executing tool: "+transport.ErrRedirectHandle.Error())
			return assistantMsg("second done")
		},
	}
	return func(msgs []*schema.Message) *schema.Message {
		for _, msg := range msgs {
			for _, secret := range []string{plantedSig, reasonURL, "fixture-pass", "fixture-opaque", "pa%252Fss"} {
				if strings.Contains(fmt.Sprint(msg.Content), secret) {
					t.Fatalf("provider transcript contains %q", secret)
				}
			}
		}
		var result string
		if results := msgs[len(msgs)-1].ToolResults(); len(results) > 0 {
			_, result, _ = strings.Cut(results[0].Content, "\n")
			result = strings.TrimSuffix(result, "\n</tool_output>")
		}
		step++
		return steps[step-1](result)
	}, &handles
}
