package agent_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/cynative/cynative/internal/agent"
	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/auth/authreq"
	"github.com/cynative/cynative/internal/auth/authtest"
	"github.com/cynative/cynative/internal/config"
	"github.com/cynative/cynative/internal/schema"
	"github.com/cynative/cynative/internal/tools"
)

// ceilingProvider reaches the loopback server and refuses /denied paths before
// dispatch, like a connector whose ceiling does not grant the read.
type ceilingProvider struct{ *authtest.LoopbackProvider }

func (ceilingProvider) AuthorizeAction(_ context.Context, v authreq.View, _ authreq.ProviderArgs) error {
	if strings.HasPrefix(v.Path, "/denied") {
		return errors.New("not granted by the ceiling")
	}

	return nil
}

type discardSink struct{}

func (discardSink) Log(audit.Record) error { return nil }

// statusServer answers /<status>/... with that status.
func statusServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		status, err := strconv.Atoi(strings.Split(r.URL.Path, "/")[1])
		if err != nil {
			t.Errorf("request reached the server: %s", r.URL.Path)
			status = http.StatusInternalServerError
		}
		w.WriteHeader(status)
		_, _ = fmt.Fprintf(w, "body of %s", r.URL.Path)
	}))
	t.Cleanup(srv.Close)

	return srv
}

// runBreaker runs the calls through the real http_request and code_execution tools with
// the given failure ceiling. It reports whether the run halted, and the model's inputs.
func runBreaker(t *testing.T, srv *httptest.Server, ceiling int, calls ...*schema.Message) (bool, *seqModel) {
	t.Helper()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	providers := []auth.Provider{ceilingProvider{
		&authtest.LoopbackProvider{CACert: base64.StdEncoding.EncodeToString(ca)},
	}}
	request := tools.NewHTTPRequestTool(providers, nil)
	script, err := tools.NewCodeExecutionTool([]schema.InvokableTool{request}, nil, 4, discardSink{})
	if err != nil {
		t.Fatal(err)
	}
	model := &seqModel{msgs: append(calls, schema.AssistantMessage("final", nil))}
	a := agent.New(t.Context(), agent.Config{
		Model: model,
		Cfg: config.Config{
			MaxIterations: len(calls) + 1, MaxConsecutiveFailures: ceiling, RenderStyle: "notty",
		},
		Tools:    []schema.InvokableTool{request, script},
		Renderer: capturingRenderer,
	})
	var out bytes.Buffer
	if err = a.Run(t.Context(), "probe", &out); err != nil {
		t.Fatalf("Run: %v (output %q)", err, out.String())
	}

	return strings.Contains(out.String(), "Stopped after"), model
}

func getArgs(srv *httptest.Server, path string) string {
	return fmt.Sprintf(`{"method":"GET","url":"%s%s","auth_provider":"loopback"}`, srv.URL, path)
}

func getCall(srv *httptest.Server, path string) *schema.Message {
	return assistantCall("c"+path, "http_request", getArgs(srv, path))
}

// scriptCall reads the paths in order from one script that handles every rejection.
func scriptCall(srv *httptest.Server, paths ...string) *schema.Message {
	return codeCall(readAll(srv, paths...))
}

func readAll(srv *httptest.Server, paths ...string) string {
	var code strings.Builder
	for _, p := range paths {
		fmt.Fprintf(&code, "try { await http_request(%s) } catch (e) {}\n", getArgs(srv, p))
	}

	return code.String()
}

func codeCall(code string) *schema.Message {
	return assistantCall("s"+code, "code_execution", fmt.Sprintf(`{"code":%q}`, code))
}

// TestRun_ProviderAnswersDoNotHalt covers an existence probe, where every correct
// response is an error status.
func TestRun_ProviderAnswersDoNotHalt(t *testing.T) {
	t.Parallel()
	srv := statusServer(t)
	halted, _ := runBreaker(t, srv, 3,
		scriptCall(srv, "/404/a", "/403/b", "/403/c", "/404/d", "/409/e", "/410/f"),
		getCall(srv, "/404/g"), getCall(srv, "/404/h"), getCall(srv, "/403/i"), getCall(srv, "/404/j"),
	)
	if halted {
		t.Error("distinct provider answers halted the run")
	}
}

// TestRun_EditedScriptOverSameNamesCountsOnce covers fixing a script's output by running
// it again. Each rerun repeats every request but counts as a single failure.
func TestRun_EditedScriptOverSameNamesCountsOnce(t *testing.T) {
	t.Parallel()
	srv := statusServer(t)
	names := []string{"/404/a", "/403/b", "/404/c", "/404/d", "/404/e"}
	rerun := func(edit string) *schema.Message { return codeCall(readAll(srv, names...) + edit) }
	if halted, _ := runBreaker(t, srv, 3, rerun("//1"), rerun("//2"), rerun("//3")); halted {
		t.Error("two reruns halted a run that allows three failures")
	}
	if halted, _ := runBreaker(t, srv, 3, rerun("//1"), rerun("//2"), rerun("//3"), rerun("//4")); !halted {
		t.Error("three reruns that learned nothing did not halt")
	}
}

// TestRun_NewAnswerAmongRepeatsDoesNotCount covers a script that learns one more thing
// each time, including one that repeats a request it has just made.
func TestRun_NewAnswerAmongRepeatsDoesNotCount(t *testing.T) {
	t.Parallel()
	srv := statusServer(t)
	halted, _ := runBreaker(t, srv, 1,
		scriptCall(srv, "/404/a", "/404/a", "/404/a"),
		scriptCall(srv, "/404/a", "/404/b"),
		scriptCall(srv, "/404/a", "/404/b", "/404/c"),
	)
	if halted {
		t.Error("a script with a new answer counted as a failure")
	}
}

// TestRun_NestedOrderDoesNotChangeHalt runs each set of outcomes in every order inside one script.
func TestRun_NestedOrderDoesNotChangeHalt(t *testing.T) {
	t.Parallel()
	srv := statusServer(t)
	for _, tc := range []struct {
		name  string
		paths [3]string
		halt  bool
	}{
		{"answers", [3]string{"/404/a", "/404/b", "/403/c"}, false},
		{"denials and an answer", [3]string{"/denied/a", "/denied/b", "/404/c"}, true},
		{"denials and a read", [3]string{"/denied/a", "/denied/b", "/200/c"}, false},
	} {
		for _, o := range [][3]int{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}} {
			t.Run(fmt.Sprint(tc.name, o), func(t *testing.T) {
				t.Parallel()
				halted, _ := runBreaker(t, srv, 2, scriptCall(srv, tc.paths[o[0]], tc.paths[o[1]], tc.paths[o[2]]))
				if halted != tc.halt {
					t.Errorf("halted = %v, want %v", halted, tc.halt)
				}
			})
		}
	}
}

func TestRun_StuckCallsStillHalt(t *testing.T) {
	t.Parallel()
	srv := statusServer(t)
	malformed := `try { await http_request({"method":"GET"}) } catch (e) {}` + "\n"
	for name, calls := range map[string][]*schema.Message{
		"denied in one script":    {scriptCall(srv, "/denied/a", "/denied/b", "/denied/c")},
		"malformed in one script": {codeCall(strings.Repeat(malformed, 3))},
		"rejected requests":       {scriptCall(srv, "/400/a", "/401/b", "/405/c")},
		"service errors":          {scriptCall(srv, "/429/a", "/500/b", "/503/c")},
		"answers between denials do not clear them": {
			getCall(srv, "/denied/a"), getCall(srv, "/404/b"), getCall(srv, "/denied/c"),
			scriptCall(srv, "/404/d", "/403/e"), getCall(srv, "/denied/f"),
		},
		"the same absent resource again": {
			getCall(srv, "/404/a"), getCall(srv, "/404/a"), getCall(srv, "/404/a"), getCall(srv, "/404/a"),
		},
		"edited scripts and direct calls for one absent resource": {
			codeCall(readAll(srv, "/404/a") + "//1"), codeCall(readAll(srv, "/404/a") + "//2"),
			getCall(srv, "/404/a"), codeCall(readAll(srv, "/404/a") + "//3"),
		},
		"scripts that crash after an answer": {
			codeCall("await http_request(" + getArgs(srv, "/404/a") + "); boom1()"),
			codeCall("await http_request(" + getArgs(srv, "/404/b") + "); boom2()"),
			codeCall("await http_request(" + getArgs(srv, "/404/c") + "); boom3()"),
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if halted, _ := runBreaker(t, srv, 3, calls...); !halted {
				t.Error("the run did not halt")
			}
		})
	}
}

// TestRun_HaltSummaryKeepsPartialResults checks that the summary turn sees the earlier
// reads and is asked to report them, since its text is the run's only answer.
func TestRun_HaltSummaryKeepsPartialResults(t *testing.T) {
	t.Parallel()
	srv := statusServer(t)
	halted, model := runBreaker(t, srv, 2, getCall(srv, "/200/policy"), scriptCall(srv, "/denied/a", "/denied/b"))
	if !halted {
		t.Fatal("the run did not halt")
	}
	summary := model.seen[len(model.seen)-1]
	var transcript strings.Builder
	for _, m := range summary {
		for _, r := range m.ToolResults() {
			transcript.WriteString(r.Content)
		}
	}
	if !strings.Contains(transcript.String(), "body of /200/policy") {
		t.Errorf("the summary turn lost the successful read: %s", transcript.String())
	}
	directive := summary[len(summary)-1].Text()
	if !strings.Contains(directive, "what the task has established so far") {
		t.Errorf("the directive does not ask for the results: %s", directive)
	}
}
