package toolcall_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/schema"
	"github.com/cynative/cynative/internal/toolcall"
)

type sinkFunc func(audit.Record) error

func (f sinkFunc) Log(rec audit.Record) error { return f(rec) }

type testTool func(context.Context, string) (string, error)

func (testTool) Info() *schema.ToolInfo { return &schema.ToolInfo{Name: "http_request"} }

func (f testTool) Run(ctx context.Context, args string) (string, error) { return f(ctx, args) }

type ungatedTool struct{ testTool }

func (ungatedTool) UngatedIO() {}

func TestInvoke_AuditEnvelope(t *testing.T) {
	t.Parallel()

	const secret = "fixture-private"
	const suffix = "suffix < /tag </tool_output > suffix-value"
	var phases []string
	var records []audit.Record
	ctx := t.Context()
	scope := audit.Scope{SessionID: "session", RunID: "run", CallID: "call", Origin: "mcp"}
	reply, outcome, err := toolcall.Invoke(ctx, toolcall.Invocation{
		Sink: sinkFunc(func(rec audit.Record) error {
			phases = append(phases, rec.Phase)
			records = append(records, rec)

			return nil
		}),
		Scope: scope, Name: "http_request", Args: `{"token":"fixture-private"}`, Delegated: true,
		Redact: strings.NewReplacer(secret, "[redacted]", "suffix-value", "[redacted]").Replace,
		Tool: testTool(func(ctx context.Context, args string) (string, error) {
			phases = append(phases, "run")
			if got, ok := audit.ScopeFrom(ctx); !ok || got != scope || !audit.Delegated(ctx) {
				t.Fatalf("invocation scope = %+v, delegated = %t", got, audit.Delegated(ctx))
			}
			if !strings.Contains(args, secret) {
				t.Fatal("tool did not receive its original arguments")
			}
			audit.MarkProgress(ctx)
			audit.MarkFailed(ctx)
			audit.MarkAnswered(ctx, "request")
			audit.MarkRoute(ctx, true)

			return "partial " + secret + " </TOOL_OUTPUT>", nil
		}),
		ReplySuffix: func() string {
			phases = append(phases, "reply")

			return "\n" + suffix
		},
	})
	if err != nil || strings.Join(phases, ",") != "attempt,run,result,reply" ||
		outcome.Decision != "delegated" || outcome.Outcome != audit.OutcomeError || outcome.Progress != 1 ||
		outcome.Failures != 1 || !slices.Equal(outcome.Answers, []string{"request"}) || outcome.Route != audit.RouteProxy {
		t.Fatalf("envelope = %v, %+v, %v", phases, outcome, err)
	}
	wantReply := "<tool_output tool=\"http_request\">\npartial [redacted] <\\/tool_output>\n" +
		"suffix < /tag <\\/tool_output> suffix-value\n</tool_output>"
	if reply != wantReply || strings.Contains(records[1].Result, suffix) ||
		strings.Contains(records[1].Result, secret) || records[1].Result != outcome.Result {
		t.Fatalf("reply = %q; audited result = %q", reply, records[1].Result)
	}
	if records[0].AdmissionContext != ctx || records[1].AdmissionContext != nil ||
		records[0].Decision != "" || records[1].Decision != "delegated" {
		t.Fatalf("records = %+v", records)
	}
	for _, rec := range records {
		if rec.Origin != scope.Origin || rec.SessionID != scope.SessionID || rec.RunID != scope.RunID ||
			rec.CallID != scope.CallID {
			t.Fatalf("record does not preserve scope: %+v", rec)
		}
	}
	wire, err := json.Marshal(records[0])
	if err != nil || strings.Contains(strings.ToLower(string(wire)), "admission") ||
		!strings.Contains(string(wire), `"origin":"mcp"`) {
		t.Fatalf("record JSON = %s, %v", wire, err)
	}
}

func TestInvoke_AuditWriteFailure(t *testing.T) {
	t.Parallel()

	for _, phase := range []string{audit.PhaseAttempt, audit.PhaseResult} {
		t.Run(phase, func(t *testing.T) {
			t.Parallel()
			sends := 0
			reply, _, err := toolcall.Invoke(t.Context(), toolcall.Invocation{
				Name: "http_request", Args: "{}", Delegated: true,
				Sink: sinkFunc(func(rec audit.Record) error {
					if rec.Phase == phase {
						return fmt.Errorf("append: %w", audit.ErrLog)
					}

					return nil
				}),
				Tool: testTool(func(context.Context, string) (string, error) {
					sends++

					return "output", nil
				}),
				ReplySuffix: func() string {
					t.Error("computed reply suffix after audit failure")

					return ""
				},
			})
			if reply != "" || !errors.Is(err, audit.ErrLog) || (sends == 0) != (phase == audit.PhaseAttempt) {
				t.Fatalf("reply = %q, sends = %d, error = %v", reply, sends, err)
			}
		})
	}
}

func TestInvoke_CancelledOutcome(t *testing.T) {
	t.Parallel()

	t.Run("after admission", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var records []audit.Record
		reply, outcome, err := toolcall.Invoke(ctx, toolcall.Invocation{
			Name: "http_request", Args: "{}", Delegated: true,
			Sink: sinkFunc(func(rec audit.Record) error { records = append(records, rec); return nil }),
			Tool: testTool(func(ctx context.Context, _ string) (string, error) {
				audit.MarkScriptCallLimit(ctx)
				cancel()

				return "partial", nil
			}),
			ReplySuffix: func() string {
				t.Error("computed reply suffix after cancellation")

				return ""
			},
		})
		if reply != "" || !errors.Is(err, context.Canceled) || outcome.Outcome != "cancelled" ||
			len(records) != 2 || records[1].Outcome != "cancelled" || records[1].Result != "partial" ||
			!records[1].Facts.ScriptCallLimit {
			t.Fatalf("reply = %q, outcome = %+v, error = %v, records = %+v", reply, outcome, err, records)
		}
	})

	t.Run("gate stop overrides refusal", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		errGate := errors.New("gate stopped")
		logs := 0
		reply, _, err := toolcall.Invoke(ctx, toolcall.Invocation{
			Name: "http_request", Args: "{}", Delegated: true,
			Sink: sinkFunc(func(rec audit.Record) error {
				logs++
				if rec.AdmissionContext != ctx {
					t.Fatal("sink did not receive the caller context")
				}
				cancel()

				return context.Canceled
			}),
			StopReason: func() error {
				if ctx.Err() != nil {
					return errGate
				}

				return nil
			},
			Tool: testTool(func(context.Context, string) (string, error) {
				t.Error("tool ran after a refused attempt")

				return "", nil
			}),
		})
		if reply != "" || !errors.Is(err, errGate) || logs != 1 {
			t.Fatalf("reply = %q, error = %v, log calls = %d", reply, err, logs)
		}
	})
}

func TestInvoke_PrepareDenial(t *testing.T) {
	t.Parallel()

	const interrupt = "Tool not run: the operator interrupted the turn."
	var records []audit.Record
	reply, outcome, err := toolcall.Invoke(t.Context(), toolcall.Invocation{
		Name: "http_request", Args: "{}", DeniedResult: "User denied execution of this tool call.",
		PrepareDeniedResult: interrupt,
		Sink:                sinkFunc(func(rec audit.Record) error { records = append(records, rec); return nil }),
		Prepare: func(ctx context.Context) (context.Context, func(), bool) {
			if len(records) != 1 || records[0].Phase != audit.PhaseAttempt {
				t.Fatalf("guard ran before the attempt: %+v", records)
			}

			return ctx, nil, false
		},
		Tool: testTool(func(context.Context, string) (string, error) {
			t.Error("tool ran after the interrupt guard refused it")

			return "", nil
		}),
	})
	if err != nil || reply != interrupt || outcome.Decision != audit.DecisionDenied ||
		outcome.Outcome != audit.OutcomeDenied || len(records) != 2 || records[1].Result != interrupt {
		t.Fatalf("reply = %q, outcome = %+v, error = %v, records = %+v", reply, outcome, err, records)
	}
}

func TestInvoke_CancellationAroundAuditAppend(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name             string
		cancelOn         string
		wantLogs         int
		wantSends        int
		wantAuditOutcome string
	}{
		{"before admission", "", 0, 0, ""},
		{"at attempt settlement", audit.PhaseAttempt, 2, 0, audit.OutcomeCancelled},
		{"at result settlement", audit.PhaseResult, 2, 1, audit.OutcomeOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.cancelOn == "" {
				cancel()
			}
			var sends int
			var records []audit.Record
			reply, _, err := toolcall.Invoke(ctx, toolcall.Invocation{
				Name: "http_request", Args: "{}", Delegated: true,
				Sink: sinkFunc(func(rec audit.Record) error {
					records = append(records, rec)
					if rec.Phase == tc.cancelOn {
						cancel()
					}

					return nil
				}),
				Tool: testTool(func(context.Context, string) (string, error) {
					sends++

					return "output", nil
				}),
			})
			if reply != "" || !errors.Is(err, context.Canceled) || len(records) != tc.wantLogs ||
				sends != tc.wantSends {
				t.Fatalf("reply = %q, err = %v, records = %+v, sends = %d", reply, err, records, sends)
			}
			if tc.wantLogs != 0 {
				rec := records[len(records)-1]
				if rec.Outcome != tc.wantAuditOutcome || rec.Decision != audit.DecisionDelegated {
					t.Fatalf("result record = %+v", rec)
				}
			}
		})
	}
}

func TestInvoke_GateStopOverridesCancellationAfterAdmission(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	errGate := errors.New("gate stopped")
	var records []audit.Record
	reply, outcome, err := toolcall.Invoke(ctx, toolcall.Invocation{
		Name: "http_request", Args: "{}", Delegated: true,
		Sink: sinkFunc(func(rec audit.Record) error { records = append(records, rec); return nil }),
		StopReason: func() error {
			if ctx.Err() != nil {
				return errGate
			}

			return nil
		},
		Tool: testTool(func(context.Context, string) (string, error) {
			cancel()

			return "partial", nil
		}),
	})
	if reply != "" || !errors.Is(err, errGate) || outcome.Outcome != audit.OutcomeError ||
		len(records) != 2 || records[1].Outcome != audit.OutcomeError || records[1].Result != "partial" {
		t.Fatalf("reply = %q, outcome = %+v, error = %v, records = %+v", reply, outcome, err, records)
	}
}

func TestInvoke_AdmittedScopedCallCanBeCancelled(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	reply, outcome, err := toolcall.Invoke(ctx, toolcall.Invocation{
		Name: "scoped", Args: "{}", Delegated: true,
		Sink: sinkFunc(func(rec audit.Record) error {
			if rec.Phase == audit.PhaseAttempt {
				cancel()
			}

			return nil
		}),
		ScopedRun: func(context.Context, string) (string, error) {
			t.Error("scoped call ran after cancellation")

			return "", nil
		},
	})
	if reply != "" || !errors.Is(err, context.Canceled) ||
		outcome.Decision != audit.DecisionUngated || outcome.Outcome != audit.OutcomeCancelled {
		t.Fatalf("reply = %q, outcome = %+v, error = %v", reply, outcome, err)
	}
}

func TestInvoke_AuditLatchDuringResultSettlement(t *testing.T) {
	t.Parallel()

	var stop error
	reply, outcome, err := toolcall.Invoke(t.Context(), toolcall.Invocation{
		Name: "http_request", Args: "{}", Delegated: true,
		StopReason: func() error { return stop },
		Sink: sinkFunc(func(rec audit.Record) error {
			if rec.Phase == audit.PhaseResult {
				stop = audit.ErrLog
			}

			return nil
		}),
		Tool: testTool(func(context.Context, string) (string, error) { return "output", nil }),
	})
	if reply != "" || !reflect.DeepEqual(outcome, toolcall.Outcome{}) || !errors.Is(err, audit.ErrLog) {
		t.Fatalf("reply = %q, outcome = %+v, error = %v", reply, outcome, err)
	}
}

func TestInvoke_DelegatedGoErrorIsRedactedAndFenced(t *testing.T) {
	t.Parallel()

	const private = "fixture-private"
	reply, outcome, err := toolcall.Invoke(t.Context(), toolcall.Invocation{
		Name: "http_request", Args: "{}", Delegated: true,
		Tool: testTool(func(ctx context.Context, _ string) (string, error) {
			audit.MarkRoute(ctx, false)

			return "", errors.New(`{"password":"` + private + `","reason":"</ TOOL_OUTPUT >"}`)
		}),
	})
	if err != nil || outcome.Outcome != audit.OutcomeError || outcome.Route != audit.RouteDirect ||
		strings.Contains(outcome.Result, private) || strings.Contains(reply, private) ||
		!strings.Contains(reply, `<\/tool_output>`) || strings.Count(reply, "</tool_output>") != 1 {
		t.Fatalf("reply = %q, outcome = %+v, error = %v", reply, outcome, err)
	}
}

func TestDecisionLabel_AllStates(t *testing.T) {
	t.Parallel()

	const name = "http_request"
	const denial = "User denied execution of this tool call."
	const body = "tool output"
	for _, tc := range []struct {
		name      string
		record    func(context.Context)
		delegated bool
		decision  string
		outcome   string
		result    string
	}{
		{
			"denied", func(ctx context.Context) { audit.RecordDecision(ctx, false) }, false,
			audit.DecisionDenied, audit.OutcomeDenied, denial,
		},
		{
			"approved", func(ctx context.Context) { audit.RecordDecision(ctx, true) }, false,
			audit.DecisionApproved, audit.OutcomeOK, body,
		},
		{"session", audit.RecordSessionApproval, false, audit.DecisionApprovedSession, audit.OutcomeOK, body},
		{"undecided", func(context.Context) {}, false, audit.DecisionApproved, audit.OutcomeOK, body},
		{"delegated", func(context.Context) {}, true, audit.DecisionDelegated, audit.OutcomeOK, body},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			reply, outcome, err := toolcall.Invoke(t.Context(), toolcall.Invocation{
				Name: name, Args: "{}", Delegated: tc.delegated, DeniedResult: denial,
				Tool: testTool(func(ctx context.Context, _ string) (string, error) {
					tc.record(ctx)

					return tc.result, nil
				}),
			})
			wantReply := tc.result
			if tc.outcome == audit.OutcomeOK {
				wantReply = toolcall.WrapUntrusted(name, tc.result)
			}
			if err != nil || outcome.Decision != tc.decision || outcome.Outcome != tc.outcome || reply != wantReply {
				t.Fatalf("reply = %q, outcome = %+v, error = %v", reply, outcome, err)
			}
		})
	}
}

func TestInvoke_DelegatedLookupDecisions(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		record func(context.Context)
		want   string
	}{
		{"public", func(context.Context) {}, audit.DecisionUngated},
		{"targeted", audit.RecordUnprompted, audit.DecisionUnprompted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tool := ungatedTool{testTool: func(ctx context.Context, _ string) (string, error) {
				tc.record(ctx)

				return "lookup response", nil
			}}
			_, outcome, err := toolcall.Invoke(t.Context(), toolcall.Invocation{
				Tool: tool, Name: "api_reference", Args: "{}", Delegated: true,
			})
			if err != nil || outcome.Decision != tc.want || outcome.Outcome != audit.OutcomeOK {
				t.Fatalf("outcome = %+v, error = %v", outcome, err)
			}
		})
	}
}

func TestInvoke_RunReplacesToolRun(t *testing.T) {
	t.Parallel()

	reply, outcome, err := toolcall.Invoke(t.Context(), toolcall.Invocation{
		Tool: ungatedTool{testTool: func(context.Context, string) (string, error) {
			t.Error("called the tool's own Run")
			return "", nil
		}},
		Run:  func(_ context.Context, args string) (string, error) { return "ran " + args, nil },
		Name: "api_reference", Args: "{}", Delegated: true,
	})
	if err != nil || !strings.Contains(reply, "ran {}") || outcome.Decision != audit.DecisionUngated {
		t.Fatalf("reply = %q, outcome = %+v, error = %v", reply, outcome, err)
	}
}

func TestInvoke_PrepareContextAndCleanup(t *testing.T) {
	t.Parallel()

	prepared, cleanup := context.WithCancel(t.Context())
	defer cleanup()
	cleanedBeforeResult := false
	reply, _, err := toolcall.Invoke(t.Context(), toolcall.Invocation{
		Name: "http_request", Args: "{}",
		Prepare: func(context.Context) (context.Context, func(), bool) {
			return prepared, cleanup, true
		},
		Tool: testTool(func(ctx context.Context, _ string) (string, error) {
			if ctx.Done() != prepared.Done() || ctx.Err() != nil {
				t.Fatal("tool did not run with the live prepared context")
			}

			return "tool output", nil
		}),
		Sink: sinkFunc(func(rec audit.Record) error {
			if rec.Phase == audit.PhaseResult {
				cleanedBeforeResult = errors.Is(prepared.Err(), context.Canceled)
			}

			return nil
		}),
	})
	if err != nil || reply == "" || !cleanedBeforeResult {
		t.Fatalf("reply = %q, error = %v, cleanup before result = %t", reply, err, cleanedBeforeResult)
	}
}

func TestInvoke_ScopedAndUnknown(t *testing.T) {
	t.Parallel()

	const args = `{"key":"value"}`
	for _, tc := range []struct {
		name string
		run  func(context.Context, string) (string, error)
		want string
		out  string
	}{
		{"scoped", func(_ context.Context, input string) (string, error) { return input, nil }, args, audit.OutcomeOK},
		{"unknown", nil, `Error: unknown tool "unknown".`, audit.OutcomeError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			reply, outcome, err := toolcall.Invoke(t.Context(), toolcall.Invocation{
				Name: tc.name, Args: args, ScopedRun: tc.run,
			})
			if err != nil || reply != tc.want || outcome.Result != tc.want ||
				outcome.Decision != audit.DecisionUngated || outcome.Outcome != tc.out {
				t.Fatalf("reply = %q, outcome = %+v, error = %v", reply, outcome, err)
			}
		})
	}
}

func TestInvoke_ScopedAuditFailureAbortsEnvelope(t *testing.T) {
	t.Parallel()

	logs := 0
	reply, outcome, err := toolcall.Invoke(t.Context(), toolcall.Invocation{
		Name: "task", Args: "{}",
		Sink: sinkFunc(func(rec audit.Record) error {
			logs++
			if rec.Phase != audit.PhaseAttempt {
				t.Errorf("unexpected phase after a nested audit failure: %s", rec.Phase)
			}

			return nil
		}),
		ScopedRun: func(context.Context, string) (string, error) {
			return "", fmt.Errorf("nested task: %w", audit.ErrLog)
		},
	})
	if !errors.Is(err, audit.ErrLog) || reply != "" || !reflect.DeepEqual(outcome, toolcall.Outcome{}) || logs != 1 {
		t.Fatalf("reply = %q, outcome = %+v, error = %v, logs = %d", reply, outcome, err, logs)
	}
}

func TestInvoke_DeadlineAtAdmission(t *testing.T) {
	t.Parallel()

	var result audit.Record
	var stop error
	_, _, err := toolcall.Invoke(t.Context(), toolcall.Invocation{
		Name: "http_request", Args: "{}", Delegated: true,
		StopReason: func() error { return stop },
		Sink: sinkFunc(func(rec audit.Record) error {
			stop = context.DeadlineExceeded
			result = rec
			return nil
		}),
	})
	if !errors.Is(err, context.DeadlineExceeded) || result.Phase != audit.PhaseResult ||
		result.Outcome != audit.OutcomeError || result.Facts.Reason != audit.ReasonTimeout {
		t.Fatalf("deadline result = %+v, err = %v", result, err)
	}
}
