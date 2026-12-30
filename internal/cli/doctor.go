package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/cynative/cynative/internal/config"
	"github.com/cynative/cynative/internal/redact"
	"github.com/cynative/cynative/internal/schema"
	"github.com/cynative/cynative/internal/ui"
)

// doctorProbePromptFmt is the tool-less live probe (same spirit as
// test/llm.smoke.test.sh): the model must echo the nonce.
const doctorProbePromptFmt = "Reply with exactly this token and nothing else: %s"

// doctorLiveProbeTimeout bounds doctor --live-llm independently of research
// defaults (300s request timeout × up to max_retries+1 attempts). A hung or
// retry-looping endpoint must fail the diagnostic promptly, like other startup
// probes (credentialProbeTimeout / welcomeTimeout).
const doctorLiveProbeTimeout = 30 * time.Second

// newDoctorCmd selects either the research CLI checks or MCP startup.
func newDoctorCmd(d *deps) *cobra.Command {
	var verbose, liveLLM bool

	cmd := &cobra.Command{ //nolint:exhaustruct // optional cobra fields intentionally omitted
		Use:   "doctor [--mcp [connector]]",
		Short: "Validate configuration and connector readiness",
		Long: `Validate configuration and connector readiness without starting a research session.

With --mcp, check MCP discovery, audit setup and a fresh local script worker
without an LLM. The report on stderr groups connectors as available, not
configured or failed. Supply a connector name to require it. Exit 0 on success,
even if an optional connector failed, and 1 on failure. Discovery may contact
providers. When audit is enabled the script writes one attempt and result pair.

By default, print the same stderr startup inventory as a normal run (banner, connectors,
LLM structural status). Connector checks may perform live read-only network
calls. The LLM check is configuration-only unless --live-llm is set. Does not
open an interactive session or run tools.

Exit 0 when the LLM block is valid (and, with --live-llm, reachable) and no
actionable connector failures are present. Exit 1 on config-load failure,
ValidateLLM failure, a failed --live-llm probe (ErrLLMUnavailable), or an
actionable connector readiness failure. Ambient "no credentials" skips shown
only under --verbose do not change the result.`,
		Args: func(cmd *cobra.Command, args []string) error {
			if !d.doctorMCP {
				return cobra.NoArgs(cmd, args)
			}
			if liveLLM {
				return errors.New("--mcp and --live-llm cannot be used together")
			}
			return cobra.MaximumNArgs(1)(cmd, args)
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if d.doctorMCP {
				return d.mcp.run(d.cfg, args)
			}
			return silenceGracefulStop(cmd, d.runDoctor(cmd.Context(), d.cfg, verbose, liveLLM))
		},
	}
	cmd.Flags().BoolVar(&d.doctorMCP, "mcp", false, "Check MCP readiness and optionally require a connector")
	cmd.Flags().BoolVarP(&verbose, "verbose", "v", false,
		"Show skipped connectors; with --live-llm, also print redacted probe errors")
	cmd.Flags().BoolVar(&liveLLM, "live-llm", false,
		"Probe the configured LLM with a live tool-less round-trip after structural validation")

	return cmd
}

// connectorHealth summarizes inventory outcomes for doctor readiness. Actionable
// failures are independent of --verbose: ambient absences stay non-actionable
// even when verbose surfaces them.
type connectorHealth struct {
	actionableFailures []string
}

func connectorHealthFromViews(views []ui.ConnectorView) connectorHealth {
	var h connectorHealth
	for _, v := range views {
		if v.State == ui.ConnectorError && v.Actionable {
			h.actionableFailures = append(h.actionableFailures, v.Name)
		}
	}

	return h
}

func (h connectorHealth) ok() bool {
	return len(h.actionableFailures) == 0
}

// llmDoctorOKStatus is the doctor ✓ line: structural config valid, no live probe.
func llmDoctorOKStatus(cfg config.Config) ui.LLMStatus {
	return ui.LLMStatus{ //nolint:exhaustruct // doctor OK: no hint/onboarding fields.
		State:    ui.ConnectorOK,
		Provider: cfg.LLM.Provider,
		Model:    cfg.LLM.Model,
		Reason:   "configuration valid; connectivity not tested",
	}
}

// llmDoctorLiveOKStatus is the doctor ✓ line after a successful --live-llm probe.
func llmDoctorLiveOKStatus(cfg config.Config) ui.LLMStatus {
	return ui.LLMStatus{ //nolint:exhaustruct // doctor OK: no hint/onboarding fields.
		State:    ui.ConnectorOK,
		Provider: cfg.LLM.Provider,
		Model:    cfg.LLM.Model,
		Reason:   "configuration valid; connectivity verified",
	}
}

// llmDoctorProbeMismatchStatus is the ✗ line when Generate succeeds but the
// response does not echo the probe nonce (not a GenerateError, so llmRuntimeStatus
// would mis-bucket it as a connectivity failure).
func llmDoctorProbeMismatchStatus(cfg config.Config) ui.LLMStatus {
	return ui.LLMStatus{ //nolint:exhaustruct // mismatch: Reason/Hint only.
		State:    ui.ConnectorError,
		Provider: cfg.LLM.Provider,
		Model:    cfg.LLM.Model,
		Reason:   "live probe response mismatch",
		Hint:     "The model answered but did not echo the probe token. Check llm.model and retry.",
	}
}

// runDoctor prints banner → connector inventory → LLM status and returns
// ErrLLMUnavailable or ErrDoctorNotReady when health checks fail.
// Ambient connector absences (verbose-only) do not fail the command.
// With liveLLM, a tool-less Generate runs only after checkLLM passes.
func (d *deps) runDoctor(ctx context.Context, cfg config.Config, verbose, liveLLM bool) error {
	d.ui.RenderBanner(d.errOut)

	egress, egressErr := d.resolveEgress()
	if egressErr != nil {
		return egressErr
	}

	_, views := d.buildProviders(cfg, verbose, egress)
	if len(views) == 0 {
		fmt.Fprintln(d.errOut, "  (no connectors detected)")
	}
	health := connectorHealthFromViews(views)

	if verr := d.checkLLM(&cfg.LLM); verr != nil {
		d.ui.RenderLLM(d.errOut, llmConfigStatus(cfg, verr))
		fmt.Fprintln(d.errOut, "Doctor: not ready")
		fmt.Fprintln(d.errOut, "  Connector checks may perform live read-only network calls.")

		return ErrLLMUnavailable
	}

	if liveLLM {
		if err := d.probeLiveLLM(ctx, cfg, verbose); err != nil {
			fmt.Fprintln(d.errOut, "Doctor: not ready")
			fmt.Fprintln(d.errOut, "  Connector checks may perform live read-only network calls.")

			return ErrLLMUnavailable
		}
		d.ui.RenderLLM(d.errOut, llmDoctorLiveOKStatus(cfg))
	} else {
		d.ui.RenderLLM(d.errOut, llmDoctorOKStatus(cfg))
	}

	fmt.Fprintln(d.errOut, "  Connector checks may perform live read-only network calls.")

	if !health.ok() {
		fmt.Fprintf(d.errOut, "Doctor: not ready (connector failures: %s)\n",
			strings.Join(health.actionableFailures, ", "))

		return ErrDoctorNotReady
	}

	fmt.Fprintln(d.errOut, "Doctor: ready")

	return nil
}

// probeLiveLLM constructs the chat model, sends a tool-less nonce-echo prompt,
// and requires the nonce in the assistant text (case-insensitive). On failure it
// renders an LLM ✗ status; when verbose is set it also prints a redacted details
// line so the "-v for details" hint from llmRuntimeStatus is actionable. The
// caller returns ErrLLMUnavailable. The probe is isolated from research defaults:
// a short context deadline, MaxRetries forced to 0, and a request timeout capped
// to the same window — so a hung or retrying provider cannot block for minutes.
func (d *deps) probeLiveLLM(ctx context.Context, cfg config.Config, verbose bool) error {
	timeout := d.doctorLiveProbeTimeout
	if timeout <= 0 {
		timeout = doctorLiveProbeTimeout
	}
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	probeCfg := doctorLiveProbeConfig(cfg, timeout)
	cm, err := d.newChatModel(pctx, probeCfg, nil)
	if err != nil {
		d.ui.RenderLLM(d.errOut, llmRuntimeStatus(cfg, err))
		d.printDoctorProbeDetails(verbose, err)

		return err
	}
	defer cm.Shutdown()

	nonce := d.newDoctorProbeNonce()
	gen, err := cm.Generate(pctx, []*schema.Message{
		schema.UserMessage(fmt.Sprintf(doctorProbePromptFmt, nonce)),
	}, nil)
	if err != nil {
		d.ui.RenderLLM(d.errOut, llmRuntimeStatus(cfg, err))
		d.printDoctorProbeDetails(verbose, err)

		return err
	}
	msg := gen.Message
	// Case-insensitive: some models normalize token casing in the echo.
	if msg == nil || !strings.Contains(strings.ToLower(msg.Text()), strings.ToLower(nonce)) {
		d.ui.RenderLLM(d.errOut, llmDoctorProbeMismatchStatus(cfg))

		return fmt.Errorf("%w: live probe response mismatch", ErrLLMUnavailable)
	}

	return nil
}

// doctorLiveProbeConfig returns a copy of cfg whose LLM network knobs cannot
// inherit the research multi-minute timeout×retry window.
func doctorLiveProbeConfig(cfg config.Config, timeout time.Duration) config.Config {
	probe := cfg
	secs := max(int(timeout/time.Second), 1)
	probe.LLM.NetworkConfig.MaxRetries = 0
	probe.LLM.NetworkConfig.DefaultRequestTimeoutInSeconds = secs

	return probe
}

// printDoctorProbeDetails writes a redacted provider error when -v is set.
// Doctor does not wrap the probe model in RedactingChatModel, so this is the
// boundary that keeps credential-shaped text off stderr.
func (d *deps) printDoctorProbeDetails(verbose bool, err error) {
	if !verbose || err == nil {
		return
	}
	fmt.Fprintf(d.errOut, "  details: %s\n", redact.New().Redact(err.Error()))
}
