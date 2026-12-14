package cli

import (
	"fmt"
	"io"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/config"
	"github.com/cynative/cynative/internal/redact"
	"github.com/cynative/cynative/internal/schema"
	"github.com/cynative/cynative/internal/tools"
)

// buildRawToolSet exposes primitives directly to the sandbox and leaves the
// stand-alone api_reference lookup outside it.
func (d *deps) buildRawToolSet(
	providers []auth.Provider,
	egress *auth.Egress,
	cfg config.Config,
	verbose io.Writer,
	sink audit.Sink,
	surface tools.Surface,
	r *redact.Redactor,
) ([]schema.InvokableTool, error) {
	primitives := []schema.InvokableTool{d.newHTTPRequestTool(providers, egress, surface, r)}
	code, err := d.newCodeExecutionTool(primitives, verbose, cfg.SandboxMaxConcurrency, sink, surface, r)
	if err != nil {
		return nil, fmt.Errorf("build code_execution tool: %w", err)
	}
	ref := tools.NewAPIReferenceToolFor(providers, egress, sink, surface, r)

	return append(primitives, code, ref), nil
}

// buildToolSet installs the CLI's approval prompter around its guarded tools.
func (d *deps) buildToolSet(
	providers []auth.Provider,
	egress *auth.Egress,
	cfg config.Config,
	flags researchFlags,
	verbose io.Writer,
	sink audit.Sink,
) ([]schema.InvokableTool, error) {
	set, err := d.buildRawToolSet(providers, egress, cfg, verbose, sink, tools.SurfaceCLI, nil)
	if err != nil {
		return nil, err
	}
	prompter := d.ui.PromptToolApproval
	if flags.autoApprove {
		prompter = d.ui.AutoApproveToolCall
	}
	prompter = wrapPrompter(prompter, redact.NewMCP(auth.IsSignedRedirectHost).Redact, flags.autoApprove)
	for i, tool := range set {
		if _, ungated := tool.(interface{ UngatedIO() }); !ungated {
			set[i] = tools.NewApprovalTool(tool, prompter, cfg.RenderStyle)
		}
	}

	return set, nil
}
