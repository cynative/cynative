package tools

import (
	"context"

	"github.com/invopop/jsonschema"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/schema"
)

// Surface selects the tool schema and runtime behavior for a caller.
type Surface uint8

const (
	SurfaceCLI Surface = iota
	SurfaceMCP
)

// toolContract validates MCP arguments against the exact schema advertised
// to the client. Each tool keeps its existing CLI decoder and reply format.
type toolContract struct {
	surface Surface
	info    schema.ToolInfo
}

func (s Surface) contract(name, description string, params *jsonschema.Schema) toolContract {
	return toolContract{surface: s, info: schema.ToolInfo{Name: name, Desc: description, Params: params}}
}

func (c *toolContract) Info() *schema.ToolInfo { return &c.info }

func (c *toolContract) validate(ctx context.Context, args string) error {
	if c.surface != SurfaceMCP {
		return nil
	}
	if err := schema.ValidateArguments(args, c.info.Params); err != nil {
		markRefused(ctx)
		audit.MarkHint(ctx, audit.HintArguments)
		return err
	}
	return nil
}

func markRefused(ctx context.Context) {
	audit.MarkFailed(ctx)
	audit.MarkReason(ctx, audit.ReasonRefused)
}
