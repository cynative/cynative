package tools_test

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/auth/authtest"
	"github.com/cynative/cynative/internal/tools"
)

func TestListConnectors_StatesAndDetails(t *testing.T) {
	t.Parallel()

	supported := []auth.Connector{
		{Name: "github", Posture: "configured github"},
		{Name: "gitlab", Posture: "configured gitlab"},
		{Name: "aws", Posture: "configured aws"},
		{Name: "eks", Parent: "aws", Posture: "configured eks"},
		{Name: "gcp", Posture: "configured gcp"},
		{Name: "gke", Parent: "gcp", Posture: "configured gke"},
		{Name: "azure", Posture: "configured azure"},
		{Name: "kubernetes", Posture: "configured kubernetes"},
	}
	providers := []auth.Provider{
		&authtest.LoopbackProvider{ProviderName: "github"},
		&authtest.LoopbackProvider{ProviderName: "aws"},
		&authtest.LoopbackProvider{ProviderName: "eks"},
		&authtest.LoopbackProvider{ProviderName: "kubernetes"},
	}
	statuses := []auth.ConnectorStatus{
		{Name: "gcp", Reason: "private cause", Actionable: true},
		{Name: "azure", Reason: "private cause"},
		{Name: "aws", Available: true, Posture: "checked aws", Identity: "123456789012"},
		{Name: "github", Available: true, Warn: true, Posture: "checked github", Identity: "@octocat"},
		{Name: "kubernetes", Available: true, Identity: "cluster.example.com"},
	}
	tool := tools.NewListConnectorsTool(supported, providers, statuses)

	const usage = "test loopback provider"
	want := []map[string]string{
		{
			"name": "github", "state": "warning", "reason": "broadened",
			"identity": "@octocat", "access": "checked github", "usage": usage,
		},
		{"name": "gitlab", "state": "skipped", "reason": "no_usable_credentials"},
		{
			"name": "aws", "state": "available", "reason": "ok",
			"identity": "123456789012", "access": "checked aws", "usage": usage,
		},
		{
			"name": "eks", "state": "available", "reason": "ok",
			"identity": "123456789012", "access": "configured eks", "usage": usage,
		},
		{"name": "gcp", "state": "unavailable", "reason": "error"},
		{"name": "gke", "state": "unavailable", "reason": "error"},
		{"name": "azure", "state": "skipped", "reason": "no_usable_credentials"},
		{
			"name": "kubernetes", "state": "available", "reason": "ok",
			"identity": "cluster.example.com", "access": "configured kubernetes", "usage": usage,
		},
	}
	out, err := tool.Run(t.Context(), "{}")
	var got []map[string]string
	if err != nil || json.Unmarshal([]byte(out), &got) != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("list_connectors = %s, %v, want %v", out, err, want)
	}
}

func TestListConnectors_Contract(t *testing.T) {
	t.Parallel()

	tool := tools.NewListConnectorsTool(nil, nil, nil)
	marker, ok := tool.(interface{ UngatedIO() })
	if !ok || tool.Info().Name != "list_connectors" {
		t.Fatalf("tool %q must be ungated", tool.Info().Name)
	}
	marker.UngatedIO()

	ctx, failure := audit.WithFailure(t.Context())
	if out, err := tool.Run(ctx, "{}"); out != "[]" || err != nil || failure.Failed() {
		t.Errorf("empty list = %q, %v, failed %v", out, err, failure.Failed())
	}
	if out, err := tool.Run(ctx, `{"connector":"aws"}`); out != "Error: invalid arguments" || err != nil ||
		!failure.Failed() {
		t.Errorf("unknown argument = %q, %v, failed %v", out, err, failure.Failed())
	}
}
