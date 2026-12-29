package auth_test

import (
	"strings"
	"testing"

	"github.com/cynative/cynative/internal/auth"
)

func TestSupportedConnectors(t *testing.T) {
	t.Parallel()

	const policy, role, definition = "arn:aws:iam::aws:policy/SecurityAudit", "roles/viewer", "Reader"
	defaults := auth.HardeningConfig{ //nolint:exhaustruct // only the ceilings matter here.
		AWS:        auth.AWSHardeningConfig{PolicyARN: policy},            //nolint:exhaustruct // as above.
		EKS:        auth.EKSHardeningConfig{ClusterRole: "view"},          //
		GCP:        auth.GCPHardeningConfig{Role: role},                   //nolint:exhaustruct // as above.
		GKE:        auth.GKEHardeningConfig{ClusterRole: "view"},          //
		Azure:      auth.AzureHardeningConfig{RoleDefinition: definition}, //nolint:exhaustruct // as above.
		AKS:        auth.AKSHardeningConfig{ClusterRole: "view"},          //
		Kubernetes: auth.KubernetesHardeningConfig{ClusterRole: "view"},
	}
	custom := auth.HardeningConfig{ //nolint:exhaustruct // only the ceilings matter here.
		Github: auth.GithubHardeningConfig{
			Permissions: map[string]string{"contents": "write"},
		}, //nolint:exhaustruct // as above.
		GitLab: auth.GitLabHardeningConfig{
			Permissions: map[string]string{"issues": "write"},
		}, //nolint:exhaustruct // as above.
		AWS: auth.AWSHardeningConfig{
			PolicyARN: "aws-policy",
		}, //nolint:exhaustruct // as above.
		EKS: auth.EKSHardeningConfig{ClusterRole: "eks-role"}, //
		GCP: auth.GCPHardeningConfig{
			Role: "gcp-role",
		}, //nolint:exhaustruct // as above.
		GKE: auth.GKEHardeningConfig{ClusterRole: "gke-role"}, //
		Azure: auth.AzureHardeningConfig{
			RoleDefinition: "azure-role",
		}, //nolint:exhaustruct // as above.
		AKS:        auth.AKSHardeningConfig{ClusterRole: "aks-role"}, //
		Kubernetes: auth.KubernetesHardeningConfig{ClusterRole: "kube-role"},
	}
	want := []struct{ name, parent, standard, custom string }{
		{"github", "", "permissions=", "permissions="},
		{"gitlab", "", "permissions=", "permissions="},
		{"aws", "", "policy=" + policy, "policy=aws-policy"},
		{"eks", "aws", "cluster role=view", "cluster role=eks-role"},
		{"gcp", "", "role=" + role, "role=gcp-role"},
		{"gke", "gcp", "cluster role=view", "cluster role=gke-role"},
		{"azure", "", "role definition=" + definition, "role definition=azure-role"},
		{"aks", "azure", "cluster role=view", "cluster role=aks-role"},
		{"kubernetes", "", "cluster role=view", "cluster role=kube-role"},
	}
	got, changed := auth.SupportedConnectors(defaults), auth.SupportedConnectors(custom)
	if len(got) != len(want) || len(changed) != len(want) || len(connectorDocs) != len(want) {
		t.Fatalf("connectors = %v and %v, with %d guides", got, changed, len(connectorDocs))
	}
	for i, w := range want {
		if connectorDocs[w.name] == "" {
			t.Errorf("connector %q has no guide", w.name)
		}
		if got[i].Name != w.name || got[i].Parent != w.parent ||
			!strings.HasPrefix(got[i].Posture, "access=default(read-only) · enforced=client · "+w.standard) {
			t.Errorf("default connector = %+v, want %+v", got[i], w)
		}
		if !strings.HasPrefix(changed[i].Posture, "access=custom · enforced=client · "+w.custom) {
			t.Errorf("custom connector = %+v, want %+v", changed[i], w)
		}
	}
}

func TestConnectorStatus_Code(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		status        auth.ConnectorStatus
		state, reason string
	}{
		{auth.ConnectorStatus{}, auth.StateSkipped, "refused"},
		{auth.ConnectorStatus{Reason: "private"}, auth.StateSkipped, "refused"},
		{auth.ConnectorStatus{Available: true}, auth.StateAvailable, "ok"},
		{auth.ConnectorStatus{Available: true, Warn: true}, auth.StateWarning, "broadened"},
		{auth.ConnectorStatus{Actionable: true, Reason: "private"}, auth.StateUnavailable, "error"},
		{
			auth.ConnectorStatus{Actionable: true, Reason: auth.ErrMCPCredentialHelper.Error()},
			auth.StateUnavailable, "executable_credentials_disabled",
		},
		{
			auth.ConnectorStatus{Actionable: true, Reason: auth.ErrMCPAWSCA.Error()},
			auth.StateUnavailable, "aws_ca_unavailable",
		},
	} {
		if state, reason := tc.status.Code(); state != tc.state || reason != tc.reason {
			t.Errorf("code of %+v = %s, %s, want %s, %s", tc.status, state, reason, tc.state, tc.reason)
		}
	}
}
