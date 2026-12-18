package k8s

import "testing"

func TestOperationUsesOnlyLiteralRoleTargetsAndKnownPaths(t *testing.T) {
	t.Parallel()
	role := BuildViewPolicy([]PolicyRule{
		{APIGroups: []string{""}, Resources: []string{"pods/log"}, ResourceNames: []string{"named"}},
		{APIGroups: []string{"apps"}, Resources: []string{"deployments"}},
		{APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}},
	})
	for _, tc := range []struct{ method, path, want string }{
		{"GET", "/api/v1/namespaces/private/pods/other/log", "get:core/pods/log"},
		{"GET", "/apis/apps/v1/deployments", "list:apps/deployments"},
		{"GET", "/apis/private/v1/deployments", "list:resource"},
		{"GET", "/apis/apps/v1/private", "list:resource"},
		{"GET", "/apis/apps/v1/pods/named/log", "get:resource"},
		{"GET", "/version", "get:/version"},
		{"GET", "/openapi/v3/apis/private/v1", "get:/openapi*"},
		{"GET", "/private", "get:nonresource"},
		{"PRIVATE", "/api/v1/pods", "other"},
	} {
		t.Run(tc.method+tc.path, func(t *testing.T) {
			t.Parallel()
			if got := role.Operation(Classify(tc.method, tc.path, nil)); got != tc.want {
				t.Errorf("operation = %q, want %q", got, tc.want)
			}
		})
	}
	var missing *ViewPolicy
	if got := missing.Operation(Classify("GET", "/api/v1/private", nil)); got != "list:resource" {
		t.Errorf("operation with no policy = %q", got)
	}
}
