package auth

import "io"

// HardeningConfig bundles the per-connector hardening settings the composition
// root assembles from config, replacing GetProviders' former 8 positional config
// parameters.
type HardeningConfig struct {
	Github     GithubHardeningConfig
	GitLab     GitLabHardeningConfig
	AWS        AWSHardeningConfig
	EKS        EKSHardeningConfig
	GCP        GCPHardeningConfig
	GKE        GKEHardeningConfig
	Azure      AzureHardeningConfig
	AKS        AKSHardeningConfig
	Kubernetes KubernetesHardeningConfig
	// Egress is the operator's outbound routing policy, built once at the
	// composition root from the environment. Nil means direct (no proxy).
	Egress *Egress
	// Diagnostics receives connector diagnostics. Nil uses standard error.
	Diagnostics io.Writer
	// Report receives every connector's status once, including the ones that the
	// inventory hides. Nil skips it. It never runs concurrently with itself.
	Report func(ConnectorStatus)
}
