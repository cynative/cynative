package auth

import (
	githubhardening "github.com/cynative/cynative/internal/auth/github"
	gitlabclass "github.com/cynative/cynative/internal/auth/gitlab"
)

// Connector is a supported connector with its configured access ceiling.
type Connector struct {
	Name string
	// Parent is the cloud connector whose check also covers this one. Empty for the others.
	Parent string
	// Posture is the configured access ceiling. Discovery can add a server-side AWS scope to it.
	Posture string
}

// SupportedConnectors lists every connector in registration order. It reads
// only cfg, so a connector on the list can be inactive.
func SupportedConnectors(cfg HardeningConfig) []Connector {
	github, _ := githubPosture(githubhardening.BuildExposure(cfg.Github.Permissions), cfg.Github.Permissions)
	gitlab, _ := gitlabPosture(gitlabclass.BuildExposure(cfg.GitLab.Permissions), cfg.GitLab.Permissions)
	policy, role, definition := cfg.AWS.PolicyARN, cfg.GCP.Role, cfg.Azure.RoleDefinition

	return []Connector{
		{Name: githubProviderName, Posture: github},
		{Name: gitlabProviderName, Posture: gitlab},
		{Name: awsProviderName, Posture: buildPosture(awsAccess(policy), enforcedClient, awsPostureLabel(policy))},
		{Name: eksProviderName, Parent: awsProviderName, Posture: ManagedK8sPosture(cfg.EKS.ClusterRole)},
		{Name: gcpProviderName, Posture: buildPosture(gcpAccess(role), enforcedClient, gcpPostureLabel(role))},
		{Name: gkeProviderName, Parent: gcpProviderName, Posture: ManagedK8sPosture(cfg.GKE.ClusterRole)},
		{
			Name:    azureProviderName,
			Posture: buildPosture(azureAccess(definition), enforcedClient, "role definition="+definition),
		},
		{Name: aksProviderName, Parent: azureProviderName, Posture: ManagedK8sPosture(cfg.AKS.ClusterRole)},
		{Name: kubernetesProviderName, Posture: ManagedK8sPosture(cfg.Kubernetes.ClusterRole)},
	}
}
