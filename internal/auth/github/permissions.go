package github

import (
	"slices"
	"strings"
)

// maxRequiredPermissions bounds what one endpoint can list.
const maxRequiredPermissions = 8

// permissionNames lists the names that GitHub publishes in its REST API description and in the permission reference
// for fine-grained tokens and GitHub Apps.
const permissionNames = `
actions actions_variables administration agent_secrets agent_variables artifact_metadata attestations blocking
checks code_quality codespaces codespaces_lifecycle_admin codespaces_metadata codespaces_secrets
codespaces_user_secrets contents copilot_agent_settings custom_properties_for_organizations dependabot_secrets
deployments discussions email_addresses emails enterprise_ai_controls enterprise_copilot_metrics
enterprise_custom_properties_for_organizations enterprise_security_products environments followers gists
git_signing_ssh_public_keys git_ssh_keys gpg_keys installation_repositories interaction_limits issue_fields
issue_types issues keys members merge_queues metadata org_copilot_content_exclusion
organization_actions_variables organization_administration organization_agent_secrets
organization_agent_variables organization_announcement_banners organization_api_insights
organization_campaigns organization_codespaces organization_codespaces_secrets
organization_codespaces_settings organization_copilot_agent_settings organization_copilot_metrics
organization_copilot_requests organization_copilot_seat_management organization_copilot_spaces
organization_custom_org_roles organization_custom_properties organization_custom_roles
organization_dependabot_secrets organization_events organization_external_properties_for_repos
organization_hooks organization_network_configurations organization_packages
organization_personal_access_token_requests organization_personal_access_tokens organization_plan
organization_private_registries organization_projects organization_rulesets organization_runner_custom_images
organization_secrets organization_self_hosted_runners organization_user_blocking packages pages plan
private_repository_invitations profile pull_requests repository_advisories repository_creation
repository_custom_properties repository_hooks repository_projects rulesets secret_scanning_alerts secrets
security_events single_file starring statuses user_issue_fields user_issue_types vulnerability_alerts watching
workflows
`

// RequiredPermissions renders the X-Accepted-GitHub-Permissions header. Commas join permissions that are needed
// together and semicolons separate alternatives. It returns "" unless it knows every name and level, because part of
// the list would misstate the rule.
func RequiredPermissions(header string) string {
	known := strings.Fields(permissionNames)
	total := 0
	var alternatives []string
	for set := range strings.SplitSeq(header, ";") {
		permissions := strings.Split(set, ",")
		total += len(permissions)
		if total > maxRequiredPermissions {
			return ""
		}
		for i, permission := range permissions {
			name, level, _ := strings.Cut(strings.TrimSpace(permission), "=")
			if !slices.Contains(known, name) || !slices.Contains([]string{levelReadValue, "write", "admin"}, level) {
				return ""
			}
			permissions[i] = name + "=" + level
		}
		alternatives = append(alternatives, strings.Join(permissions, " and "))
	}

	return strings.Join(alternatives, ", or ")
}
