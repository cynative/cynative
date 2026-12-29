package auth

import (
	"bytes"
	"cmp"
	"encoding/json"
	"io/fs"
	"path/filepath"
	"regexp"

	"go.yaml.in/yaml/v3"

	githubhardening "github.com/cynative/cynative/internal/auth/github"
	gitlabclass "github.com/cynative/cynative/internal/auth/gitlab"
)

// plainAuthority matches a host and optional port. A description repeats this
// setting, and anything else in it could be a credential.
var plainAuthority = regexp.MustCompile(`^(?:[A-Za-z0-9._-]+|\[[0-9A-Fa-f:.]+\])(?::[0-9]+)?$`)

// Connector describes a connector to a model before discovery has checked it.
type Connector struct {
	Name, Description string
	// Posture is the configured access ceiling. Discovery can add a server-side AWS scope to it.
	Posture string
}

// localState shows which connectors this machine is set up for. Reading it
// makes no network request, starts no helper and checks no credential, so a
// connector it reports can still fail discovery.
type localState struct {
	lookupEnv              func(string) (string, bool)
	fileExists             func(string) bool
	readFile               func(string) ([]byte, error)
	homeDir                string
	ghConfigDir            string
	glabPaths              []string // In glab's search order. Empty without a glab binary.
	awsDefaultProfileCreds bool
	gcpDefaultFile         string
	clusterAddress         func() (string, error)
}

// connectors lists the configured connectors in registration order.
func (s localState) connectors(cfg HardeningConfig) []Connector {
	var found []Connector
	add := func(p Provider, posture string) {
		found = append(found, Connector{Name: p.Name(), Description: p.Description(), Posture: posture})
	}
	if s.githubConfigured() {
		posture, _ := githubPosture(githubhardening.BuildExposure(cfg.Github.Permissions), cfg.Github.Permissions)
		add(new(githubProvider), posture)
	}
	if s.gitlabConfigured(cfg.GitLab) {
		posture, _ := gitlabPosture(gitlabclass.BuildExposure(cfg.GitLab.Permissions), cfg.GitLab.Permissions)
		add(&gitlabProvider{host: resolveGitLabHost(cfg.GitLab.Host), apiHost: cfg.GitLab.APIHost}, posture)
	}
	if awsExplicitlyConfigured(s.lookupEnv, s.fileExists, s.homeDir, s.awsDefaultProfileCreds) {
		policy := cfg.AWS.PolicyARN
		add(new(awsProvider), buildPosture(awsAccess(policy), enforcedClient, awsPostureLabel(policy)))
		add(new(eksProvider), ManagedK8sPosture(cfg.EKS.ClusterRole))
	}
	if s.gcpConfigured() {
		add(new(gcpProvider), buildPosture(gcpAccess(cfg.GCP.Role), enforcedClient, gcpPostureLabel(cfg.GCP.Role)))
		add(new(gkeProvider), ManagedK8sPosture(cfg.GKE.ClusterRole))
	}
	if s.azureConfigured() {
		role := cfg.Azure.RoleDefinition
		add(new(azureProvider), buildPosture(azureAccess(role), enforcedClient, "role definition="+role))
		add(new(aksProvider), ManagedK8sPosture(cfg.AKS.ClusterRole))
	}
	if address, err := s.clusterAddress(); err == nil && plainAuthority.MatchString(address) {
		cluster := &kubernetesProvider{cluster: resolvedCluster{authority: address}}
		add(cluster, ManagedK8sPosture(cfg.Kubernetes.ClusterRole))
	}

	return found
}

// githubConfigured also counts an account whose token is in the gh keyring,
// because gh still lists the host in hosts.yml.
func (s localState) githubConfigured() bool {
	if token, _ := firstNonEmpty(s.lookupEnv, "GH_TOKEN", "GITHUB_TOKEN"); token != "" {
		return true
	}
	if !githubConfigAnchored(s.lookupEnv, s.ghConfigDir) {
		return false
	}
	raw, err := s.read(filepath.Join(s.ghConfigDir, "hosts.yml"))
	if err != nil {
		return false
	}
	var hosts map[string]any
	if yaml.Unmarshal(raw, &hosts) != nil {
		return false
	}

	return hosts["github.com"] != nil
}

func (s localState) gitlabConfigured(cfg GitLabHardeningConfig) bool {
	if !plainAuthority.MatchString(cmp.Or(cfg.APIHost, resolveGitLabHost(cfg.Host))) {
		return false
	}

	return gitlabEnvToken(s.lookupEnv) != "" || s.glabSignedIn(glabLoginHost(cfg.Host, cfg.APIHost))
}

// glabSignedIn reports whether the config file that glab uses shows a sign-in to
// host. When the token is in the system keyring, the file still has use_keyring
// or user. Nodes keep a token that glab tagged as null.
func (s localState) glabSignedIn(host string) bool {
	for _, path := range s.glabPaths {
		raw, err := s.read(path)
		if err != nil {
			continue
		}
		var cfg struct {
			Hosts map[string]struct {
				Token      yaml.Node `yaml:"token"`
				User       yaml.Node `yaml:"user"`
				UseKeyring yaml.Node `yaml:"use_keyring"`
			} `yaml:"hosts"`
		}
		if yaml.Unmarshal(raw, &cfg) != nil {
			return false
		}
		entry := cfg.Hosts[host]

		return entry.Token.Value != "" || entry.User.Value != "" || entry.UseKeyring.Value == "true"
	}

	return false
}

// gcpConfigured requires the file that GOOGLE_APPLICATION_CREDENTIALS names,
// because Google's libraries then ignore the well-known file.
func (s localState) gcpConfigured() bool {
	named, _ := s.lookupEnv("GOOGLE_APPLICATION_CREDENTIALS")

	return s.fileExists(cmp.Or(named, s.gcpDefaultFile))
}

// azureConfigured also counts a sign-in with the Azure CLI, the Azure Developer
// CLI or Azure PowerShell. Signing out empties or removes these files.
func (s localState) azureConfigured() bool {
	if azureExplicitlyConfigured(s.lookupEnv) {
		return true
	}
	var cli struct {
		Subscriptions []json.RawMessage `json:"subscriptions"`
	}
	s.readJSON(s.toolFile("AZURE_CONFIG_DIR", ".azure", "azureProfile.json"), &cli)
	var powerShell struct {
		Contexts map[string]json.RawMessage `json:"Contexts"`
	}
	s.readJSON(s.toolFile("", ".Azure", "AzureRmContext.json"), &powerShell)
	_, azdErr := s.read(s.toolFile("AZD_CONFIG_DIR", ".azd", "auth.json"))

	return len(cli.Subscriptions) > 0 || len(powerShell.Contexts) > 0 || azdErr == nil
}

// toolFile returns a file in the directory that env names, or else in dir under
// the home directory.
func (s localState) toolFile(env, dir, name string) string {
	override, _ := s.lookupEnv(env)

	return filepath.Join(cmp.Or(override, filepath.Join(s.homeDir, dir)), name)
}

// readJSON leaves out unchanged if the file is missing or invalid. The Azure
// CLI writes a byte order mark.
func (s localState) readJSON(path string, out any) {
	raw, err := s.read(path)
	if err != nil {
		return
	}
	_ = json.Unmarshal(bytes.TrimPrefix(raw, []byte("\ufeff")), out)
}

// read refuses a relative path, which would name a file in the working directory.
func (s localState) read(path string) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, fs.ErrInvalid
	}

	return s.readFile(path)
}
