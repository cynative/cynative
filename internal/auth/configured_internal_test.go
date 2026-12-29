package auth

import (
	"errors"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

var errNoCluster = errors.New("no cluster")

func TestLocalState_Connectors(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	gh := filepath.Join(home, ".config", "gh")
	in := func(parts ...string) string { return filepath.Join(append([]string{home}, parts...)...) }
	glab := in(".config", "glab-cli", "config.yml")
	for _, tc := range []struct {
		name    string
		env     map[string]string
		files   map[string]string
		cfg     HardeningConfig
		change  func(*localState)
		want    string
		mention []string // "connector: text", so that a ceiling can't belong to another connector.
	}{
		{name: "nothing configured"},
		{name: "github token", env: map[string]string{"GITHUB_TOKEN": "x"}, want: "github"},
		{
			name: "github keyring", want: "github",
			files: map[string]string{filepath.Join(gh, "hosts.yml"): "github.com:\n  users:\n    dev:\n"},
		},
		{name: "github signed out", files: map[string]string{filepath.Join(gh, "hosts.yml"): "{}\n"}},
		{name: "github other host", files: map[string]string{filepath.Join(gh, "hosts.yml"): "git.example.com:\n  user: dev\n"}},
		{name: "github invalid file", files: map[string]string{filepath.Join(gh, "hosts.yml"): "["}},
		{
			name:   "github working directory",
			files:  map[string]string{filepath.Join("gh", "hosts.yml"): "github.com:\n  user: dev\n"},
			change: func(s *localState) { s.ghConfigDir = "gh" },
		},
		{
			name: "gitlab token", env: map[string]string{"GITLAB_TOKEN": "x"}, want: "gitlab",
			mention: []string{"gitlab: https://gitlab.com"},
		},
		{
			name: "gitlab user info", env: map[string]string{"GITLAB_TOKEN": "x"},
			cfg: HardeningConfig{GitLab: GitLabHardeningConfig{Host: "secret@git.example.com"}},
		},
		{
			name: "gitlab API host query", env: map[string]string{"GITLAB_TOKEN": "x"},
			cfg: HardeningConfig{GitLab: GitLabHardeningConfig{APIHost: "git.example.com?private_token=secret"}},
		},
		{
			name: "gitlab API host suffix", env: map[string]string{"GITLAB_TOKEN": "x"},
			cfg: HardeningConfig{GitLab: GitLabHardeningConfig{APIHost: "git.example.com&private_token=secret"}},
		},
		{
			name: "gitlab glab token", want: "gitlab",
			files: map[string]string{glab: "hosts:\n  gitlab.com:\n    token: !!null secret\n"},
		},
		{
			name: "gitlab glab keyring", want: "gitlab",
			files: map[string]string{glab: "hosts:\n  gitlab.com:\n    use_keyring: \"true\"\n"},
		},
		{
			name: "gitlab glab older keyring", want: "gitlab",
			files: map[string]string{glab: "hosts:\n  gitlab.com:\n    user: dev\n"},
		},
		{
			name:  "gitlab glab signed out",
			files: map[string]string{glab: "hosts:\n  gitlab.com:\n    token:\n    use_keyring: \"false\"\n"},
		},
		{
			name: "gitlab glab other host", files: map[string]string{glab: "hosts:\n  gitlab.com:\n    token: x\n"},
			cfg: HardeningConfig{GitLab: GitLabHardeningConfig{Host: "git.example.com"}},
		},
		{
			name: "gitlab glab configured host", want: "gitlab",
			files:   map[string]string{glab: "hosts:\n  git.example.com:\n    token: x\n"},
			cfg:     HardeningConfig{GitLab: GitLabHardeningConfig{Host: "git.example.com", APIHost: "api.example.com:8443"}},
			mention: []string{"gitlab: https://api.example.com:8443"},
		},
		{name: "gitlab glab invalid file", files: map[string]string{glab: "["}},
		{
			name: "gitlab glab first file",
			files: map[string]string{
				glab: "hosts: {}\n", in("xdg", "config.yml"): "hosts:\n  gitlab.com:\n    token: x\n",
			},
			change: func(s *localState) { s.glabPaths = append(s.glabPaths, in("xdg", "config.yml")) },
		},
		{
			name: "gitlab glab later file", want: "gitlab",
			files:  map[string]string{in("xdg", "config.yml"): "hosts:\n  gitlab.com:\n    token: x\n"},
			change: func(s *localState) { s.glabPaths = append(s.glabPaths, in("xdg", "config.yml")) },
		},
		{
			name: "gitlab refused host", env: map[string]string{"GITLAB_TOKEN": "x"},
			cfg: HardeningConfig{GitLab: GitLabHardeningConfig{Host: "gıtlab.example.com"}},
		},
		{name: "aws", files: map[string]string{in(".aws", "credentials"): ""}, want: "aws eks"},
		{name: "aws default profile", change: func(s *localState) { s.awsDefaultProfileCreds = true }, want: "aws eks"},
		{
			name: "gcp named file", env: map[string]string{"GOOGLE_APPLICATION_CREDENTIALS": in("adc.json")},
			files: map[string]string{in("adc.json"): ""}, want: "gcp gke",
		},
		{
			name: "gcp missing named file", env: map[string]string{"GOOGLE_APPLICATION_CREDENTIALS": in("adc.json")},
			files: map[string]string{in(".config", "gcloud", "application_default_credentials.json"): ""},
		},
		{
			name: "gcp well-known file", want: "gcp gke",
			files: map[string]string{in(".config", "gcloud", "application_default_credentials.json"): ""},
		},
		{name: "azure environment", env: map[string]string{"AZURE_CLIENT_ID": "x"}, want: "azure aks"},
		{
			name: "azure CLI", want: "azure aks",
			files: map[string]string{in(".azure", "azureProfile.json"): "\ufeff" + `{"subscriptions":[{"id":"x"}]}`},
		},
		{
			name:  "azure CLI signed out",
			files: map[string]string{in(".azure", "azureProfile.json"): "\ufeff" + `{"subscriptions":[]}`},
		},
		{name: "azure CLI invalid file", files: map[string]string{in(".azure", "azureProfile.json"): "{"}},
		{
			name: "azure CLI directory", env: map[string]string{"AZURE_CONFIG_DIR": in("az")}, want: "azure aks",
			files: map[string]string{in("az", "azureProfile.json"): `{"subscriptions":[{}]}`},
		},
		{
			name: "azure PowerShell", want: "azure aks",
			files: map[string]string{in(".Azure", "AzureRmContext.json"): `{"Contexts":{"dev":{}}}`},
		},
		{name: "azure Developer CLI", files: map[string]string{in(".azd", "auth.json"): "{}"}, want: "azure aks"},
		{
			name:   "no home directory",
			files:  map[string]string{filepath.Join(".azd", "auth.json"): "{}", filepath.Join(".aws", "credentials"): ""},
			change: func(s *localState) { s.homeDir = "" },
		},
		{
			name: "kubernetes", want: "kubernetes", mention: []string{"kubernetes: https://k8s.example.com:6443"},
			change: func(s *localState) {
				s.clusterAddress = func() (string, error) { return "k8s.example.com:6443", nil }
			},
		},
		{
			name: "kubernetes address suffix",
			change: func(s *localState) {
				s.clusterAddress = func() (string, error) { return "k8s.example.com&token=secret", nil }
			},
		},
		{
			name: "registration order and ceilings", want: "github gitlab aws eks gcp gke azure aks kubernetes",
			cfg: HardeningConfig{
				Github: GithubHardeningConfig{Permissions: map[string]string{"contents": "write"}},
				AWS:    AWSHardeningConfig{PolicyARN: defaultAWSPolicyARN}, EKS: EKSHardeningConfig{ClusterRole: "eks-reader"},
				GCP: GCPHardeningConfig{Role: "roles/example"}, GKE: GKEHardeningConfig{ClusterRole: "gke-reader"},
				Azure: AzureHardeningConfig{RoleDefinition: "Example"}, AKS: AKSHardeningConfig{ClusterRole: "aks-reader"},
				Kubernetes: KubernetesHardeningConfig{ClusterRole: defaultClusterRole},
			},
			mention: []string{
				"github: access=custom · enforced=client · permissions=",
				"gitlab: access=default(read-only) · enforced=client · permissions=",
				"aws: access=default(read-only) · enforced=client · policy=" + defaultAWSPolicyARN,
				"eks: access=custom · enforced=client · cluster role=eks-reader",
				"gcp: access=custom · enforced=client · role=roles/example",
				"gke: access=custom · enforced=client · cluster role=gke-reader",
				"azure: access=custom · enforced=client · role definition=Example",
				"aks: access=custom · enforced=client · cluster role=aks-reader",
				"kubernetes: access=default(read-only) · enforced=client · cluster role=" + defaultClusterRole,
			},
			env: map[string]string{
				"GH_TOKEN": "x", "GITLAB_TOKEN": "x", "AWS_PROFILE": "x", "AZURE_TENANT_ID": "x",
				"GOOGLE_APPLICATION_CREDENTIALS": in("adc.json"),
			},
			files: map[string]string{in("adc.json"): ""},
			change: func(s *localState) {
				s.clusterAddress = func() (string, error) { return "k8s.example.com:6443", nil }
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := fakeLocalState(home, gh, tc.env, tc.files)
			if tc.change != nil {
				tc.change(&s)
			}
			requireConnectors(t, s.connectors(tc.cfg), tc.want, tc.mention)
		})
	}
}

func requireConnectors(t *testing.T, got []Connector, want string, mention []string) {
	t.Helper()
	var names []string
	text := map[string]string{}
	for _, c := range got {
		if c.Description == "" {
			t.Errorf("%s has no description", c.Name)
		}
		names = append(names, c.Name)
		text[c.Name] = c.Description + "\n" + c.Posture
	}
	if joined := strings.Join(names, " "); joined != want {
		t.Fatalf("connectors = %q, want %q", joined, want)
	}
	for _, m := range mention {
		if name, words, _ := strings.Cut(m, ": "); !strings.Contains(text[name], words) {
			t.Errorf("%s text %q has no %q", name, text[name], words)
		}
	}
}

// fakeLocalState describes a machine with these variables and files and no cluster.
func fakeLocalState(home, ghConfigDir string, env, files map[string]string) localState {
	return localState{
		lookupEnv:  func(key string) (string, bool) { v, ok := env[key]; return v, ok },
		fileExists: func(path string) bool { _, ok := files[path]; return ok },
		readFile: func(path string) ([]byte, error) {
			if data, ok := files[path]; ok {
				return []byte(data), nil
			}
			return nil, fs.ErrNotExist
		},
		homeDir: home, ghConfigDir: ghConfigDir,
		glabPaths:      []string{filepath.Join(home, ".config", "glab-cli", "config.yml")},
		gcpDefaultFile: filepath.Join(home, ".config", "gcloud", "application_default_credentials.json"),
		clusterAddress: func() (string, error) { return "", errNoCluster },
	}
}
