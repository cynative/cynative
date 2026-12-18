package auth

import (
	"crypto/x509"
	"io"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
)

// The SDK constructs credential clients during loading. Give them an empty
// private pool for a custom bundle, then fill it once after checking the
// final configuration and before any of the clients can send.
type mcpAWSRoots struct {
	path string
	pool *x509.CertPool
}

func newMCPAWSRoots(env awsconfig.EnvConfig, profile *awsconfig.SharedConfig) mcpAWSRoots {
	roots := mcpAWSRoots{path: selectedAWSCABundle(env, profile)}
	if roots.path != "" {
		roots.pool = x509.NewCertPool()
	}
	return roots
}

func (r mcpAWSRoots) load(open func(string) (io.ReadCloser, error)) error {
	if r.path == "" {
		return nil
	}
	pem, err := readCredentialFile(r.path, open)
	if err != nil || !r.pool.AppendCertsFromPEM(pem) {
		return ErrMCPAWSCA
	}
	return nil
}

func selectedAWSCABundle(env awsconfig.EnvConfig, profile *awsconfig.SharedConfig) string {
	if env.CustomCABundle != "" || profile == nil {
		return env.CustomCABundle
	}

	return profile.CustomCABundle
}

// Validate the SDK's effective selection. A profile bundle shadowed by
// AWS_CA_BUNDLE has no effect on the client's trust roots.
func checkAWSSelection(cfg aws.Config, profileName, bundle string) error {
	var loadedEnv awsconfig.EnvConfig
	var loadedProfile awsconfig.SharedConfig
	for _, source := range cfg.ConfigSources {
		switch s := source.(type) {
		case awsconfig.EnvConfig:
			loadedEnv = s
		case awsconfig.SharedConfig:
			loadedProfile = s
		}
	}

	if loadedProfile.Profile != profileName {
		return ErrMCPCredentialHelper
	}
	if selectedAWSCABundle(loadedEnv, &loadedProfile) != bundle {
		return ErrMCPAWSCA
	}

	return nil
}
