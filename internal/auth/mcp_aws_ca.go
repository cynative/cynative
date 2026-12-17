package auth

import (
	"crypto/x509"
	"io"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
)

// readMCPAWSRoots builds the trust pool from the environment or the selected
// profile's own CA file. Source profiles do not supply a bundle. Only the
// pool is retained, never the input bytes.
func readMCPAWSRoots(
	open func(string) (io.ReadCloser, error),
	env awsconfig.EnvConfig,
	profile *awsconfig.SharedConfig,
) (*x509.CertPool, error) {
	path := selectedAWSCABundle(env, profile)
	if path == "" {
		return nil, nil //nolint:nilnil // No custom CA means use system roots.
	}
	pem, err := readCredentialFile(path, open)
	pool := x509.NewCertPool()
	if err != nil || !pool.AppendCertsFromPEM(pem) {
		return nil, ErrMCPAWSCA
	}
	return pool, nil
}

func selectedAWSCABundle(env awsconfig.EnvConfig, profile *awsconfig.SharedConfig) string {
	if env.CustomCABundle != "" || profile == nil {
		return env.CustomCABundle
	}

	return profile.CustomCABundle
}

// checkAWSCASelection refuses a load whose sources name a different CA bundle
// than the preflight read, so a file edited between the two never selects a
// bundle the charged clients do not trust.
func checkAWSCASelection(cfg aws.Config, env awsconfig.EnvConfig, profile *awsconfig.SharedConfig) error {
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

	if selectedAWSCABundle(loadedEnv, &loadedProfile) != selectedAWSCABundle(env, profile) {
		return ErrMCPAWSCA
	}

	return nil
}
