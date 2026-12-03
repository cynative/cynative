package auth

import (
	"crypto/x509"
	"io"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"

	"github.com/cynative/cynative/internal/auth/cloudauth"
)

// maxMCPAWSCABytes bounds the custom CA bundle the MCP preflight reads.
const maxMCPAWSCABytes = 1 << 20

// readMCPAWSRoots reads the CA bundle the SDK would select: the environment
// path, else the selected profile's own ca_bundle. A source profile's bundle
// is never inherited, as in the pinned SDK. It returns no PEM and no pool
// when neither names a bundle, and ErrMCPAWSCA for every read failure.
func readMCPAWSRoots(
	open func(string) (io.ReadCloser, error),
	env awsconfig.EnvConfig,
	profile *awsconfig.SharedConfig,
) ([]byte, *x509.CertPool, error) {
	path := selectedAWSCABundle(env, profile)
	if path == "" {
		return nil, nil, nil
	}

	f, err := open(path)
	if err != nil {
		return nil, nil, ErrMCPAWSCA
	}
	pem, err := cloudauth.ReadBounded(f, maxMCPAWSCABytes)
	_ = f.Close() // A read-only file has nothing to flush.
	if err != nil {
		return nil, nil, ErrMCPAWSCA
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, nil, ErrMCPAWSCA
	}

	return pem, pool, nil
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
	var loadedEnv, loadedProfile string
	for _, source := range cfg.ConfigSources {
		switch s := source.(type) {
		case awsconfig.EnvConfig:
			loadedEnv = s.CustomCABundle
		case awsconfig.SharedConfig:
			loadedProfile = s.CustomCABundle
		}
	}

	var preflightProfile string
	if profile != nil {
		preflightProfile = profile.CustomCABundle
	}
	if loadedEnv != env.CustomCABundle || loadedProfile != preflightProfile {
		return ErrMCPAWSCA
	}

	return nil
}
