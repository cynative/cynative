package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"time"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/feature/ec2/imds"
)

func defaultAWSConfigSources() awsConfigSources {
	return awsConfigSources{
		env:           awsconfig.NewEnvConfig,
		profile:       loadAWSSharedProfile,
		load:          awsconfig.LoadDefaultConfig,
		newIMDS:       imds.NewFromConfig,
		openCA:        openMCPAWSCA,
		placeholderCA: throwawayAWSCA,
	}
}

func openMCPAWSCA(path string) (io.ReadCloser, error) {
	f, err := regularCredentialFile(path)
	if err != nil {
		return nil, err
	}
	return f, nil
}

// throwawayAWSCA mints a short-lived self-signed CA whose key is discarded.
// The SDK appends it to the placeholder client's roots, which never send, so
// it trusts nothing a request can reach.
func throwawayAWSCA() ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "cynative mcp placeholder"},
		NotBefore:             now,
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}

	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

func loadAWSSharedProfile(ctx context.Context, env awsconfig.EnvConfig) (*awsconfig.SharedConfig, error) {
	name := env.SharedConfigProfile
	if name == "" {
		name = "default"
	}

	profile, err := awsconfig.LoadSharedConfigProfile(ctx, name, func(o *awsconfig.LoadSharedConfigOptions) {
		o.ConfigFiles = awsSharedFiles(env.SharedConfigFile, awsconfig.DefaultSharedConfigFiles)
		o.CredentialsFiles = awsSharedFiles(env.SharedCredentialsFile, awsconfig.DefaultSharedCredentialsFiles)
	})
	if _, missing := errors.AsType[awsconfig.SharedConfigProfileNotExistError](err); missing {
		// Let the SDK enforce an explicitly requested missing profile in the
		// final load. An absent ambient profile is valid.
		return &awsconfig.SharedConfig{}, nil
	}
	if err != nil {
		return nil, err
	}

	return &profile, nil
}
