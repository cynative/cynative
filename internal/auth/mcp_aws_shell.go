package auth

import (
	"context"
	"errors"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/feature/ec2/imds"
)

func defaultAWSConfigSources() awsConfigSources {
	return awsConfigSources{
		env:     awsconfig.NewEnvConfig,
		profile: loadAWSSharedProfile,
		load:    awsconfig.LoadDefaultConfig,
		newIMDS: imds.NewFromConfig,
	}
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
