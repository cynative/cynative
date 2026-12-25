package auth

import (
	"context"
	"errors"
	"net/http"
	"os"
	"os/user"
	"runtime"

	"cloud.google.com/go/compute/metadata"
	"golang.org/x/oauth2/google"
)

var errADCNotAnchored = errors.New(
	"gcp: no absolute home directory (APPDATA on Windows) to find default credentials in; " +
		"set it or GOOGLE_APPLICATION_CREDENTIALS",
)

func defaultADCInputs() adcInputs {
	return adcInputs{
		lookup:    os.LookupEnv,
		readFile:  readRegularCredentialFile,
		homeDir:   adcUnixHome,
		goos:      runtime.GOOS,
		transport: func(tr http.RoundTripper) http.RoundTripper { return tr },
	}
}

// ADCAnchored reports whether, in this process's environment, the operator named
// Google's default credentials file or its well-known path is absolute.
func ADCAnchored() bool { return defaultADCInputs().anchored() }

func adcUnixHome() string {
	if home := os.Getenv("HOME"); home != "" {
		return home
	}
	if u, err := user.Current(); err == nil {
		return u.HomeDir
	}

	return ""
}

func (e *Egress) findCLIADC(ctx context.Context, scopes ...string) (*google.Credentials, error) {
	return google.FindDefaultCredentials(e.withRefreshClient(ctx), scopes...)
}

// findComputeADC is the last step of the SDK's ADC search on its own. It serves
// a process whose well-known ADC path is relative, because the SDK would read
// that file from the working directory.
func findComputeADC(ctx context.Context, scopes ...string) (*google.Credentials, error) {
	if !metadata.OnGCEWithContext(ctx) {
		return nil, errADCNotAnchored
	}
	project, _ := metadata.ProjectIDWithContext(ctx) // Best effort, as in the SDK.

	return &google.Credentials{ProjectID: project, TokenSource: google.ComputeTokenSource("", scopes...)}, nil
}

func parseADCFile(ctx context.Context, raw []byte, scopes []string) (*google.Credentials, error) {
	// ADC files are supplied by the operator. The core checks executable sources before parsing.
	//nolint:staticcheck // The pinned ADC parser handles operator-supplied files inspected by parseMCPADC.
	return google.CredentialsFromJSONWithParams(ctx, raw, google.CredentialsParams{Scopes: scopes})
}

func newMetadataClient(hc *http.Client) *metadata.Client { return metadata.NewClient(hc) }
