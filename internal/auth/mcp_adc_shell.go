package auth

import (
	"context"
	"net/http"
	"os"
	"os/user"
	"runtime"

	"cloud.google.com/go/compute/metadata"
	"golang.org/x/oauth2/google"

	"github.com/cynative/cynative/internal/auth/cloudauth"
)

func defaultADCInputs() adcInputs {
	return adcInputs{
		lookup:    os.LookupEnv,
		readFile:  readMCPADCFile,
		homeDir:   adcUnixHome,
		goos:      runtime.GOOS,
		transport: func(tr http.RoundTripper) http.RoundTripper { return tr },
	}
}

func adcUnixHome() string {
	if home := os.Getenv("HOME"); home != "" {
		return home
	}
	if u, err := user.Current(); err == nil {
		return u.HomeDir
	}

	return ""
}

func readMCPADCFile(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // The operator alone selects the ADC file path.
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	return cloudauth.ReadBounded(f, mcpADCFileBytes)
}

func (e *Egress) findCLIADC(ctx context.Context, scopes ...string) (*google.Credentials, error) {
	return google.FindDefaultCredentials(e.withRefreshClient(ctx), scopes...)
}

func parseADCFile(ctx context.Context, raw []byte, scopes []string) (*google.Credentials, error) {
	// ADC files are supplied by the operator. The core checks executable sources before parsing.
	//nolint:staticcheck // The pinned ADC parser handles operator-supplied files inspected by parseMCPADC.
	return google.CredentialsFromJSONWithParams(ctx, raw, google.CredentialsParams{Scopes: scopes})
}

func newMetadataClient(hc *http.Client) *metadata.Client { return metadata.NewClient(hc) }
