package azure

import (
	"fmt"
	"runtime"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"

	"github.com/cynative/cynative/internal/auth/credhelper"
	"github.com/cynative/cynative/internal/workgate"
)

// NewCredentialChain builds the Azure credential chain cynative authenticates
// with. It mirrors azidentity.DefaultAzureCredential's set of sources but
// demotes ManagedIdentityCredential to LAST and makes its failures non-fatal
// (see unavailableOnError).
//
// DefaultAzureCredential probes the IMDS endpoint (http://169.254.169.254)
// during ManagedIdentityCredential, before AzureCLICredential. On a non-Azure
// host whose link-local metadata server occupies that IP — e.g. a GCP VM, whose
// metadata server answers 404 — the probe concludes IMDS is present, the real
// token request gets a fatal (non-credentialUnavailable) response, and the chain
// aborts before reaching the Azure CLI, even when `az login` is valid. Demoting
// managed identity to last and softening its errors means operator/dev/CI
// credentials are tried first and IMDS is only contacted when nothing else can
// authenticate (i.e. genuinely on Azure).
//
// Sources whose constructor errors (e.g. an incompletely-configured
// EnvironmentCredential) are skipped rather than aborting the chain; an error is
// returned only when no source could be constructed at all.
//
// The resolved cloud is supplied to every AAD-authority-aware credential
// (Environment/WorkloadIdentity/ManagedIdentity) via ClientOptions.Cloud, so a
// sovereign-cloud operator's token is minted against the correct Entra ID
// authority; the CLI/Developer/PowerShell credentials determine their own cloud.
//
// clientOpts carries the resolved cloud and the routed transport for every token
// request of the Environment, WorkloadIdentity and ManagedIdentity credentials;
// the CLI, azd and PowerShell credentials are subprocesses and decide their own
// routing.
//
// Lives in the imperative shell: every line is a non-injectable SDK constructor.
func NewCredentialChain(clientOpts azcore.ClientOptions) (azcore.TokenCredential, error) {
	return NewCredentialChainWithWorkGate(clientOpts, nil)
}

// NewCredentialChainWithWorkGate charges developer credential acquisitions to gate.
func NewCredentialChainWithWorkGate(
	clientOpts azcore.ClientOptions, gate *workgate.Gate,
) (azcore.TokenCredential, error) {
	var (
		sources []azcore.TokenCredential
		skipped []string
	)
	add := func(name string, cred azcore.TokenCredential, err error) {
		if err != nil {
			skipped = append(skipped, name+": "+err.Error())
			return
		}
		sources = append(sources, cred)
	}

	envCred, envErr := azidentity.NewEnvironmentCredential(
		&azidentity.EnvironmentCredentialOptions{ClientOptions: clientOpts}, //nolint:exhaustruct // only Cloud set.
	)
	add("EnvironmentCredential", envCred, envErr)

	wiCred, wiErr := azidentity.NewWorkloadIdentityCredential(
		&azidentity.WorkloadIdentityCredentialOptions{
			ClientOptions: clientOpts,
		}, //nolint:exhaustruct // only Cloud set.
	)
	add("WorkloadIdentityCredential", wiCred, wiErr)

	cliCred, cliErr := azidentity.NewAzureCLICredential(nil)
	add("AzureCLICredential", developerSource(cliCred, gate, azureCLI), cliErr)

	azdCred, azdErr := azidentity.NewAzureDeveloperCLICredential(nil)
	add("AzureDeveloperCLICredential", developerSource(azdCred, gate, developerCLI), azdErr)

	pwshCred, pwshErr := azidentity.NewAzurePowerShellCredential(nil)
	add("AzurePowerShellCredential", developerSource(pwshCred, gate, powerShell), pwshErr)

	// Managed identity LAST and non-fatal: only reached when no operator
	// credential authenticates, and never able to abort the chain (see
	// unavailableOnError and the IMDS-IP-collision note above).
	if miCred, miErr := azidentity.NewManagedIdentityCredential(
		&azidentity.ManagedIdentityCredentialOptions{ClientOptions: clientOpts}, //nolint:exhaustruct // only Cloud set.
	); miErr != nil {
		skipped = append(skipped, "ManagedIdentityCredential: "+miErr.Error())
	} else {
		sources = append(sources, unavailableOnError{inner: miCred, name: "ManagedIdentityCredential"})
	}

	if len(sources) == 0 {
		return nil, fmt.Errorf("azure: no usable credential source: %s", strings.Join(skipped, "; "))
	}
	return azidentity.NewChainedTokenCredential(sources, nil)
}

func developerSource(cred azcore.TokenCredential, gate *workgate.Gate, name string) azcore.TokenCredential {
	if gate == nil {
		return cred
	}
	inner := developerHelper{name: name, lookup: lookupDeveloperTool, run: credhelper.Run, now: time.Now}
	return developerCredential{inner: inner, gate: gate, lock: make(chan struct{}, 1)}
}

func lookupDeveloperTool(name string) (string, error) {
	path, err := credhelper.LookPath(name)
	if err != nil && name == powerShell && runtime.GOOS == "windows" {
		return credhelper.LookPath("powershell.exe")
	}
	return path, err
}
