package auth

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"golang.org/x/oauth2/google"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"

	awshardening "github.com/cynative/cynative/internal/auth/aws"
	githubhardening "github.com/cynative/cynative/internal/auth/github"
	gitlabclass "github.com/cynative/cynative/internal/auth/gitlab"
	"github.com/cynative/cynative/internal/auth/openapidoc"
	"github.com/cynative/cynative/internal/cache"
	"github.com/cynative/cynative/internal/workgate"
)

// registrationDeps carries every external I/O seam used to register the cloud /
// k8s providers, plus the env/fs seams the explicit-config helpers need. The
// shell (provider_shell.go) builds it with real implementations; tests inject
// fakes. The register* methods are pure routing over these seams and are 100%
// covered.
type registrationDeps struct {
	lookupEnv              func(string) (string, bool)
	fileExists             func(string) bool
	homeDir                string
	awsDefaultProfileCreds bool
	// diagnostics receives connector warnings.
	diagnostics io.Writer
	// egress is the operator's routing policy, threaded to every bootstrap client and provider.
	egress *Egress

	tokenForHost   func(ctx context.Context) (token string, present bool, err error)
	validateGithub func(ctx context.Context, token string) (login string, err error)

	discoverGitLab      func(context.Context, string, string, *workgate.Gate) (glabCredential, error)
	buildGitLab         func(cfg GitLabHardeningConfig, host string, cred glabCredential) (*gitlabProvider, error)
	validateGitLab      func(ctx context.Context, p *gitlabProvider) (username string, err error)
	fetchGitLabMetadata func(ctx context.Context, p *gitlabProvider) metadataOutcome

	loadAWS           func(context.Context) (aws.Config, error)
	retrieveAWS       func(context.Context, aws.Config) error
	validateAWS       func(context.Context, aws.Config) (string, string, string, error) // display, rawARN, account, err.
	resolveScopeAWS   func(ctx context.Context, account, rawARN string, cfg aws.Config) (awshardening.ScopeResult, aws.CredentialsProvider)
	buildAWS          func(aws.Config, aws.CredentialsProvider) (*awsProvider, *eksProvider)
	awsPolicyARN      string
	validateAWSPolicy func(ctx context.Context, cfg aws.Config, policyARN string) error

	findGCP         func(context.Context) (*google.Credentials, error)
	probeGCP        func(context.Context) error
	gcpIdentity     func(context.Context, *google.Credentials) string
	buildGCP        func(*google.Credentials) (*gcpProvider, *gkeProvider)
	gcpRole         string
	validateGCPRole func(ctx context.Context, role string) error

	newAzure            func() (azcore.TokenCredential, error)
	probeAzure          func(context.Context, azcore.TokenCredential) error
	azureIdentity       func(context.Context, azcore.TokenCredential) string
	buildAzure          func(azcore.TokenCredential) (*azureProvider, *aksProvider)
	azureRoleDefinition string
	validateAzureRole   func(ctx context.Context, cred azcore.TokenCredential, roleDef string) (string, error)

	loadKube       func() (resolvedCluster, error, error)
	buildKube      func(resolvedCluster) *kubernetesProvider
	probeKube      func(ctx context.Context, p *kubernetesProvider) error
	k8sClusterRole string
}

// identityProbeTimeout bounds each connector's display-only identity capture so a
// slow tokeninfo/token-acquire cannot stall startup past the liveness budget.
const identityProbeTimeout = credentialProbeTimeout

// identityProbeHTTPTimeout is the per-request budget of the GCP identity
// prober's tokeninfo client, mirroring the subpackage default the routed client
// replaces.
const identityProbeHTTPTimeout = 30 * time.Second

// skipOutcome builds a single-status outcome for a skipped connector, computing
// visibility from the (already-escalated) policy via the same shouldEmit primitive
// the prior emit path used — preserving ambient-quiet. Actionable mirrors
// visibility at verbose=false so health checks ignore ambient absences even when
// --verbose surfaces them in the inventory. Result comes from failure alone: only
// confirmed absence without an explicit setting counts as not configured. A
// ceiling failure passes explicit as true, because it follows a working credential.
func skipOutcome(
	name string, explicit, verbose bool, policy emitPolicy, reason string, failure ConnectorFailure,
) connectorOutcome {
	result := ResultFailed
	if !explicit && failure.absent() {
		result = ResultNotConfigured
	}

	return connectorOutcome{
		providers: nil,
		statuses: []ConnectorStatus{{ //nolint:exhaustruct // skip: Available=false.
			Name: name, Reason: reason, Actionable: shouldEmit(policy, explicit, false),
			Result: result, Failure: failure,
		}},
		visible: []bool{shouldEmit(policy, explicit, verbose)},
	}
}

// noTokenOutcome reports a source-control connector without a token. Only the
// readiness report shows it. The inventory leaves it out, even with --verbose.
func noTokenOutcome(name string, failure ConnectorFailure) connectorOutcome {
	out := skipOutcome(name, false, false, emitWhenExplicitOrVerbose, "", failure)
	out.visible[0] = false

	return out
}

// availStatus builds an available, always-visible ConnectorStatus.
func availStatus(name, posture, identity string, warn bool) ConnectorStatus {
	return ConnectorStatus{
		Name: name, Available: true, Warn: warn, Posture: posture, Identity: identity, Result: ResultAvailable,
	}
}

// boundedIdentity caps the wait for display-only identity, even if the probe
// is blocked in a contextless token source.
func boundedIdentity(
	ctx context.Context, gate *workgate.Gate, timeout time.Duration, fn func(context.Context) string,
) string {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	id, _ := awaitStartupProbe(ctx, gate, fn) // Identity is best effort.

	return id
}

// awaitStartupProbe waits independently of the worker so an opaque SDK call
// cannot hold up discovery after cancellation. The worker retains its slot.
func awaitStartupProbe[T any](
	ctx context.Context, gate *workgate.Gate, probe func(context.Context) T,
) (T, error) {
	ctx, cancel := workgate.LinkedContext(ctx, gate.Root(), 0)
	defer cancel()

	done := make(chan T, 1)
	var zero T
	if err := gate.Spawn(ctx, func() { done <- probe(ctx) }); err != nil {
		return zero, err
	}
	select {
	case result := <-done:
		return result, nil
	case <-ctx.Done():
		return zero, ctx.Err()
	}
}

// registerAWS loads config, then validates the credential against AWS: Retrieve
// resolves it (which does NOT contact AWS for static env/file keys) and STS
// GetCallerIdentity is the live liveness check that also yields the display
// identity. On a successful probe the eager scope resolution runs fail-soft to
// determine the enforced= token and build the pre-scoped credential chain. The
// probe is ctx-bounded and retried once on a transient error. A load failure is
// always loud; a credential failure is explicit-gated, escalated to loud when
// transient. A ceiling-validation failure (policy) is always loud regardless of
// explicit/verbose: the credential is confirmed present, so it is never ambient.
func (d *registrationDeps) registerAWS(ctx context.Context, verbose bool) connectorOutcome {
	cfg, loadErr := d.loadAWS(ctx)
	switch {
	case errors.Is(loadErr, ErrMCPCredentialHelper):
		return skipOutcome(awsProviderName, true, verbose, emitAlways, ErrMCPCredentialHelper.Error(),
			classifyFailure(StepAuthentication, loadErr))
	case errors.Is(loadErr, ErrMCPAWSCA):
		return skipOutcome(awsProviderName, true, verbose, emitAlways, ErrMCPAWSCA.Error(),
			classifyFailure(StepAuthentication, loadErr))
	}

	var (
		credErr     error
		identity    string
		rawARN      string
		scopeResult awshardening.ScopeResult
		scoped      aws.CredentialsProvider
	)
	if loadErr == nil {
		pctx, cancel := context.WithTimeout(ctx, credentialProbeTimeout)
		defer cancel()

		credErr = retryProbe(func() error {
			if err := d.retrieveAWS(pctx, cfg); err != nil {
				return err
			}
			display, arn, account, err := d.validateAWS(pctx, cfg) // GCI: liveness + identity, bounded by pctx.
			if err != nil {
				return err
			}
			identity = display
			rawARN = arn
			// Eager scope is fail-soft (never returns an error), so it does not
			// trigger a retry and runs exactly once on the successful probe.
			scopeResult, scoped = d.resolveScopeAWS(pctx, account, rawARN, cfg)

			return nil
		})
	}

	if skipped, policy, msg := awsSkipResult(loadErr, credErr); skipped {
		explicit := awsExplicitlyConfigured(d.lookupEnv, d.fileExists, d.homeDir, d.awsDefaultProfileCreds)

		return skipOutcome(awsProviderName, explicit, verbose,
			escalateForTransient(policy, cmp.Or(loadErr, credErr)), msg,
			classifyFailure(StepAuthentication, cmp.Or(loadErr, credErr)))
	}

	vctx, vcancel := context.WithTimeout(ctx, ceilingValidationTimeout)
	defer vcancel()
	if verr := retryProbe(func() error { return d.validateAWSPolicy(vctx, cfg, d.awsPolicyARN) }); verr != nil {
		return skipOutcome(awsProviderName, true, verbose,
			emitAlways,
			"aws_hardening: skipped (policy validation failed)", classifyFailure(StepPolicyCheck, verr))
	}

	msg, unscoped := awsScopeDegraded(awshardening.DetectCredScope(rawARN), scopeResult)
	if unscoped {
		fmt.Fprint(d.diagnostics, msg)
	}

	awsProv, eks := d.buildAWS(cfg, scoped)
	posture := buildPosture(awsAccess(d.awsPolicyARN), awsEnforced(scopeResult), awsPostureLabel(d.awsPolicyARN))
	status := availStatus(awsProviderName, posture, identity, false)
	status.Managed, status.Unscoped = eksProviderName, unscoped

	return connectorOutcome{
		providers: []Provider{awsProv, eks},
		statuses:  []ConnectorStatus{status},
		visible:   []bool{true},
	}
}

// awsScopeDegraded reports the startup degrade notice for an assumed-role identity
// whose eager credential scoping fell back to unscoped. It returns ("", false)
// for IAM-user/root (unscoped by design) and for a scope that stayed in force.
func awsScopeDegraded(decision awshardening.CredScopeDecision, result awshardening.ScopeResult) (string, bool) {
	if decision.Mode != awshardening.CredScopeAssumeRole || result.Mode != awshardening.CredScopeDisabled {
		return "", false
	}

	return fmt.Sprintf("⚠️ aws_hardening: cred_scope degraded to disabled (reason=%s) — "+
		"requests run with full base AWS credentials, gated client-side only.\n", result.Reason), true
}

// registerGCP discovers ADC and validates it by minting a token (the live check)
// regardless of explicit config, so a host whose ADC/metadata source cannot
// actually mint a token is not registered. The probe is ctx-bounded and retried
// once on a transient error. A credential skip is explicit-gated, escalated to
// loud when transient. A ceiling-validation failure (role) is always loud
// regardless of explicit/verbose: the credential is confirmed present. On
// success it captures a bounded, display-only identity.
func (d *registrationDeps) registerGCP(ctx context.Context, verbose bool) connectorOutcome {
	// findGCP MUST use the unbounded ctx: google.FindDefaultCredentials' returned
	// TokenSource retains the supplied context, and the registered provider mints
	// tokens from it for the whole session. Only the probe is bounded — and it
	// builds a SEPARATE source (probeGCPToken), so cancelling pctx never poisons
	// the registered source. The production findGCP still bounds each refresh via a
	// per-request client timeout (withRefreshClient) rather than a ctx deadline,
	// which would poison the retained source.
	creds, findErr := d.findGCP(ctx)

	var probeErr error
	if findErr == nil {
		pctx, cancel := context.WithTimeout(ctx, credentialProbeTimeout)
		defer cancel()

		probeErr = retryProbe(func() error { return d.probeGCP(pctx) })
	}
	failure := endpointFailure(classifyFailure(StepAuthentication, cmp.Or(findErr, probeErr)),
		d.lookupEnv, "GCE_METADATA_HOST")
	if errors.Is(cmp.Or(findErr, probeErr), ErrMCPCredentialHelper) {
		return skipOutcome(gcpProviderName, true, verbose, emitAlways, ErrMCPCredentialHelper.Error(), failure)
	}

	if skipped, msg := gcpSkipResult(findErr, probeErr); skipped {
		explicit := gcpExplicitlyConfigured(d.lookupEnv, d.fileExists, d.homeDir)

		return skipOutcome(gcpProviderName, explicit, verbose,
			escalateForTransient(emitWhenExplicitOrVerbose, cmp.Or(findErr, probeErr)), msg, failure)
	}

	vctx, vcancel := context.WithTimeout(ctx, ceilingValidationTimeout)
	defer vcancel()
	if verr := retryProbe(func() error { return d.validateGCPRole(vctx, d.gcpRole) }); verr != nil {
		failure = classifyFailure(StepRoleLookup, verr)
		if errors.Is(verr, ErrMCPCredentialHelper) {
			return skipOutcome(gcpProviderName, true, verbose, emitAlways, ErrMCPCredentialHelper.Error(), failure)
		}

		return skipOutcome(gcpProviderName, true, verbose,
			emitAlways,
			fmt.Sprintf("gcp_hardening: skipped (role validation failed): %v", verr), failure)
	}

	identity := boundedIdentity(ctx, d.egress.WorkGate(), identityProbeTimeout, func(ictx context.Context) string {
		return d.gcpIdentity(ictx, creds)
	})
	gcpProv, gke := d.buildGCP(creds)

	posture := buildPosture(gcpAccess(d.gcpRole), enforcedClient, gcpPostureLabel(d.gcpRole))
	status := availStatus(gcpProviderName, posture, identity, false)
	status.Managed = gkeProviderName

	return connectorOutcome{
		providers: []Provider{gcpProv, gke},
		statuses:  []ConnectorStatus{status},
		visible:   []bool{true},
	}
}

// registerAzure builds the credential chain and validates it by minting an ARM
// token (the live check) regardless of explicit config — removing the prior
// optimistic registration, so a host with no usable Azure credential is not
// registered. The probe is ctx-bounded and retried once on a transient error.
// A credential skip is explicit-gated, escalated to loud when transient. A
// ceiling-validation failure (role definition) is always loud regardless of
// explicit/verbose: the credential is confirmed present. On success it captures
// a bounded, display-only identity. The credential chain is unchanged (its own
// subprocess auth — az/azd/pwsh — is acceptable).
func (d *registrationDeps) registerAzure(ctx context.Context, verbose bool) connectorOutcome {
	cred, chainErr := d.newAzure()

	var probeErr error
	if chainErr == nil {
		pctx, cancel := context.WithTimeout(ctx, credentialProbeTimeout)
		defer cancel()

		probeErr = retryProbe(func() error { return chainFailure(pctx, d.probeAzure(pctx, cred)) })
	}

	if skipped, msg := azureSkipResult(chainErr, probeErr); skipped {
		explicit := azureExplicitlyConfigured(d.lookupEnv)
		failure := endpointFailure(classifyFailure(StepAuthentication, cmp.Or(chainErr, probeErr)),
			d.lookupEnv, "IDENTITY_ENDPOINT", "MSI_ENDPOINT")

		return skipOutcome(azureProviderName, explicit, verbose,
			escalateForTransient(emitWhenExplicitOrVerbose, cmp.Or(chainErr, probeErr)), msg, failure)
	}

	vctx, vcancel := context.WithTimeout(ctx, ceilingValidationTimeout)
	defer vcancel()
	var guid string
	if verr := retryProbe(func() error {
		g, e := d.validateAzureRole(vctx, cred, d.azureRoleDefinition)
		guid = g
		return e
	}); verr != nil {
		return skipOutcome(azureProviderName, true, verbose,
			emitAlways,
			fmt.Sprintf("azure_hardening: skipped (role definition validation failed): %v", verr),
			classifyFailure(StepRoleLookup, chainFailure(vctx, verr)))
	}

	identity := boundedIdentity(ctx, d.egress.WorkGate(), identityProbeTimeout, func(ictx context.Context) string {
		return d.azureIdentity(ictx, cred)
	})
	azureProv, aks := d.buildAzure(cred)

	posture := buildPosture(
		azureAccess(d.azureRoleDefinition),
		enforcedClient,
		azurePostureLabel(d.azureRoleDefinition, guid),
	)
	status := availStatus(azureProviderName, posture, identity, false)
	status.Managed = aksProviderName

	return connectorOutcome{
		providers: []Provider{azureProv, aks},
		statuses:  []ConnectorStatus{status},
		visible:   []bool{true},
	}
}

// registerKube loads the selected cluster, routing any skip by failure type: a
// load failure or structural error is always loud; no-current-context and
// unsupported-feature are loud only when the kubeconfig was explicitly selected.
// After a successful load it eagerly validates the cluster via a dial-guarded
// ClusterRole fetch (probeKube): a probe failure is explicit-gated, escalated to
// loud when transient. The display identity is the API-server authority, port
// included, because "https://" plus that value is the base URL the model has to
// call (cynative#308).
func (d *registrationDeps) registerKube(ctx context.Context, verbose bool) connectorOutcome {
	rc, loadErr, postErr := d.loadKube()

	if skipped, policy, msg := kubeSkipResult(loadErr, postErr); skipped {
		explicit := kubeExplicitlyConfigured(d.lookupEnv)

		return skipOutcome(kubernetesProviderName, explicit, verbose, policy, msg,
			configFailure(cmp.Or(loadErr, postErr)))
	}

	p := d.buildKube(rc)

	pctx, cancel := context.WithTimeout(ctx, credentialProbeTimeout)
	defer cancel()

	if err := retryProbe(func() error { return d.probeKube(pctx, p) }); err != nil {
		explicit := kubeExplicitlyConfigured(d.lookupEnv)
		policy := escalateForTransient(emitWhenExplicitOrVerbose, err)

		return skipOutcome(kubernetesProviderName, explicit, verbose, policy,
			fmt.Sprintf("kubernetes_hardening: skipped (cluster validation failed): %v", err),
			classifyFailure(StepRoleLookup, err))
	}

	posture := buildPosture(k8sAccess(d.k8sClusterRole), enforcedClient, k8sPostureLabel(d.k8sClusterRole))

	return connectorOutcome{
		providers: []Provider{p},
		statuses:  []ConnectorStatus{availStatus(kubernetesProviderName, posture, rc.authority, false)},
		visible:   []bool{true},
	}
}

// githubOutcome resolves the gh token and, when present, eagerly validates it with
// a hardened /user→/rate_limit probe before registering. A resolution error is a
// LOUD operational skip; a genuinely absent token is a quiet ambient skip; a
// present-but-invalid token is a LOUD skip; a transient probe error is retried then
// LOUD. Success registers with the @login identity (empty when validated via the
// /rate_limit fallback).
func (d *registrationDeps) githubOutcome(
	ctx context.Context, ghCfg GithubHardeningConfig, verbose bool,
) connectorOutcome {
	pctx, cancel := context.WithTimeout(ctx, credentialProbeTimeout)
	defer cancel()

	token, present, err := d.tokenForHost(pctx)
	if errors.Is(err, errGithubLogin) {
		return noTokenOutcome(githubProviderName, ConnectorFailure{Step: StepAuthentication, Cause: CauseUnreadable})
	}
	if err != nil {
		policy := escalateForTransient(emitWhenExplicitOrVerbose, err)

		return skipOutcome(githubProviderName, true, verbose, policy,
			fmt.Sprintf("github_hardening: skipped (token resolution failed): %v", err),
			classifyFailure(StepAuthentication, err))
	}

	if !present {
		return noTokenOutcome(githubProviderName, ConnectorFailure{Cause: CauseNoCredentials})
	}

	var login string

	if perr := retryProbe(func() error {
		l, e := d.validateGithub(pctx, token)
		login = l

		return e
	}); perr != nil {
		policy := escalateForTransient(emitWhenExplicitOrVerbose, perr)

		return skipOutcome(githubProviderName, true, verbose, policy,
			fmt.Sprintf("github_hardening: skipped (token validation failed): %v", perr),
			classifyFailure(StepAuthentication, perr))
	}

	exposure := githubhardening.BuildExposure(ghCfg.Permissions)
	posture, warn := githubPosture(exposure, ghCfg.Permissions)
	handoff := newOpenAPIHandoff(ghCfg.Config.Clock, ghCfg.Config.TTL)
	fetch := newGithubOpenAPIFetcher(d.egress)
	tables := cache.NewTableCache(ghCfg.Config, handoff.record(fetch),
		githubhardening.DistillOpenAPI, (*githubhardening.Table).Serialize,
		githubhardening.UnmarshalTable, githubhardening.AdmitTable)
	gh := newGithubProvider(token, exposure, tables)
	gh.docs.cache = cache.NewNamedCache(ghCfg.Config, "docs", handoff.take(fetch),
		githubhardening.DistillDocs, (*openapidoc.OperationDocs).Serialize,
		openapidoc.Unmarshal, openapidoc.Admit)
	gh.errOut = d.diagnostics

	return connectorOutcome{
		providers: []Provider{gh},
		statuses:  []ConnectorStatus{availStatus(githubProviderName, posture, login, warn)},
		visible:   []bool{true},
	}
}

// gitlabOutcome admits the served authority, discovers the gitlab token (env or
// glab config) and, when present, builds the provider and eagerly validates the
// token with a dial-guarded GET /api/v4/user before registering — so Available
// means validated-live this startup and the identity is the @username. A
// genuinely absent token is a quiet ambient skip; a served authority this system
// does not admit and an unreadable ca_cert are LOUD config skips; a
// present-but-invalid token is a LOUD skip (a transient probe error is retried,
// then escalated loud).
func (d *registrationDeps) gitlabOutcome(
	ctx context.Context, glCfg GitLabHardeningConfig, verbose bool,
) connectorOutcome {
	host := resolveGitLabHost(glCfg.Host)
	served := servedHostOf(host, glCfg.APIHost)

	// Admission runs before discovery, not only inside buildGitLab: discoverGitLab
	// hands the served authority straight to glab as GITLAB_API_HOST, and
	// glabLoginHost passes the same value as GITLAB_HOST whenever the config host
	// is the default, so a rejection that waited for the build would arrive after
	// the operator's credential store had already been queried for that host. The
	// constructor checks again, so the rule does not rest on this call site
	// alone.
	if err := validateGitLabHosts(host, glCfg.APIHost); err != nil {
		return skipOutcome(gitlabProviderName, true, verbose, emitAlways,
			fmt.Sprintf("gitlab_hardening: skipped (host admission failed): %v", err), configFailure(err))
	}

	loginHost := glabLoginHost(glCfg.Host, glCfg.APIHost)
	// Pass the served authority (api_host when set, else host, including any :port) as the
	// glab API host so an expired OAuth token refreshes against the configured port/endpoint.
	cred, err := d.discoverGitLab(ctx, loginHost, served, d.egress.WorkGate())
	if err != nil {
		return skipOutcome(gitlabProviderName, true, verbose, emitAlways,
			fmt.Sprintf("gitlab_hardening: skipped (token resolution failed): %v", err),
			classifyFailure(StepAuthentication, err))
	}
	if cred.AccessToken == "" {
		return noTokenOutcome(gitlabProviderName, ConnectorFailure{Cause: CauseNoCredentials})
	}

	gl, err := d.buildGitLab(glCfg, host, cred)
	if err != nil {
		return skipOutcome(gitlabProviderName, true, verbose, emitAlways,
			fmt.Sprintf("gitlab_hardening: skipped (provider build failed): %v", err), configFailure(err))
	}

	pctx, cancel := context.WithTimeout(ctx, credentialProbeTimeout)
	defer cancel()

	var username string

	if perr := retryProbe(func() error {
		u, e := d.validateGitLab(pctx, gl)
		username = u

		return e
	}); perr != nil {
		policy := escalateForTransient(emitWhenExplicitOrVerbose, perr)

		return skipOutcome(gitlabProviderName, true, verbose, policy,
			fmt.Sprintf("gitlab_hardening: skipped (token validation failed): %v", perr),
			classifyFailure(StepAuthentication, perr))
	}

	// Fetch metadata after /user succeeds, outside its retry loop, bounded by its own deadline.
	// A metadata failure never disables a connector whose /user validation passed.
	mctx, mcancel := context.WithTimeout(ctx, credentialProbeTimeout)
	defer mcancel()

	md := awaitMetadata(mctx, d.egress.WorkGate(), func(ctx context.Context) metadataOutcome {
		return d.fetchGitLabMetadata(ctx, gl)
	})

	// BELOW_FLOOR is the only metadata outcome that affects registration. Every
	// other outcome only selects the document api_reference reads.
	class, choice := chooseGitLabDocs(md, served, gl.egress.Scrub)
	if class == gitlabclass.VersionBelowFloor {
		return skipOutcome(
			gitlabProviderName,
			true,
			verbose,
			emitAlways,
			fmt.Sprintf("gitlab_hardening: skipped: %s", choice.unavailable),
			ConnectorFailure{Step: StepDiscovery, Cause: CauseVersion},
		)
	}
	gl.useDocs(choice)

	exposure := gitlabclass.BuildExposure(glCfg.Permissions)
	posture, warn := gitlabPosture(exposure, glCfg.Permissions)

	return connectorOutcome{
		providers: []Provider{gl},
		statuses:  []ConnectorStatus{availStatus(gitlabProviderName, posture, gitlabIdentity(username, served), warn)},
		visible:   []bool{true},
	}
}

// awaitMetadata bounds the wait for GitLab metadata, including token resolution.
func awaitMetadata(
	ctx context.Context, gate *workgate.Gate, fetch func(context.Context) metadataOutcome,
) metadataOutcome {
	md, err := awaitStartupProbe(ctx, gate, fetch)
	if err != nil {
		return metadataOutcome{ok: false, reason: "metadata read did not finish: " + err.Error()}
	}

	return md
}
