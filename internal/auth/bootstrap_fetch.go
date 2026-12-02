package auth

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"time"
)

const (
	// githubOpenAPIURL is GitHub's first-party bundled REST OpenAPI on the public
	// CDN. main floats so the taxonomy stays current; the admission guard anchors
	// the security-critical routes (see internal/auth/github).
	githubOpenAPIURL = "https://raw.githubusercontent.com/github/rest-api-description/" +
		"main/descriptions/api.github.com/api.github.com.json"
	// githubFetchTimeout bounds the one-shot bundled-spec download.
	githubFetchTimeout = 30 * time.Second
	// githubFetchAccept pins the JSON representation of the bundled spec.
	githubFetchAccept = "application/json"

	// gitlabOpenAPIURL is GitLab's auto-generated REST OpenAPI v3 in the monorepo.
	// master floats so the taxonomy stays current; the admission guard anchors the
	// ci-variables family (see internal/auth/gitlab). The same spec governs
	// gitlab.com and self-managed instances (a self-managed version lag may
	// over-deny renamed endpoints: fail-closed, documented). The raw host serves
	// the body directly (HTTP 200, no redirect to a CDN), so the fetch is a plain
	// GET.
	gitlabOpenAPIURL = gitlabOpenAPIRawBase + "master" + gitlabOpenAPIDocPath
	// gitlabOpenAPIRawBase and gitlabOpenAPIDocPath frame the git ref in a raw document URL.
	gitlabOpenAPIRawBase = "https://gitlab.com/gitlab-org/gitlab/-/raw/"
	gitlabOpenAPIDocPath = "/doc/api/openapi/openapi_v3.yaml"
	// gitlabFetchTimeout bounds the one-shot spec download (the spec is ~3.3 MB).
	gitlabFetchTimeout = 60 * time.Second

	// bootstrapSpecMaxBytes caps each spec read (github ~12 MB live, gitlab
	// ~3.3 MB; 16 MiB headroom).
	bootstrapSpecMaxBytes = 16 << 20
)

// newGithubOpenAPIFetcher returns a fetcher that downloads the raw OpenAPI over
// the dedicated bootstrap client, routed by the egress policy. It deliberately
// bypasses the gated transport (raw.githubusercontent.com is not a pinned host
// and InjectAuth would otherwise attach the gh token), mirroring the K8s
// ClusterRole bootstrap fetch.
func newGithubOpenAPIFetcher(e *Egress) func(ctx context.Context) ([]byte, error) {
	return newBootstrapSpecFetcher(
		e.bootstrapSpecClient(githubFetchTimeout, githubOpenAPIURL),
		githubOpenAPIURL, githubFetchAccept, "github_hardening",
	)
}

// newGitLabOpenAPIFetcher returns a fetcher that downloads the raw OpenAPI v3
// YAML over the dedicated bootstrap client, routed by the egress policy
// (gitlab.com is not a pinned host and the gitlab provider's InjectAuth must
// not run for this anonymous fetch). https-only, no-redirect, size-capped.
func newGitLabOpenAPIFetcher(e *Egress) func(ctx context.Context) ([]byte, error) {
	return newGitLabOpenAPIRefFetcher(e, "master")
}

// gitlabOpenAPIRefURL is the raw OpenAPI document URL at ref. The caller passes "master" or a release tag the
// version classifier built from parsed numbers, never text the instance sent.
func gitlabOpenAPIRefURL(ref string) string {
	return gitlabOpenAPIRawBase + ref + gitlabOpenAPIDocPath
}

// newGitLabOpenAPIRefFetcher returns the anonymous, https-only, no-redirect, size-capped fetch of the document at
// ref, routed by the egress policy. newGitLabOpenAPIFetcher is its master form.
func newGitLabOpenAPIRefFetcher(e *Egress, ref string) func(ctx context.Context) ([]byte, error) {
	url := gitlabOpenAPIRefURL(ref)

	return newBootstrapSpecFetcher(
		e.bootstrapSpecClient(gitlabFetchTimeout, url),
		url, "", "gitlab_hardening",
	)
}

// bootstrapSpecClient applies the gate after the dedicated client is configured.
func (e *Egress) bootstrapSpecClient(timeout time.Duration, target string) *http.Client {
	client := buildBootstrapFetchClient(timeout, e.Route(mustURL(target)))
	client.Transport = e.ChargeHTTP(client.Transport)

	return client
}

// bootstrapDialAuthorizer denies dials to internal IPs (loopback/link-local/
// RFC1918/metadata) so the un-gated bootstrap fetches cannot be SSRF'd via DNS
// rebinding.
func bootstrapDialAuthorizer(_ context.Context, ip netip.Addr) (bool, error) {
	return !isInternalIP(ip), nil
}

// buildBootstrapFetchClient builds a dedicated bootstrap client bound to route:
// on a direct route the dialer runs the internal-range guard; on a proxied
// route it may only dial the proxy. Redirect-refusing and timeout-bounded, with
// no shared/default transport.
func buildBootstrapFetchClient(timeout time.Duration, route Route) *http.Client {
	tr := &http.Transport{}
	configureTransport(tr, route, &net.Dialer{
		ControlContext: dialControl(bootstrapDialAuthorizer),
	})

	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// newBootstrapSpecFetcher binds a client and per-connector constants into the
// fetcher shape the table sources consume.
func newBootstrapSpecFetcher(
	client *http.Client, url, accept, errPrefix string,
) func(ctx context.Context) ([]byte, error) {
	return func(ctx context.Context) ([]byte, error) {
		return fetchBootstrapSpec(ctx, client, url, accept, errPrefix)
	}
}

// newBootstrapSpecRequest builds the anonymous GET for a spec. It sets no
// Authorization header (the connector token must never reach the spec host)
// and sets Accept only when the connector pins one.
func newBootstrapSpecRequest(ctx context.Context, url, accept, errPrefix string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("%s: build openapi request: %w", errPrefix, err)
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	return req, nil
}

// fetchBootstrapSpec performs the size-capped anonymous GET.
func fetchBootstrapSpec(ctx context.Context, client *http.Client, url, accept, errPrefix string) ([]byte, error) {
	req, err := newBootstrapSpecRequest(ctx, url, accept, errPrefix)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s: fetch openapi: %w", errPrefix, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: fetch openapi: status %d", errPrefix, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, bootstrapSpecMaxBytes))
	if err != nil {
		return nil, fmt.Errorf("%s: read openapi: %w", errPrefix, err)
	}
	return body, nil
}
