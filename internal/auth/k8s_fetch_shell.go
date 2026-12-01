package auth

import (
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"syscall"

	k8sauthz "github.com/cynative/cynative/internal/auth/k8s"
)

// maxViewRoleBytes caps the clusterrole response body read.
const maxViewRoleBytes = 1 << 20 // 1 MiB.

// pinnedHTTPClient builds an [http.Client] trusting the system roots plus caData
// (base64 PEM), optionally presenting a client certificate (base64 PEM cert+key)
// for mTLS clusters, via [BuildTLSConfig] (the same builder the transport
// request path uses). route decides how the fetch leaves the host: a direct
// route installs control as the [net.Dialer] ControlContext hook so the
// bootstrap fetch runs through the dial guard, and a proxied route may only
// dial the proxy. Egress applies the work gate after configuring the transport.
// The client carries the production phase timeouts so a stalled
// cluster endpoint is bounded even when the caller supplies no context
// deadline, and refuses redirects so a 30x cannot carry the credential to a
// destination the request gates never saw.
func pinnedHTTPClient(
	caData, clientCert, clientKey, serverName string,
	e *Egress, route Route,
	control func(ctx context.Context, network, address string, c syscall.RawConn) error,
) (*http.Client, error) {
	return pinnedHTTPClientWithTimeouts(
		caData, clientCert, clientKey, serverName, e, route, defaultK8sFetchTimeouts(), control,
	)
}

// pinnedHTTPClientWithTimeouts is pinnedHTTPClient with the phase timeouts made
// explicit so tests can drive small values against a stalling server; production
// callers go through pinnedHTTPClient with defaultK8sFetchTimeouts.
func pinnedHTTPClientWithTimeouts(
	caData, clientCert, clientKey, serverName string,
	e *Egress, route Route,
	to k8sFetchTimeouts,
	control func(ctx context.Context, network, address string, c syscall.RawConn) error,
) (*http.Client, error) {
	tlsCfg, err := BuildTLSConfig(x509.SystemCertPool, caData, clientCert, clientKey, serverName)
	if err != nil {
		return nil, err
	}

	tr := &http.Transport{
		TLSClientConfig:       tlsCfg,
		TLSHandshakeTimeout:   to.tlsHandshake,
		ResponseHeaderTimeout: to.responseHeader,
	}
	configureTransport(tr, route, &net.Dialer{
		Timeout:        to.dial,
		ControlContext: control,
	})

	// Never follow a redirect, matching the request transport: Go's default policy
	// keeps the Authorization header when a hop changes only the port (it compares
	// hostnames), so a followed 30x would hand the cluster credential to another
	// listener on the pinned address. The dial guard still authorizes that hop's
	// IP, which is exactly what makes a port-only redirect the gap: nothing below
	// this client checks the port.
	return &http.Client{
		Transport: e.ChargeHTTP(tr),
		Timeout:   to.overall,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

// fetchClusterRoleRaw GETs the named cluster-scoped ClusterRole and returns the
// raw JSON body. inject sets request auth (a bearer header, or a no-op for mTLS).
func fetchClusterRoleRaw(
	ctx context.Context,
	hc *http.Client,
	endpoint, clusterRole string,
	inject func(*http.Request) error,
) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+clusterRolePath(clusterRole), nil)
	if err != nil {
		return nil, fmt.Errorf("k8s_hardening: build clusterrole request: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	if err = inject(req); err != nil {
		return nil, fmt.Errorf("k8s_hardening: inject clusterrole-fetch auth: %w", err)
	}

	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("k8s_hardening: fetch clusterrole: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxViewRoleBytes))
	if err != nil {
		return nil, fmt.Errorf("k8s_hardening: read clusterrole: %w", err)
	}

	if err = clusterRoleFetchStatusError(clusterRole, resp.StatusCode); err != nil {
		return nil, err
	}

	return body, nil
}

// fetchViewPolicy fetches the named cluster ClusterRole and parses it into a
// ViewPolicy. Used by the eks/gke/aks/kubernetes providers' default fetch seams.
func fetchViewPolicy(
	ctx context.Context,
	hc *http.Client,
	endpoint, clusterRole string,
	inject func(*http.Request) error,
) (*k8sauthz.ViewPolicy, error) {
	raw, err := fetchClusterRoleRaw(ctx, hc, endpoint, clusterRole, inject)
	if err != nil {
		return nil, err
	}

	rules, err := k8sauthz.ParseClusterRoleRules(raw)
	if err != nil {
		return nil, fmt.Errorf("k8s_hardening: parse clusterrole %q: %w", clusterRole, err)
	}

	return k8sauthz.BuildViewPolicy(rules), nil
}
