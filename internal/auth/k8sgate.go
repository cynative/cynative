package auth

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/cynative/cynative/internal/auth/authreq"
	k8sauthz "github.com/cynative/cynative/internal/auth/k8s"
)

// ErrKubernetesImpersonation denies client-selected identities on every Kubernetes connector.
var ErrKubernetesImpersonation = errors.New("kubernetes: impersonation headers are not allowed")

// defaultClusterRole is the built-in read-only ClusterRole used when the operator
// configures none. Provider constructors seed clusterRole with it so a gate is
// never left with an empty (path-breaking) role before the shell applies config.
const defaultClusterRole = "view"

// k8sGate is the generic read-only Kubernetes API authorization path shared by the
// eks/gke/aks/kubernetes providers. It owns the identical validate → resolve →
// classify → authorize sequence and the per-cluster policy cache, while the
// credential and cluster-fact mechanics stay per-provider. The k8s subpackage is
// aliased k8sauthz, so the generic is named k8sGate to avoid confusion.
type k8sGate[A any] struct {
	viewPolicy syncCache[*k8sauthz.ViewPolicy]
	fetchView  func(ctx context.Context, args *A) (*k8sauthz.ViewPolicy, error)
	cacheKey   func(*A) string
	validate   func(*A) error

	// expectedPort is the port the cluster's API server is reached on, set by each
	// provider constructor: the managed connectors resolve endpoints that are
	// always reached on 443 (their bootstrap fetch builds "https://" + host, with
	// no port), while the self-managed connector takes it from the kubeconfig
	// server. It is required: an empty value denies every request rather than
	// falling back to 443, so a new connector cannot inherit an unpinned port by
	// forgetting to set it.
	expectedPort string

	// clusterRole is the configured ClusterRole the policy is derived from
	// (default "view"). It is interpolated into the fetch path (via the provider's
	// defaultFetchView) and surfaced in denial messages. Set post-construction by
	// the shell tryRegister* functions.
	clusterRole string

	// egress is the operator's routing policy for the bootstrap ClusterRole
	// fetch. Constructors default it to NoProxy; the registration shell sets
	// the real one.
	egress *Egress

	// connector is the connector's name, as the model selects it in
	// auth_provider. A targeted lookup names it in its reference and reasons.
	connector string

	// target names the cluster args select, as "<connector>/..." (the
	// lookup's identity before its "@<host>", and the bootstrap records'
	// target), set by each provider constructor.
	target func(*A) string

	// refs caches the distilled /openapi/v3 documents targeted lookups read,
	// for this session, and now stamps when a lookup read its document.
	refs *kubeRefCache
	now  func() time.Time
}

// bindEgress configures routing and bootstrap ownership before publication.
func (g *k8sGate[A]) bindEgress(e *Egress) {
	g.egress = e
	g.viewPolicy.bind(e.WorkGate())
}

func bootstrapEgress(policies []*Egress) *Egress {
	if len(policies) == 0 {
		return NoProxy()
	}

	return policies[0]
}

// authorizeAction enforces the configured read-only ClusterRole posture for a
// Kubernetes API request: it validates the args, binds the request to the
// cluster's API-server port, resolves (and caches) the cluster's configured
// ClusterRole policy, classifies the request, and authorizes it — failing closed
// on any resolution error and naming the cluster_role on denial.
func (g *k8sGate[A]) authorizeAction(ctx context.Context, v authreq.View, args *A) error {
	if err := g.validate(args); err != nil {
		return err
	}

	// Before the ClusterRole fetch: a request on the wrong port is refused without
	// spending a credentialed round trip on the cluster.
	if err := authorizeRequestPort(v, g.expectedPort); err != nil {
		return err
	}

	// The client may choose an operation, never a different identity. Reject the
	// entire Kubernetes impersonation header family before fetching the role.
	for name := range v.Header {
		if strings.HasPrefix(strings.ToLower(name), "impersonate-") {
			return ErrKubernetesImpersonation
		}
	}

	vp, err := g.resolveViewPolicy(ctx, args)
	if err != nil {
		if errors.Is(err, ErrClusterAccessDenied) {
			return err // already a clear, actionable single-line message; do not re-wrap.
		}
		return fmt.Errorf("k8s_hardening: cannot resolve clusterrole %q policy: %w", g.clusterRole, err)
	}

	// Lenient parse, matching kube-apiserver's own r.URL.Query(): the server is
	// itself Go, so a pair Go drops is a pair the server drops.
	query, _ := url.ParseQuery(v.RawQuery)

	ri := k8sauthz.Classify(v.Method, v.Path, query)
	authreq.RecordOperation(ctx, vp.Operation(ri))

	if authErr := k8sauthz.Authorize(ri, vp); authErr != nil {
		return fmt.Errorf("cluster_role=%q: %w", g.clusterRole, authErr)
	}

	return nil
}

// resolveViewPolicy fetches (and caches per cluster) the parsed ClusterRole policy.
func (g *k8sGate[A]) resolveViewPolicy(ctx context.Context, args *A) (*k8sauthz.ViewPolicy, error) {
	return g.viewPolicy.get(ctx, g.cacheKey(args), func(ctx context.Context) (*k8sauthz.ViewPolicy, error) {
		return observeBootstrap(ctx, g.connector, callClusterRole,
			func() string { return g.target(args) + clusterRoleTargetPrefix + g.clusterRole },
			func() (*k8sauthz.ViewPolicy, error) { return g.fetchView(ctx, args) })
	})
}

// authorizesHost is the shared AuthorizesHost body for the managed K8s providers:
// parse the args, validate them, resolve the cluster's endpoint host, and require
// an exact match. The parse/validate/resolveHost seams are passed in (not read
// from gate fields) so providers built via bare struct literals in tests work.
func (g *k8sGate[A]) authorizesHost(
	ctx context.Context,
	host string,
	rawArgs authreq.ProviderArgs,
	parse func(authreq.ProviderArgs) (*A, error),
	validate func(*A) error,
	resolveHost func(context.Context, *A) (string, error),
) (bool, error) {
	args, err := parse(rawArgs)
	if err != nil {
		return false, err
	}

	if err = validate(args); err != nil {
		return false, err
	}

	h, err := resolveHost(ctx, args)
	if err != nil {
		return false, err
	}

	return host == h, nil
}

// authorizesAddr is the shared AuthorizesAddr body: parse and validate the args,
// then defer to the provider's authorizesDialIP core (which applies the
// link-local floor and the per-provider IP pin).
func (g *k8sGate[A]) authorizesAddr(
	ctx context.Context,
	ip netip.Addr,
	rawArgs authreq.ProviderArgs,
	parse func(authreq.ProviderArgs) (*A, error),
	validate func(*A) error,
	dial func(context.Context, netip.Addr, *A) (bool, error),
) (bool, error) {
	args, err := parse(rawArgs)
	if err != nil {
		return false, err
	}

	if err = validate(args); err != nil {
		return false, err
	}

	return dial(ctx, ip, args)
}
