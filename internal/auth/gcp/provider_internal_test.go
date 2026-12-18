package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/cynative/cynative/internal/auth/authreq"
	"github.com/cynative/cynative/internal/auth/authtest"
)

// buildProvider builds a Provider wired with a catalog that carries the full
// computeIndex() so DELETE and list can both be tested.
func buildProvider(t *testing.T) *Provider {
	t.Helper()

	data := DiscoveryData{
		Services: map[string]ServiceDoc{
			"compute": {
				RootURL:     "https://compute.googleapis.com/",
				MTLSRootURL: "https://compute.mtls.googleapis.com/",
				ServicePath: "compute/v1/",
				Methods:     computeIndex(),
			},
			"oauth2": {
				RootURL:     "https://www.googleapis.com/",
				ServicePath: "oauth2/v2/",
				Methods: MethodIndex{
					"oauth2.tokeninfo": {
						ID:          "oauth2.tokeninfo",
						HTTPMethod:  "GET",
						ServicePath: "oauth2/v2/",
						Path:        "tokeninfo",
					},
				},
			},
		},
	}
	cat := newCatalog(func(context.Context) (DiscoveryData, error) { return data, nil })

	permCat := map[string]bool{"compute.instances.list": true}
	perms := NewPermissionResolver(permCat, defaultPrefixMap(), emptyDataset{})
	eval := newRoleEvaluator(map[string]bool{"compute.instances.list": true})

	return NewProvider(cat, perms, eval, "roles/viewer")
}

func gcpArgs(t *testing.T, svc string) authreq.ProviderArgs {
	t.Helper()

	b, _ := json.Marshal(map[string]any{"gcp_auth": map[string]string{"service": svc}})

	return authreq.NewProviderArgs(b, "gcp")
}

// gcpToolCall projects a whole http_request tool call down to the gcp_auth
// block, exactly as auth's dispatcher does before it calls a gate.
func gcpToolCall(toolCall string) authreq.ProviderArgs {
	return authreq.NewProviderArgs(json.RawMessage(toolCall), "gcp")
}

func providerView(t *testing.T, method, rawurl string) authreq.View {
	t.Helper()

	u, err := url.Parse(rawurl)
	if err != nil {
		t.Fatalf("url: %v", err)
	}

	return authreq.NewView(&http.Request{Method: method, URL: u, Header: http.Header{}}, "")
}

func TestProviderAuthorizeActionAllowRead(t *testing.T) {
	t.Parallel()

	p := buildProvider(t)

	if err := p.AuthorizeAction(
		authtest.ExpectOperations(t, "compute.instances.list"),
		providerView(t, "GET", "https://compute.googleapis.com/compute/v1/projects/p/zones/z/instances"),
		gcpArgs(t, "compute"),
	); err != nil {
		t.Fatalf("allowed read errored: %v", err)
	}
}

func TestProviderAuthorizeActionDenyWrite(t *testing.T) {
	t.Parallel()

	p := buildProvider(t)

	// DELETE is a write — PermissionResolver returns SourceNone → ErrPermissionUnresolved.
	err := p.AuthorizeAction(
		authtest.ExpectOperations(t, "compute.instances.delete"),
		providerView(t, "DELETE", "https://compute.googleapis.com/compute/v1/projects/p/zones/z/instances/i"),
		gcpArgs(t, "compute"),
	)
	if !errors.Is(err, ErrPermissionUnresolved) && !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("delete should be denied, got %v", err)
	}
}

func TestProviderAuthorizeActionMissingGCPAuth(t *testing.T) {
	t.Parallel()

	p := buildProvider(t)

	// {} has no gcp_auth key → nil struct → explicit error (A15).
	if err := p.AuthorizeAction(
		context.Background(),
		providerView(t, "GET", "https://compute.googleapis.com/compute/v1/projects/p/zones/z/instances"),
		gcpToolCall(`{}`),
	); err == nil {
		t.Fatal("missing gcp_auth should error")
	}
}

func TestProviderAuthorizeActionUnknownHost(t *testing.T) {
	t.Parallel()

	p := buildProvider(t)

	// madeupservice is not in the catalog → fail closed.
	if err := p.AuthorizeAction(
		context.Background(),
		providerView(t, "GET", "https://madeupservice.googleapis.com/x"),
		gcpArgs(t, "madeupservice"),
	); err == nil {
		t.Fatal("unknown host should fail closed")
	}
}

func TestProviderAuthorizeActionPermissionDenied(t *testing.T) {
	t.Parallel()

	// eval allows nothing → ErrPermissionDenied.
	data := DiscoveryData{
		Services: map[string]ServiceDoc{
			"compute": {
				RootURL:     "https://compute.googleapis.com/",
				ServicePath: "compute/v1/",
				Methods:     computeIndex(),
			},
		},
	}
	cat := newCatalog(func(context.Context) (DiscoveryData, error) { return data, nil })
	permCat := map[string]bool{"compute.instances.list": true}
	perms := NewPermissionResolver(permCat, defaultPrefixMap(), emptyDataset{})
	// Empty union → AllowedAll returns false for any permission.
	eval := newRoleEvaluator(map[string]bool{})
	p := NewProvider(cat, perms, eval, "roles/none")

	err := p.AuthorizeAction(
		context.Background(),
		providerView(t, "GET", "https://compute.googleapis.com/compute/v1/projects/p/zones/z/instances"),
		gcpArgs(t, "compute"),
	)
	if !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("empty union should return ErrPermissionDenied, got %v", err)
	}
}

func TestProviderAuthorizeActionWWWPath(t *testing.T) {
	t.Parallel()

	// www.googleapis.com compound: service resolved from path, not host.
	// oauth2 is in the buildProvider catalog via www.googleapis.com / servicePath oauth2/v2/.
	p := buildProvider(t)

	// oauth2.tokeninfo is permissionless → should succeed.
	if err := p.AuthorizeAction(
		context.Background(),
		providerView(t, "GET", "https://www.googleapis.com/oauth2/v2/tokeninfo"),
		gcpArgs(t, "oauth2"),
	); err != nil {
		t.Fatalf("www-path oauth2 tokeninfo should succeed, got %v", err)
	}
}

// TestProviderAuthorizeActionWWWClaimMismatch covers A14: the model declares
// gcp_auth.service="storage" but the www.googleapis.com path resolves to
// "oauth2". Layer 2 must deny with ErrHostClaimMismatch.
func TestProviderAuthorizeActionWWWClaimMismatch(t *testing.T) {
	t.Parallel()

	p := buildProvider(t)

	// Path resolves to "oauth2" (servicePath oauth2/v2/) but claim says "storage".
	err := p.AuthorizeAction(
		context.Background(),
		providerView(t, "GET", "https://www.googleapis.com/oauth2/v2/tokeninfo"),
		gcpArgs(t, "storage"),
	)
	if !errors.Is(err, ErrHostClaimMismatch) {
		t.Fatalf("A14 www claim mismatch should return ErrHostClaimMismatch, got %v", err)
	}
}

func TestProviderAuthorizeActionWWWPathUnknown(t *testing.T) {
	t.Parallel()

	p := buildProvider(t)

	// www.googleapis.com path does not match any servicePath → fail closed.
	if err := p.AuthorizeAction(
		context.Background(),
		providerView(t, "GET", "https://www.googleapis.com/notaservice/v9/x"),
		gcpArgs(t, "notaservice"),
	); err == nil {
		t.Fatal("unknown www path should fail closed")
	}
}

func TestProviderAuthorizeActionBadJSON(t *testing.T) {
	t.Parallel()

	p := buildProvider(t)

	if err := p.AuthorizeAction(
		context.Background(),
		providerView(t, "GET", "https://compute.googleapis.com/compute/v1/projects/p/zones/z/instances"),
		gcpToolCall(`not json`),
	); err == nil {
		t.Fatal("bad JSON should error")
	}
}

func TestProviderAuthorizeActionNonCatalogWWW(t *testing.T) {
	t.Parallel()

	// A Catalog whose ResolveWWWService returns false must fail closed with
	// ErrHostPattern for a www.googleapis.com request (no path → service mapping).
	p := &Provider{
		catalog: &fakeCatalogPort{},
		perms:   NewPermissionResolver(map[string]bool{}, defaultPrefixMap(), emptyDataset{}),
		eval:    newRoleEvaluator(map[string]bool{}),
		role:    "",
	}

	if err := p.AuthorizeAction(
		context.Background(),
		providerView(t, "GET", "https://www.googleapis.com/oauth2/v2/tokeninfo"),
		gcpArgs(t, "oauth2"),
	); !errors.Is(err, ErrHostPattern) {
		t.Fatalf("non-catalog www should return ErrHostPattern, got %v", err)
	}
}

func TestProviderAuthorizeActionBadHost(t *testing.T) {
	t.Parallel()

	p := buildProvider(t)

	// localhost is rejected by ParseHost (SSRF guard) → line 84 error branch.
	if err := p.AuthorizeAction(
		context.Background(),
		providerView(t, "GET", "https://localhost/compute/v1/projects/p/zones/z/instances"),
		gcpArgs(t, "compute"),
	); err == nil {
		t.Fatal("localhost host should fail closed")
	}
}

func TestProviderAuthorizeActionMethodIndexError(t *testing.T) {
	t.Parallel()

	// Catalog resolves the service name but MethodIndex returns an error because
	// the service has no methods doc. Use a service that ResolveService accepts
	// (it's in the data map) but MethodIndex fails on (empty / missing doc).
	data := DiscoveryData{
		Services: map[string]ServiceDoc{
			// Has a rootUrl (so ResolveService succeeds via host-index lookup) but
			// the Methods map is nil so MethodIndex returns ErrClassifierUnknownOp.
			"compute": {
				RootURL: "https://compute.googleapis.com/",
				Methods: nil,
			},
		},
	}
	cat := newCatalog(func(context.Context) (DiscoveryData, error) { return data, nil })

	// Override MethodIndex to error: use an interface impl that resolves service
	// OK but returns error on MethodIndex.
	p := NewProvider(
		&methodIndexErrCatalog{inner: cat},
		NewPermissionResolver(map[string]bool{}, defaultPrefixMap(), emptyDataset{}),
		newRoleEvaluator(map[string]bool{}),
		"",
	)

	err := p.AuthorizeAction(
		context.Background(),
		providerView(t, "GET", "https://compute.googleapis.com/compute/v1/projects/p/zones/z/instances"),
		gcpArgs(t, "compute"),
	)
	if err == nil {
		t.Fatal("MethodIndex error should propagate")
	}
}

func TestProviderAuthorizeActionClassifyError(t *testing.T) {
	t.Parallel()

	// MethodIndex succeeds but returns an empty index so Classify finds no match.
	data := DiscoveryData{
		Services: map[string]ServiceDoc{
			"compute": {
				RootURL: "https://compute.googleapis.com/",
				Methods: MethodIndex{}, // empty → Classify returns ErrClassifierUnknownOp.
			},
		},
	}
	cat := newCatalog(func(context.Context) (DiscoveryData, error) { return data, nil })
	p := NewProvider(
		cat,
		NewPermissionResolver(map[string]bool{}, defaultPrefixMap(), emptyDataset{}),
		newRoleEvaluator(map[string]bool{}),
		"",
	)

	err := p.AuthorizeAction(
		context.Background(),
		providerView(t, "GET", "https://compute.googleapis.com/compute/v1/projects/p/zones/z/instances"),
		gcpArgs(t, "compute"),
	)
	if !errors.Is(err, ErrClassifierUnknownOp) {
		t.Fatalf("empty method index should return ErrClassifierUnknownOp, got %v", err)
	}
}

// fakeCatalogPort is a minimal Catalog that errors on ResolveService /
// MethodIndex and fails closed on www-compound resolution (no servicePath table).
type fakeCatalogPort struct{}

func (f *fakeCatalogPort) ResolveService(_ context.Context, _ ParsedHost, _ string) (string, error) {
	return "", ErrHostPattern
}

func (f *fakeCatalogPort) MethodIndex(_ context.Context, _ string) (MethodIndex, error) {
	return nil, ErrClassifierUnknownOp
}

func (f *fakeCatalogPort) ResolveWWWService(_ context.Context, _ string) (string, bool) {
	return "", false
}

func (f *fakeCatalogPort) PeekMethodIndex(string) (MethodIndex, bool) { return nil, false }

// methodIndexErrCatalog wraps a *catalog, delegates ResolveService /
// ResolveWWWService, but always returns an error from MethodIndex. Used to cover
// the MethodIndex error branch.
type methodIndexErrCatalog struct{ inner *catalog }

func (m *methodIndexErrCatalog) ResolveService(ctx context.Context, p ParsedHost, host string) (string, error) {
	return m.inner.ResolveService(ctx, p, host)
}

func (m *methodIndexErrCatalog) ResolveWWWService(ctx context.Context, reqPath string) (string, bool) {
	return m.inner.ResolveWWWService(ctx, reqPath)
}

func (m *methodIndexErrCatalog) MethodIndex(_ context.Context, _ string) (MethodIndex, error) {
	return nil, ErrCatalogUnavailable
}

func (m *methodIndexErrCatalog) PeekMethodIndex(service string) (MethodIndex, bool) {
	return m.inner.PeekMethodIndex(service)
}

// buildCRMProvider wires a Provider over a faithful v3 cloudresourcemanager catalog
// (the four discovery descriptors, GET, real flatPaths). The permission catalog is
// empty and the dataset is empty, so resolution flows entirely through the pinned
// methodPermissionOverrides; granted is the role's allow-set the eval checks against.
func buildCRMProvider(t *testing.T, granted map[string]bool) *Provider {
	t.Helper()

	crmMethod := func(id, flatPath string) MethodDescriptor {
		// Only FlatPath drives classification (effectiveTemplate ignores Path when
		// FlatPath is non-empty); Path is left empty to make that explicit.
		return MethodDescriptor{ID: id, HTTPMethod: "GET", FlatPath: flatPath, ServicePath: "", Path: ""}
	}
	data := DiscoveryData{
		Services: map[string]ServiceDoc{
			"cloudresourcemanager": {
				RootURL:     "https://cloudresourcemanager.googleapis.com/",
				ServicePath: "",
				Methods: MethodIndex{
					"cloudresourcemanager.projects.list": crmMethod(
						"cloudresourcemanager.projects.list",
						"v3/projects",
					),
					"cloudresourcemanager.projects.search": crmMethod(
						"cloudresourcemanager.projects.search",
						"v3/projects:search",
					),
					"cloudresourcemanager.organizations.search": crmMethod(
						"cloudresourcemanager.organizations.search",
						"v3/organizations:search",
					),
					"cloudresourcemanager.folders.search": crmMethod(
						"cloudresourcemanager.folders.search",
						"v3/folders:search",
					),
				},
			},
		},
	}
	cat := newCatalog(func(context.Context) (DiscoveryData, error) { return data, nil })
	perms := NewPermissionResolver(map[string]bool{}, defaultPrefixMap(), emptyDataset{})
	return NewProvider(cat, perms, newRoleEvaluator(granted), "roles/viewer")
}

// TestProviderAuthorizeActionCRMProjectsListV1Allowed pins the multi-version
// merge regression end to end: when the catalog merges cloudresourcemanager v1
// and v3 (both define cloudresourcemanager.projects.list, at v1/projects vs
// v3/projects), BOTH the GET /v1/projects and GET /v3/projects enumeration calls
// classify and authorize under a role granting the union {projects.get,
// projects.list} (roles/viewer grants both). Before the fix the id-keyed merge
// kept only v3, so GET /v1/projects — the call a read-only audit naturally reaches
// for first — failed closed as ErrClassifierUnknownOp before the permission
// override was ever consulted.
func TestProviderAuthorizeActionCRMProjectsListV1Allowed(t *testing.T) {
	t.Parallel()

	crmDoc := func(flatPath string) restDoc {
		return restDoc{
			RootURL: "https://cloudresourcemanager.googleapis.com/",
			Methods: map[string]methodDoc{
				"projects.list": {ID: "cloudresourcemanager.projects.list", HTTPMethod: "GET", FlatPath: flatPath},
			},
		}
	}
	data, err := assembleCatalog([]fetchedDoc{
		{name: "cloudresourcemanager", doc: crmDoc("v1/projects"), ok: true},
		{name: "cloudresourcemanager", doc: crmDoc("v3/projects"), ok: true},
	})
	if err != nil {
		t.Fatalf("assembleCatalog: %v", err)
	}
	cat := newCatalog(func(context.Context) (DiscoveryData, error) { return data, nil })
	perms := NewPermissionResolver(map[string]bool{}, defaultPrefixMap(), emptyDataset{})
	eval := newRoleEvaluator(map[string]bool{
		"resourcemanager.projects.get":  true,
		"resourcemanager.projects.list": true,
	})
	p := NewProvider(cat, perms, eval, "roles/viewer")

	for _, path := range []string{
		"https://cloudresourcemanager.googleapis.com/v1/projects",
		"https://cloudresourcemanager.googleapis.com/v3/projects",
	} {
		if aerr := p.AuthorizeAction(
			context.Background(),
			providerView(t, "GET", path),
			gcpArgs(t, "cloudresourcemanager"),
		); aerr != nil {
			t.Errorf("AuthorizeAction(%s) under a granting role should be authorized, got %v", path, aerr)
		}
	}
}

// GET /v3/projects under a role granting the projects.list union is authorized.
// This also pins classification of GET /v3/projects -> cloudresourcemanager.projects.list
// (the regression repro): a merge-order regression would surface here as ErrClassifierUnknownOp.
func TestProviderAuthorizeActionCRMProjectsListAllowed(t *testing.T) {
	t.Parallel()

	p := buildCRMProvider(t, map[string]bool{
		"resourcemanager.projects.get":  true,
		"resourcemanager.projects.list": true,
	})
	if err := p.AuthorizeAction(
		context.Background(),
		providerView(t, "GET", "https://cloudresourcemanager.googleapis.com/v3/projects"),
		gcpArgs(t, "cloudresourcemanager"),
	); err != nil {
		t.Fatalf("projects.list under a granting role should be authorized, got %v", err)
	}
}

// TestProviderAuthorizeActionCRMProjectsListRequiresGet pins the version-collision
// security fix. v1 GET /v1/projects is an UNFILTERED list that Google authorizes by
// resourcemanager.projects.get (it "Lists Projects that the caller has the
// resourcemanager.projects.get permission on"), while v3's parent-scoped list needs
// resourcemanager.projects.list. Both share the Discovery id
// cloudresourcemanager.projects.list, so the override requires the UNION — a ceiling
// role granting only .list (but not .get) must NOT authorize project enumeration,
// or it would expose .get-level data the operator's ceiling never granted.
func TestProviderAuthorizeActionCRMProjectsListRequiresGet(t *testing.T) {
	t.Parallel()

	p := buildCRMProvider(t, map[string]bool{"resourcemanager.projects.list": true}) // .list but NOT .get.
	err := p.AuthorizeAction(
		context.Background(),
		providerView(t, "GET", "https://cloudresourcemanager.googleapis.com/v3/projects"),
		gcpArgs(t, "cloudresourcemanager"),
	)
	if !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("projects.list with .list but not .get must be ErrPermissionDenied, got %v", err)
	}
}

// GET /v3/projects under a role that does NOT grant the permission is denied
// (ErrPermissionDenied), not ErrPermissionUnresolved — resolution now succeeds.
func TestProviderAuthorizeActionCRMProjectsListDenied(t *testing.T) {
	t.Parallel()

	p := buildCRMProvider(t, map[string]bool{})
	err := p.AuthorizeAction(
		context.Background(),
		providerView(t, "GET", "https://cloudresourcemanager.googleapis.com/v3/projects"),
		gcpArgs(t, "cloudresourcemanager"),
	)
	if !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("projects.list under an empty role should be ErrPermissionDenied, got %v", err)
	}
}

// GET /v3/projects:search under a role granting resourcemanager.projects.get is authorized.
func TestProviderAuthorizeActionCRMProjectsSearchAllowed(t *testing.T) {
	t.Parallel()

	p := buildCRMProvider(t, map[string]bool{"resourcemanager.projects.get": true})
	if err := p.AuthorizeAction(
		context.Background(),
		providerView(t, "GET", "https://cloudresourcemanager.googleapis.com/v3/projects:search"),
		gcpArgs(t, "cloudresourcemanager"),
	); err != nil {
		t.Fatalf("projects.search under a granting role should be authorized, got %v", err)
	}
}

// GET /v3/organizations:search and /v3/folders:search under a viewer-like role
// (grants projects.* but not org/folder .get) resolve correctly and deny with the
// precise ErrPermissionDenied — replacing today's confusing ErrPermissionUnresolved.
func TestProviderAuthorizeActionCRMHierarchySearchDenied(t *testing.T) {
	t.Parallel()

	viewerLike := map[string]bool{"resourcemanager.projects.list": true, "resourcemanager.projects.get": true}
	p := buildCRMProvider(t, viewerLike)

	for _, path := range []string{
		"https://cloudresourcemanager.googleapis.com/v3/organizations:search",
		"https://cloudresourcemanager.googleapis.com/v3/folders:search",
	} {
		err := p.AuthorizeAction(
			context.Background(),
			providerView(t, "GET", path),
			gcpArgs(t, "cloudresourcemanager"),
		)
		if !errors.Is(err, ErrPermissionDenied) {
			t.Fatalf("%s under viewer-like role should be ErrPermissionDenied, got %v", path, err)
		}
	}
}

// buildContainerProvider wires a Provider over a REPRESENTATIVE SUBSET of the Container
// catalog (flatPaths copied verbatim from the live Discovery documents, but only the
// methods these tests exercise), assembled from BOTH published Discovery versions, which
// is what production does — the directory is fetched unfiltered and mergeServiceDocs
// keeps each same-id/different-path sibling. The two versions carry the same method set
// here, differing only in the version prefix, which is the real shape for container: the
// permission does not vary by version, unlike cloudresourcemanager.projects.list. The
// permission catalog and the dataset are empty, so resolution flows entirely through the
// pinned methodPermissionOverrides; granted is the role's allow-set the eval checks
// against. Every pinned entry is asserted by TestPermissionResolverOverrides; this
// helper covers the classify-then-authorize path around them.
func buildContainerProvider(t *testing.T, granted map[string]bool) *Provider {
	t.Helper()

	// flatPath templates copied from the live container Discovery documents.
	rel := map[string]string{
		"projects.locations.clusters.get":            "projects/{projectsId}/locations/{locationsId}/clusters/{clustersId}",
		"projects.locations.clusters.list":           "projects/{projectsId}/locations/{locationsId}/clusters",
		"projects.locations.clusters.nodePools.list": "projects/{projectsId}/locations/{locationsId}/clusters/{clustersId}/nodePools",
		"projects.zones.clusters.get":                "projects/{projectId}/zones/{zone}/clusters/{clusterId}",
		"projects.locations.operations.list":         "projects/{projectsId}/locations/{locationsId}/operations",
		"projects.locations.getServerConfig":         "projects/{projectsId}/locations/{locationsId}/serverConfig",
		// The legacy spelling really is lowercase-c "serverconfig"; a pin keyed on the
		// locations casing would leave this route denied.
		"projects.zones.getServerconfig": "projects/{projectId}/zones/{zone}/serverconfig",
	}
	docFor := func(version string) restDoc {
		methods := map[string]methodDoc{}
		for name, path := range rel {
			methods[name] = methodDoc{
				ID:         "container." + name,
				HTTPMethod: "GET",
				FlatPath:   version + "/" + path,
			}
		}

		return restDoc{RootURL: "https://container.googleapis.com/", Methods: methods}
	}
	data, err := assembleCatalog([]fetchedDoc{
		{name: "container", doc: docFor("v1"), ok: true},
		{name: "container", doc: docFor("v1beta1"), ok: true},
	})
	if err != nil {
		t.Fatalf("assembleCatalog: %v", err)
	}
	cat := newCatalog(func(context.Context) (DiscoveryData, error) { return data, nil })
	perms := NewPermissionResolver(map[string]bool{}, defaultPrefixMap(), emptyDataset{})

	return NewProvider(cat, perms, newRoleEvaluator(granted), "roles/viewer")
}

// containerViewerGrants is the container subset of roles/viewer, the default ceiling.
func containerViewerGrants() map[string]bool {
	return map[string]bool{
		"container.clusters.get":    true,
		"container.clusters.list":   true,
		"container.operations.get":  true,
		"container.operations.list": true,
	}
}

// TestProviderAuthorizeActionContainerReadsAllowed is the issue #233 regression, end to
// end: every Container control-plane read the gke connector's documented workflow needs
// ("first resolve the cluster endpoint via the GCP Container API") must authorize under
// the default roles/viewer ceiling. Before the pins, derivation built the non-existent
// container.projects.locations.clusters.get, the high-confidence dataset had no entry,
// and every one of these failed closed with ErrPermissionUnresolved.
func TestProviderAuthorizeActionContainerReadsAllowed(t *testing.T) {
	t.Parallel()

	p := buildContainerProvider(t, containerViewerGrants())

	for _, path := range []string{
		// The endpoint-discovery call from the issue, on both published versions.
		"https://container.googleapis.com/v1/projects/p/locations/us-central1-a/clusters/c",
		"https://container.googleapis.com/v1beta1/projects/p/locations/us-central1-a/clusters/c",
		"https://container.googleapis.com/v1/projects/p/locations/us-central1-a/clusters",
		// Node-pool reads authorize on the PARENT cluster's container.clusters.get.
		"https://container.googleapis.com/v1/projects/p/locations/us-central1-a/clusters/c/nodePools",
		"https://container.googleapis.com/v1/projects/p/locations/us-central1-a/operations",
		// The legacy zones route is a separate Discovery id and is pinned separately.
		"https://container.googleapis.com/v1/projects/p/zones/us-central1-a/clusters/c",
		// CUSTOM method verbs: isReadMethod is false for getServerConfig, so these
		// paths authorize only because the override short-circuits the read/write
		// split — and the legacy route's lowercase "serverconfig" is its own id.
		"https://container.googleapis.com/v1/projects/p/locations/us-central1-a/serverConfig",
		"https://container.googleapis.com/v1/projects/p/zones/us-central1-a/serverconfig",
	} {
		if err := p.AuthorizeAction(
			context.Background(),
			providerView(t, "GET", path),
			gcpArgs(t, "container"),
		); err != nil {
			t.Errorf("AuthorizeAction(%s) under roles/viewer grants should be authorized, got %v", path, err)
		}
	}
}

// TestProviderAuthorizeActionContainerNodePoolsNeedsClusterGet pins the non-obvious half
// of the mapping: a node-pool read requires container.clusters.get on the parent cluster
// (there is no container.nodePools.* permission at all), so a role granting only
// container.clusters.list must NOT authorize it.
func TestProviderAuthorizeActionContainerNodePoolsNeedsClusterGet(t *testing.T) {
	t.Parallel()

	p := buildContainerProvider(t, map[string]bool{"container.clusters.list": true}) // .list but NOT .get.
	err := p.AuthorizeAction(
		context.Background(),
		providerView(
			t,
			"GET",
			"https://container.googleapis.com/v1/projects/p/locations/us-central1-a/clusters/c/nodePools",
		),
		gcpArgs(t, "container"),
	)
	if !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("nodePools.list with .list but not .get must be ErrPermissionDenied, got %v", err)
	}
}

// TestProviderAuthorizeActionContainerMappingsAreDistinct stops a get/list mix-up from
// hiding behind a roles/viewer-shaped grant, which holds every container read permission
// at once. Each case grants exactly ONE permission and asserts a method that needs a
// DIFFERENT one is denied, so swapping any of these pinned values fails here.
func TestProviderAuthorizeActionContainerMappingsAreDistinct(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		granted string
		url     string
	}{
		{
			"clusters.list needs .list, not .get",
			"container.clusters.get",
			"https://container.googleapis.com/v1/projects/p/locations/us-central1-a/clusters",
		},
		{
			"clusters.get needs .get, not .list",
			"container.clusters.list",
			"https://container.googleapis.com/v1/projects/p/locations/us-central1-a/clusters/c",
		},
		{
			"operations.list needs operations.list, not clusters.list",
			"container.clusters.list",
			"https://container.googleapis.com/v1/projects/p/locations/us-central1-a/operations",
		},
		{
			// Server config is the one container read whose permission is .list while
			// its sibling cluster-scoped reads use .get.
			"getServerConfig needs clusters.list, not clusters.get",
			"container.clusters.get",
			"https://container.googleapis.com/v1/projects/p/locations/us-central1-a/serverConfig",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := buildContainerProvider(t, map[string]bool{tc.granted: true})
			err := p.AuthorizeAction(context.Background(), providerView(t, "GET", tc.url), gcpArgs(t, "container"))
			if !errors.Is(err, ErrPermissionDenied) {
				t.Fatalf("%s: want ErrPermissionDenied, got %v", tc.name, err)
			}
		})
	}
}

// A container read under a role that grants nothing is denied with the precise
// ErrPermissionDenied — resolution now succeeds, so the operator sees a ceiling decision
// rather than the ErrPermissionUnresolved that issue #233 reported.
func TestProviderAuthorizeActionContainerReadDenied(t *testing.T) {
	t.Parallel()

	p := buildContainerProvider(t, map[string]bool{})
	err := p.AuthorizeAction(
		context.Background(),
		providerView(t, "GET", "https://container.googleapis.com/v1/projects/p/locations/us-central1-a/clusters/c"),
		gcpArgs(t, "container"),
	)
	if !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("clusters.get under an empty role should be ErrPermissionDenied, got %v", err)
	}
}

// TestResolveService_TrailingDotReportsIsWWW proves resolveService itself reports
// isWWW from the same parse that resolves the service, so a trailing dot (which
// ParseHost trims) does not change which branch it took. This pins resolveService
// in isolation; TestProviderAuthorizeActionWWWClaimMismatchWithTrailingDot pins the
// property that actually matters, which is that AuthorizeAction cannot skip the
// gcp_auth.service claim check on a dotted host.
func TestResolveService_TrailingDotReportsIsWWW(t *testing.T) {
	t.Parallel()

	// buildProvider's catalog resolves oauth2 from its servicePath "oauth2/v2/",
	// so a path under it exercises ResolveWWWService without widening the helper.
	v := authreq.View{
		Method:      http.MethodGet,
		Hostname:    "www.googleapis.com.",
		Path:        "/oauth2/v2/tokeninfo",
		EscapedPath: "/oauth2/v2/tokeninfo",
		RawQuery:    "",
		Header:      http.Header{},
	}

	_, isWWW, err := buildProvider(t).resolveService(context.Background(), v)
	if err != nil {
		t.Fatalf("resolveService: %v", err)
	}

	if !isWWW {
		t.Fatal("resolveService reported isWWW=false for a dotted www.googleapis.com")
	}
}

// TestProviderAuthorizeActionWWWClaimMismatchWithTrailingDot is A14 (see
// TestProviderAuthorizeActionWWWClaimMismatch above) with a trailing dot on the
// host. ParseHost trims the dot, so the request still resolves as the
// www.googleapis.com compound, and the gcp_auth.service claim of "storage" still
// does not match the path-resolved "oauth2": AuthorizeAction must deny with
// ErrHostClaimMismatch. Before this fix, isWWW was computed by comparing the raw
// hostname against the literal "www.googleapis.com", which a dotted host never
// equals, so the claim check was silently skipped and this request was allowed.
func TestProviderAuthorizeActionWWWClaimMismatchWithTrailingDot(t *testing.T) {
	t.Parallel()

	p := buildProvider(t)

	err := p.AuthorizeAction(
		context.Background(),
		providerView(t, "GET", "https://www.googleapis.com./oauth2/v2/tokeninfo"),
		gcpArgs(t, "storage"),
	)
	if !errors.Is(err, ErrHostClaimMismatch) {
		t.Fatalf("dotted-host www claim mismatch should return ErrHostClaimMismatch, got %v", err)
	}
}

// TestProviderAuthorizeAction_MarksOnlyAZeroSurvivorMiss pins that only a request the classifier matched to no
// method carries the unmatched marker, with the resolved service, and that every other denial and the allowed
// read keep their outcome.
func TestProviderAuthorizeAction_MarksOnlyAZeroSurvivorMiss(t *testing.T) {
	t.Parallel()

	p := buildProvider(t)
	ambiguousData := DiscoveryData{Services: map[string]ServiceDoc{"compute": {
		RootURL: "https://compute.googleapis.com/", ServicePath: "compute/v1/",
		Methods: MethodIndex{
			"compute.a.get": {ID: "compute.a.get", HTTPMethod: "GET", ServicePath: "compute/v1/", FlatPath: "x/{a}"},
			"compute.b.get": {ID: "compute.b.get", HTTPMethod: "GET", ServicePath: "compute/v1/", FlatPath: "x/{b}"},
		},
	}}}
	ambiguous := NewProvider(newCatalog(func(context.Context) (DiscoveryData, error) { return ambiguousData, nil }),
		NewPermissionResolver(map[string]bool{}, defaultPrefixMap(), emptyDataset{}), newRoleEvaluator(nil), "r")
	denyAll := NewProvider(p.catalog, p.perms, newRoleEvaluator(map[string]bool{}), "roles/none")
	unavailable := NewProvider(&methodIndexErrCatalog{inner: p.catalog.(*catalog)}, p.perms, p.eval, "roles/viewer")

	const base = "https://compute.googleapis.com/compute/v1/projects/p/zones/z/"
	for _, tc := range []struct {
		name       string
		p          *Provider
		method     string
		url        string
		sentinel   error
		marked     bool
		operations []string
	}{
		{"no method matches", p, "GET", base + "instancez", ErrClassifierUnknownOp, true, nil},
		{
			"ambiguous", ambiguous, "GET", "https://compute.googleapis.com/compute/v1/x/1", ErrClassifierUnknownOp, false,
			[]string{"compute.a.get", "compute.b.get"},
		},
		{
			"unresolved permission", p, "DELETE", base + "instances/i", ErrPermissionUnresolved, false,
			[]string{"compute.instances.delete"},
		},
		{
			"permission denied", denyAll, "GET", base + "instances", ErrPermissionDenied, false,
			[]string{"compute.instances.list"},
		},
		{"catalog unavailable", unavailable, "GET", base + "instances", ErrCatalogUnavailable, false, nil},
		{"unknown host", p, "GET", "https://madeupservice.googleapis.com/x", ErrHostPattern, false, nil},
		{"www path with no service", p, "GET", "https://www.googleapis.com/nope/v1/x", ErrHostPattern, false, nil},
	} {
		svc := "compute"
		if tc.name == "unknown host" {
			svc = "madeupservice"
		}
		ctx := authtest.ExpectOperations(t, tc.operations...)
		err := tc.p.AuthorizeAction(ctx, providerView(t, tc.method, tc.url), gcpArgs(t, svc))
		var um *authreq.UnmatchedRequestError
		marked := errors.As(err, &um)
		if !errors.Is(err, tc.sentinel) || marked != tc.marked || (marked && um.Service != "compute") {
			t.Errorf("%s: err = %v, marked %v, want %v and marked %v with service compute", tc.name, err, marked,
				tc.sentinel, tc.marked)
		}
	}
	if err := p.AuthorizeAction(context.Background(), providerView(t, "GET", base+"instances"),
		gcpArgs(t, "compute")); err != nil {
		t.Errorf("the allowed read is now denied: %v", err)
	}
}

// subResourceProvider builds a Provider over Cloud Storage and a non-Storage
// service that each carry a read and a sibling with one more literal segment,
// granting only the two reads.
func subResourceProvider() *Provider {
	example := MethodIndex{
		"example.things.get": {
			ID: "example.things.get", HTTPMethod: "GET", FlatPath: "v1/things/{thingsId}",
		},
		"example.things.acl": {
			ID: "example.things.acl", HTTPMethod: "GET", FlatPath: "v1/things/{thingsId}/acl",
		},
	}
	data := DiscoveryData{
		Services: map[string]ServiceDoc{
			"storage": {
				RootURL: "https://storage.googleapis.com/", ServicePath: "storage/v1/", Methods: objectACLIndex(),
			},
			"example": {RootURL: "https://example.googleapis.com/", Methods: example},
		},
	}
	cat := newCatalog(func(context.Context) (DiscoveryData, error) { return data, nil })

	permCat := map[string]bool{
		"storage.objects.get": true,
		"example.things.get":  true,
		"example.things.acl":  true,
	}
	perms := NewPermissionResolver(permCat, defaultPrefixMap(), emptyDataset{})
	eval := newRoleEvaluator(map[string]bool{"storage.objects.get": true, "example.things.get": true})

	return NewProvider(cat, perms, eval, "roles/viewer")
}

// TestProviderAuthorizeAction_StorageReadsThePathAsSent: an object named like a
// sub-resource (x/acl) is the object read Storage serves on both hosts that
// carry the JSON API, while a literal /acl still classifies as the ACL list and
// is denied. A non-Storage service keeps pooling both readings, so the same
// shape there stays ambiguous.
func TestProviderAuthorizeAction_StorageReadsThePathAsSent(t *testing.T) {
	t.Parallel()

	p := subResourceProvider()

	for _, raw := range []string{
		"https://storage.googleapis.com/storage/v1/b/bk/o/x%2Facl",
		"https://www.googleapis.com/storage/v1/b/bk/o/x%2Facl",
		"https://storage.googleapis.com./storage/v1/b/bk/o/x%2Facl",
		"https://www.googleapis.com./storage/v1/b/bk/o/x%2Facl",
		"https://storage.mtls.googleapis.com/storage/v1/b/bk/o/x%2Facl",
		"https://storage.us-central1.rep.googleapis.com/storage/v1/b/bk/o/x%2Facl",
		"https://us-central1-storage.googleapis.com/storage/v1/b/bk/o/x%2Facl",
	} {
		if err := p.AuthorizeAction(t.Context(), providerView(t, "GET", raw), gcpArgs(t, "storage")); err != nil {
			t.Errorf("AuthorizeAction(%s) = %v, want allowed", raw, err)
		}
	}

	err := p.AuthorizeAction(t.Context(),
		providerView(t, "GET", "https://storage.googleapis.com/storage/v1/b/bk/o/x/acl"), gcpArgs(t, "storage"))
	if !errors.Is(err, ErrPermissionUnresolved) || !strings.Contains(err.Error(), "storage.objectAccessControls.list") {
		t.Errorf("literal acl err = %v, want it classified as storage.objectAccessControls.list and denied", err)
	}

	err = p.AuthorizeAction(t.Context(),
		providerView(t, "GET", "https://example.googleapis.com/v1/things/x%2Facl"), gcpArgs(t, "example"))
	if !errors.Is(err, ErrClassifierUnknownOp) || !strings.Contains(err.Error(), "2 methods match") {
		t.Errorf("non-storage err = %v, want the 2-method ambiguity", err)
	}
}

// TestProviderAuthorizeAction_DeniesStorageBucketHost: a bucket host serves the
// XML API, which reads the whole path as an object key, so a JSON API template
// there names a method the server never runs. The role grants
// storage.objects.get and the path matches storage.objects.get, yet the request
// is denied, with or without a trailing dot. Paths that classify to an ungranted
// method or to none still get ErrStorageXMLHost, which pins the deny ahead of
// classification.
func TestProviderAuthorizeAction_DeniesStorageBucketHost(t *testing.T) {
	t.Parallel()

	p := subResourceProvider()

	jsonHost := providerView(t, "GET", "https://storage.googleapis.com/storage/v1/b/bk/o/x")
	if err := p.AuthorizeAction(t.Context(), jsonHost, gcpArgs(t, "storage")); err != nil {
		t.Fatalf("JSON host object read = %v, want allowed", err)
	}

	for _, raw := range []string{
		"https://bk.storage.googleapis.com/storage/v1/b/bk/o/x",
		"https://bk.storage.googleapis.com./storage/v1/b/bk/o/x",
		"https://a.b.storage.googleapis.com/storage/v1/b/bk/o/x",
		"https://bk.storage.googleapis.com/storage/v1/b/bk/o/x%2Facl",
		"https://bk.storage.googleapis.com/storage/v1/b/bk/o/x/acl", // classifies to a method the role lacks.
		"https://bk.storage.googleapis.com/no/such/template",
	} {
		err := p.AuthorizeAction(t.Context(), providerView(t, "GET", raw), gcpArgs(t, "storage"))
		if !errors.Is(err, ErrStorageXMLHost) {
			t.Errorf("AuthorizeAction(%s) = %v, want ErrStorageXMLHost", raw, err)
		}
	}
}
