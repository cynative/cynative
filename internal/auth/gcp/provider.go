package gcp

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/cynative/cynative/internal/auth/authreq"
)

// Provider is the composed pure Layer-2 provider that internal/auth/gcp.go
// delegates to via AuthorizeAction. Layer 1 (credential scoping) and the
// scoped token source live in the parent gcpProvider.
type Provider struct {
	catalog Catalog
	perms   PermissionResolver
	eval    *roleEvaluator
	role    string
}

// NewProvider constructs the composed provider with its collaborators.
func NewProvider(
	catalog Catalog,
	perms PermissionResolver,
	eval *roleEvaluator,
	role string,
) *Provider {
	return &Provider{
		catalog: catalog,
		perms:   perms,
		eval:    eval,
		role:    role,
	}
}

// gcpArgsShape decodes only the service field Layer 2 needs out of the gcp_auth
// block; the full wire shape is auth.GCPAuthArgs (re-declared because
// internal/auth/gcp cannot import internal/auth, since the parent imports this
// package).
type gcpArgsShape struct {
	Service string `json:"service"`
}

// AuthorizeAction runs the Layer 2 pipeline. The service is derived from the
// request HOST only (never the claim). Fails closed on any unresolved step.
// For www.googleapis.com, the service is resolved from the PATH (via
// resolveService) and then verified against the gcp_auth.service claim here —
// because Layer 3 (AuthorizesHost) cannot do that check without the path.
func (p *Provider) AuthorizeAction(ctx context.Context, v authreq.View, args authreq.ProviderArgs) error {
	gcpAuth, err := authreq.Parse[gcpArgsShape](args)
	if err != nil {
		return fmt.Errorf("gcp_hardening: %w", err)
	}

	if gcpAuth == nil || gcpAuth.Service == "" {
		return errors.New("gcp_hardening: gcp_auth.service is required")
	}

	service, isWWW, err := p.resolveService(ctx, v)
	if err != nil {
		return err
	}

	// For www.googleapis.com Layer 3 cannot verify the claim (no path). Layer 2
	// owns the check: the path-resolved service must match gcp_auth.service.
	// The claim is COMPARED against the resolved service, never used as a source.
	if isWWW {
		if !strings.EqualFold(service, gcpAuth.Service) {
			return fmt.Errorf("%w: www path resolves service %q but gcp_auth.service is %q",
				ErrHostClaimMismatch, service, gcpAuth.Service)
		}
	}

	// ParseHost accepted v.Hostname, which NewView lower-cased, so trimming the one trailing dot is all
	// normalizeHost would still change about it.
	if service == storageService && !isWWW && !isStorageJSONHost(strings.TrimSuffix(v.Hostname, ".")) {
		// Any other Storage host is a bucket host (<bucket>.storage.googleapis.com), which serves the XML API for
		// every path: GET /storage/v1/b/bk/o there reads the object named storage/v1/b/bk/o, so a JSON API template
		// names a method the server never runs.
		return fmt.Errorf("%w: %q", ErrStorageXMLHost, v.Hostname)
	}

	idx, err := p.catalog.MethodIndex(ctx, service)
	if err != nil {
		return err
	}

	readings := v.PathReadings
	if service == storageService {
		// Storage's JSON API routes the path as sent: GET .../o/x%2Facl reads the object x/acl on its own
		// endpoints and on www.googleapis.com, so the decoded reading names an operation it never runs.
		readings = v.WireReadings
	}

	matches := matchingMethods(idx, v, readings())
	for _, id := range matches {
		authreq.RecordOperation(ctx, id)
	}
	methodID, err := selectMethod(v, matches)
	if err != nil {
		// Classify has no service context; the hint needs it to find the service's methods.
		if um, ok := errors.AsType[*authreq.UnmatchedRequestError](err); ok {
			um.Service = service
		}
		return err
	}

	perms, src := p.perms.Resolve(ctx, methodID)
	if src == SourceNone {
		return fmt.Errorf("%w: method %q (no derived or dataset permission)", ErrPermissionUnresolved, methodID)
	}

	if !p.eval.AllowedAll(perms) {
		return fmt.Errorf("%w: %v not granted by role %s", ErrPermissionDenied, perms, p.role)
	}

	return nil
}

// resolveService derives the service from the request HOST only, handling the
// www.googleapis.com compound by resolving from the path. It also reports
// whether the host was that compound, because the caller's claim check keys on
// the same decision: computing it from the raw hostname instead let a trailing
// dot, which ParseHost normalizes away, skip the check entirely.
func (p *Provider) resolveService(ctx context.Context, v authreq.View) (string, bool, error) {
	parsed, err := ParseHost(v.Hostname)
	if err != nil {
		return "", false, err
	}

	if parsed.Service == wwwCompoundSentinel {
		svc, ok := p.catalog.ResolveWWWService(ctx, v.Path)
		if !ok {
			return "", true, fmt.Errorf("%w: %q (www path service not in catalog)", ErrHostPattern, v.Path)
		}

		return svc, true, nil
	}

	svc, err := p.catalog.ResolveService(ctx, parsed, v.Hostname)

	return svc, false, err
}
