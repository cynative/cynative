package transport

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"slices"
	"strings"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/auth/authreq"
)

// maxProbeOperations bounds the operation names in one gap note.
const maxProbeOperations = 3

// probe follows one request to its outcome, so the reply can say what was not checked. It never affects the request.
type probe struct {
	connector  string // Display name. Empty for a connector outside the closed set.
	provider   string // Lower-cased auth_provider.
	target     string // Digest of the request.
	operations []string
	refusal    audit.GapReason // The gap to report if the request ends without a response.
}

// start identifies the request. Until dispatch, a failure means that the request was not sent.
// A request to a managed cluster that does not name the cluster has no target, so it leaves no gap.
func (p *probe) start(provider string, rawArgs json.RawMessage, v authreq.View) {
	p.provider = strings.ToLower(provider)
	cluster, ok := clusterOf(p.provider, rawArgs)
	if !ok {
		return
	}
	p.connector = auth.DisplayName(provider)
	p.target, p.refusal = targetKey(p.provider, cluster, v), audit.GapNotSent
}

// observe collects gate matches and passes them on to next, which can be nil.
func (p *probe) observe(next func(string), redact func(string) string) func(string) {
	return func(name string) {
		if audit.ValidOperation(name, redact) && !slices.Contains(p.operations, name) {
			p.operations = append(p.operations, name)
		}
		if next != nil {
			next(name)
		}
	}
}

// refused records why the request was not sent.
func (p *probe) refused(ctx context.Context, reason audit.Reason, err error) {
	markRequestError(ctx, reason, err)
	p.refusal = auth.RefusalGap(err)
}

// failed records a request that ended without a response.
func (p *probe) failed(ctx context.Context) { p.mark(ctx, p.refusal, "") }

// brokeOff records a response whose body could not be read.
func (p *probe) brokeOff(ctx context.Context, resp *http.Response) {
	reason, permission := auth.ReplyGap(p.provider, resp.StatusCode, resp.Header, "", true)
	p.mark(ctx, cmp.Or(reason, audit.GapNoReply), permission)
}

// answered records what a response proves. body and clipped describe it before formatting. Only an answer that arrived
// clears an earlier gap: a success or a confirmed absence. A 202 only promises one, and a withheld body did not reach
// the caller.
func (p *probe) answered(ctx context.Context, resp *http.Response, body string, clipped, withheld bool) {
	status := resp.StatusCode
	reason, permission := auth.ReplyGap(p.provider, status, resp.Header, body, clipped)
	p.mark(ctx, reason, permission)
	success := status >= http.StatusOK && status < http.StatusMultipleChoices && status != http.StatusAccepted
	if !withheld && (success || auth.ConfirmsAbsence(p.provider, status, resp.Header, body)) {
		audit.MarkCovered(ctx, p.target)
	}
}

func (p *probe) mark(ctx context.Context, reason audit.GapReason, permission string) {
	if reason == audit.GapNone || p.connector == "" {
		return
	}
	names := slices.Sorted(slices.Values(p.operations))
	audit.MarkGap(ctx, p.target, audit.Gap{
		Reason: reason, Connector: p.connector, Permission: permission,
		Operation: strings.Join(names[:min(len(names), maxProbeOperations)], " or "),
	})
}

// clusterOf returns the block that names a managed cluster, as the connector itself reads it, or nil for other
// connectors. It reports false if the block is missing or invalid.
func clusterOf(provider string, rawArgs json.RawMessage) (any, bool) {
	args := authreq.NewProviderArgs(rawArgs, provider)
	switch provider {
	case "aks":
		return parseCluster[auth.AKSAuthArgs](args)
	case "eks":
		return parseCluster[auth.EKSAuthArgs](args)
	case "gke":
		return parseCluster[auth.GKEAuthArgs](args)
	default:
		return nil, true
	}
}

func parseCluster[T any](args authreq.ProviderArgs) (any, bool) {
	block, err := authreq.Parse[T](args)

	return block, err == nil && block != nil
}

// targetKey digests everything that can select an operation or a target. AWS puts both in the body and in headers, so
// only headers that describe the client or the format are left out. Private endpoints of two managed clusters can share
// an address, so the block that names the cluster counts too. A retry that differs elsewhere, such as in its query,
// counts as another target, because a wrong match would clear a gap that is still open.
func targetKey(provider string, cluster any, v authreq.View) string {
	header := v.Header.Clone()
	for _, name := range []string{"Accept", "Content-Type", "User-Agent"} {
		header.Del(name)
	}
	port := v.Port
	if port == "" {
		port = "443"
	}
	// Plain strings, slices and structs of strings always marshal, and map keys are sorted.
	raw, _ := json.Marshal([]any{
		provider, cluster,
		v.Method, v.Hostname, port, v.EscapedPath, v.RawQuery, header, v.Body,
	})
	sum := sha256.Sum256(raw)

	return string(sum[:])
}
