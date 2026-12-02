package auth

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/cloud"
	"github.com/aws/aws-sdk-go-v2/aws"
	"golang.org/x/oauth2"

	"github.com/cynative/cynative/internal/auth/authreq"
	k8sauthz "github.com/cynative/cynative/internal/auth/k8s"
	"github.com/cynative/cynative/internal/workgate"
)

const (
	originalClusterHost    = "original.example"
	replacementClusterHost = "replacement.example"
)

type managedEvictionProvider interface {
	Provider
	ActionAuthorizer
}

type evictionPolicyRead func(string) *k8sauthz.ViewPolicy

func TestManagedClusterEvictionInvalidatesPolicy(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name     string
		provider func(*Egress, func() string, evictionPolicyRead) managedEvictionProvider
	}{
		{eksProviderName, newEvictionEKS},
		{gkeProviderName, newEvictionGKE},
		{aksProviderName, newEvictionAKS},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			host := originalClusterHost
			var reads []string
			egress := NoProxy().WithWorkGate(workgate.New(t.Context(), workgate.Config{}))
			p := tc.provider(egress, func() string { return host }, func(endpoint string) *k8sauthz.ViewPolicy {
				reads = append(reads, endpoint)
				if endpoint == originalClusterHost {
					return viewPolicyAllowingPods()
				}
				return k8sauthz.BuildViewPolicy(nil)
			})
			args := managedEvictionArgs(t, p.Name(), "original")
			requireManagedHost(t, p, host, args)
			oldRequest := actionView(t, http.MethodGet, "https://"+host+"/api/v1/pods")
			if err := p.AuthorizeAction(t.Context(), oldRequest, args); err != nil {
				t.Fatalf("original policy must allow listing pods: %v", err)
			}

			evictManagedCluster(t, p)
			host = replacementClusterHost
			requireManagedHost(t, p, host, args)
			newRequest := actionView(t, http.MethodGet, "https://"+host+"/api/v1/pods")
			for range 2 {
				if err := p.AuthorizeAction(t.Context(), newRequest, args); !errors.Is(err, k8sauthz.ErrForbidden) {
					t.Errorf("replacement policy must forbid listing pods, got %v", err)
				}
			}
			want := []string{originalClusterHost, replacementClusterHost}
			if !slices.Equal(reads, want) {
				t.Errorf("ClusterRole fetch endpoints = %v, want %v", reads, want)
			}
		})
	}
}

func TestManagedClusterEvictionRetiresPolicyFlight(t *testing.T) {
	t.Parallel()

	gate := workgate.New(t.Context(), workgate.Config{})
	started := make(chan struct{})
	blocked := make(chan struct{})
	release := sync.OnceFunc(func() { close(blocked) })
	defer release()

	host := originalClusterHost
	p := newEvictionEKS(
		NoProxy().WithWorkGate(gate),
		func() string { return host },
		func(endpoint string) *k8sauthz.ViewPolicy {
			if endpoint == originalClusterHost {
				close(started)
				<-blocked
				return viewPolicyAllowingPods()
			}
			return k8sauthz.BuildViewPolicy(nil)
		},
	)
	args := managedEvictionArgs(t, p.Name(), "original")
	requireManagedHost(t, p, host, args)
	oldRequest := actionView(t, http.MethodGet, "https://"+host+"/api/v1/pods")
	first := make(chan error, 1)
	go func() { first <- p.AuthorizeAction(t.Context(), oldRequest, args) }()
	<-started

	evictManagedCluster(t, p)
	host = replacementClusterHost
	requireManagedHost(t, p, host, args)
	release()
	if err := <-first; err == nil {
		t.Error("the evicted policy flight authorized the request")
	}
	if err := gate.Wait(t.Context()); err != nil {
		t.Fatalf("draining policy flight: %v", err)
	}
	newRequest := actionView(t, http.MethodGet, "https://"+host+"/api/v1/pods")
	if err := p.AuthorizeAction(t.Context(), newRequest, args); !errors.Is(err, k8sauthz.ErrForbidden) {
		t.Errorf("the evicted policy flight must not repopulate the cache, got %v", err)
	}
}

func evictManagedCluster(t *testing.T, p managedEvictionProvider) {
	t.Helper()

	for i := range mcpBootstrapCapacity {
		args := managedEvictionArgs(t, p.Name(), fmt.Sprintf("other-%d", i))
		requireManagedHost(t, p, originalClusterHost, args)
	}
}

func requireManagedHost(t *testing.T, p managedEvictionProvider, host string, args authreq.ProviderArgs) {
	t.Helper()

	if ok, err := p.AuthorizesHost(t.Context(), host, args); err != nil || !ok {
		t.Fatalf("AuthorizesHost(%q) = %t, %v", host, ok, err)
	}
}

func managedEvictionArgs(t *testing.T, provider, cluster string) authreq.ProviderArgs {
	t.Helper()

	return marshalArgs(t, provider, map[string]any{
		provider + "_auth": map[string]string{
			"cluster_name": cluster, "project": "my-project", "location": "us-central1",
			"resource_group": "my-group", "subscription_id": testSubscription,
		},
	})
}

func newEvictionEKS(egress *Egress, host func() string, read evictionPolicyRead) managedEvictionProvider {
	p := newEKSProvider(aws.Config{Region: "us-east-1"}, egress)
	p.describeCluster = func(context.Context, aws.Config, string) (clusterTLS, error) {
		return clusterTLS{host: host()}, nil
	}
	p.fetchView = evictionPolicyFetcher(p.resolveHost, read)
	return p
}

func newEvictionGKE(egress *Egress, host func() string, read evictionPolicyRead) managedEvictionProvider {
	p := newGKEProvider(mockTokenSource(&oauth2.Token{}, nil), egress)
	p.getCluster = func(context.Context, oauth2.TokenSource, string, string, string) (clusterTLS, error) {
		return clusterTLS{host: host()}, nil
	}
	p.fetchView = evictionPolicyFetcher(p.resolveHost, read)
	return p
}

func newEvictionAKS(egress *Egress, host func() string, read evictionPolicyRead) managedEvictionProvider {
	p := newAKSProvider(staticAzureCredential{}, cloud.Configuration{}, egress)
	p.newClient = aksClientFor(
		"https://management.azure.com",
		specClient(func(req *http.Request) (*http.Response, error) {
			const kubeconfigHost = "my-cluster-dns.hcp.eastus.azmk8s.io"
			data := strings.ReplaceAll(fakeKubeconfigToken(), kubeconfigHost, host())
			transport := &captureRT{
				status: http.StatusOK,
				body: fmt.Sprintf(
					`{"kubeconfigs":[{"value":"%s"}]}`,
					base64.StdEncoding.EncodeToString([]byte(data)),
				),
			}
			return transport.RoundTrip(req)
		}),
	)
	p.fetchView = evictionPolicyFetcher(p.resolveHost, read)
	return p
}

func evictionPolicyFetcher[A any](
	resolveHost func(context.Context, *A) (string, error), read evictionPolicyRead,
) func(context.Context, *A) (*k8sauthz.ViewPolicy, error) {
	return func(ctx context.Context, args *A) (*k8sauthz.ViewPolicy, error) {
		endpoint, err := resolveHost(ctx, args)
		if err != nil {
			return nil, err
		}
		return read(endpoint), nil
	}
}
