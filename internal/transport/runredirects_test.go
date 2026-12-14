package transport_test

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/cynative/cynative/internal/transport"
)

const (
	runHandleHost     = "objects.githubusercontent.com"
	runHandleURL      = "https://" + runHandleHost + "/download"
	runHandleProvider = "github"
)

func TestRunHandles_Syntax(t *testing.T) {
	t.Parallel()
	ctx := transport.WithRunRedirects(t.Context())
	first := requireRunHandle(ctx, t, runHandleURL, runHandleProvider)
	pattern := regexp.MustCompile(`^cynative-location:[A-Z2-7]{16,}:1:objects\.githubusercontent\.com$`)
	if !pattern.MatchString(first) {
		t.Fatalf("first handle = %q, want a match for %s", first, pattern)
	}
	second := requireRunHandle(ctx, t, runHandleURL, runHandleProvider)
	const secondIndex = 2
	if got := runHandleIndex(t, second); got != secondIndex {
		t.Fatalf("second handle index = %d, want %d", got, secondIndex)
	}
}

func TestRunHandles_EvictOldest(t *testing.T) {
	t.Parallel()
	ctx := transport.WithRunRedirects(t.Context())
	const mintCount = 66
	var handles, urls [mintCount]string
	for i := range handles {
		urls[i] = fmt.Sprintf("%s?download=%d&file=a%%2Fb", runHandleURL, i+1)
		handles[i] = requireRunHandle(ctx, t, urls[i], runHandleProvider)
	}
	for _, index := range []int{1, 2} {
		if _, ok := transport.LookupRunHandle(ctx, handles[index-1], runHandleProvider); ok {
			t.Errorf("evicted handle %d resolved", index)
		}
	}
	for _, index := range []int{3, 4, 65, 66} {
		got, ok := transport.LookupRunHandle(ctx, handles[index-1], runHandleProvider)
		if !ok || got != urls[index-1] {
			t.Errorf("handle %d resolved to (%q, %t), want (%q, true)", index, got, ok, urls[index-1])
		}
	}
	next := requireRunHandle(ctx, t, runHandleURL, runHandleProvider)
	if got := runHandleIndex(t, next); got != mintCount+1 {
		t.Fatalf("next handle index = %d, want %d", got, mintCount+1)
	}
}

func TestRunHandles_ProviderBinding(t *testing.T) {
	t.Parallel()
	ctx := transport.WithRunRedirects(t.Context())
	for _, providers := range [][2]string{{"GitHub", "github"}, {"github", "GITHUB"}} {
		handle := requireRunHandle(ctx, t, runHandleURL, providers[0])
		if got, ok := transport.LookupRunHandle(ctx, handle, providers[1]); !ok || got != runHandleURL {
			t.Errorf("handle minted for %q resolved for %q to (%q, %t)", providers[0], providers[1], got, ok)
		}
		if _, ok := transport.LookupRunHandle(ctx, handle, "gitlab"); ok {
			t.Errorf("handle minted for %q resolved for gitlab", providers[0])
		}
	}
}

func TestRunHandles_SizeLimit(t *testing.T) {
	t.Parallel()
	ctx := transport.WithRunRedirects(t.Context())
	const maxURLBytes = 4096
	const padding = "é"
	atLimit := runHandleURL + strings.Repeat(padding, (maxURLBytes-len(runHandleURL))/len(padding))
	if len(atLimit) != maxURLBytes {
		t.Fatalf("URL fixture is %d bytes, want %d", len(atLimit), maxURLBytes)
	}
	requireRunHandle(ctx, t, atLimit, runHandleProvider)
	if _, ok := transport.MintRunHandle(ctx, runHandleHost, atLimit+"x", runHandleProvider); ok {
		t.Fatalf("minted a URL of %d bytes", maxURLBytes+1)
	}
}

func TestRunHandles_ScopesAreIsolated(t *testing.T) {
	t.Parallel()
	scopeA := transport.WithRunRedirects(t.Context())
	scopeB := transport.WithRunRedirects(t.Context())
	handleA := requireRunHandle(scopeA, t, runHandleURL, runHandleProvider)
	const urlB = runHandleURL + "?scope=b"
	handleB := requireRunHandle(scopeB, t, urlB, runHandleProvider)
	if indexA, indexB := runHandleIndex(t, handleA), runHandleIndex(t, handleB); indexA != 1 || indexB != 1 {
		t.Fatalf("first indexes in scopes A and B = %d and %d, want 1 and 1", indexA, indexB)
	}
	if handleA == handleB {
		t.Fatalf("both scopes minted %q", handleA)
	}
	if _, ok := transport.LookupRunHandle(scopeB, handleA, runHandleProvider); ok {
		t.Error("scope B resolved a handle from scope A")
	}
	if got, ok := transport.LookupRunHandle(scopeB, handleB, runHandleProvider); !ok || got != urlB {
		t.Fatalf("scope B resolved its handle to (%q, %t), want (%q, true)", got, ok, urlB)
	}
}

func TestRunHandles_ConcurrentMints(t *testing.T) {
	t.Parallel()
	ctx := transport.WithRunRedirects(t.Context())
	const mintCount, liveCount = 200, 64
	var handles [mintCount]string
	var workers sync.WaitGroup
	start := make(chan struct{})
	for i := range handles {
		workers.Go(func() {
			<-start
			handle, ok := transport.MintRunHandle(ctx, runHandleHost, runHandleURL, runHandleProvider)
			if !ok {
				t.Errorf("mint %d failed", i)
			}
			handles[i] = handle
		})
	}
	close(start)
	workers.Wait()

	seen := make(map[int]bool, mintCount)
	resolved := 0
	for _, handle := range handles {
		index := runHandleIndex(t, handle)
		if index < 1 || index > mintCount || seen[index] {
			t.Fatalf("duplicate or out-of-range handle index %d", index)
		}
		seen[index] = true
		_, ok := transport.LookupRunHandle(ctx, handle, runHandleProvider)
		if ok {
			resolved++
		}
		if want := index > mintCount-liveCount; ok != want {
			t.Errorf("handle %d resolved = %t, want %t", index, ok, want)
		}
	}
	if resolved != liveCount {
		t.Fatalf("resolved %d handles, want %d", resolved, liveCount)
	}
}

func TestRunHandles_NoScope(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	if _, ok := transport.MintRunHandle(ctx, runHandleHost, runHandleURL, runHandleProvider); ok {
		t.Error("mint succeeded without a run scope")
	}
	const handle = "cynative-location:ABCDEFGHIJKLMNOPQRSTUVWXYZ:1:" + runHandleHost
	if _, ok := transport.LookupRunHandle(ctx, handle, runHandleProvider); ok {
		t.Error("lookup succeeded without a run scope")
	}
}

func requireRunHandle(ctx context.Context, t *testing.T, exactURL, provider string) string {
	t.Helper()
	handle, ok := transport.MintRunHandle(ctx, runHandleHost, exactURL, provider)
	if !ok {
		t.Fatalf("mint failed for %q with a %d-byte URL", provider, len(exactURL))
	}
	return handle
}

func runHandleIndex(t *testing.T, handle string) int {
	t.Helper()
	const fieldCount = 4
	parts := strings.SplitN(handle, ":", fieldCount)
	if len(parts) != fieldCount {
		t.Fatalf("handle %q has %d fields, want %d", handle, len(parts), fieldCount)
	}
	index, err := strconv.Atoi(parts[2])
	if err != nil {
		t.Fatalf("handle %q: %v", handle, err)
	}
	return index
}
