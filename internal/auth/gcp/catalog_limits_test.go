package gcp_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"runtime/pprof"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/oauth2"

	"github.com/cynative/cynative/internal/auth/authreq"
	"github.com/cynative/cynative/internal/auth/cloudauth"
	"github.com/cynative/cynative/internal/auth/gcp"
)

const (
	directoryURL  = "https://discovery.example/apis"
	computeDocURL = "https://discovery.example/compute"
	computeDoc    = `{"rootUrl":"https://compute.googleapis.com/","methods":{"list":` +
		`{"id":"compute.instances.list","httpMethod":"GET","flatPath":"projects/{project}/zones/{zone}/instances"}}}`
)

func TestGCPCatalog_OversizeFallback(t *testing.T) {
	t.Parallel()

	const directoryByteCap = 8 << 20
	const directoryItemCap = 2048
	valid := discoveryDirectory(computeDocURL)
	tests := []struct {
		name      string
		directory string
	}{
		{name: "bytes", directory: valid + strings.Repeat(" ", directoryByteCap+1-len(valid))},
		{name: "items", directory: discoveryDirectory(repeatDocURL(computeDocURL, directoryItemCap+1)...)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			testCatalogDirectoryOverflow(t, valid, tt.directory)
		})
	}
	t.Run("fan-out", testCatalogDocFanout)
	t.Run("oversized document", testCatalogDocumentOverflow)
}

func testCatalogDirectoryOverflow(t *testing.T, valid, oversized string) {
	t.Helper()

	var directoryReads, docSends atomic.Int32
	directory := valid
	now := time.Unix(0, 0)
	cfg := gcp.CatalogConfig{
		Dir:          t.TempDir(),
		TTL:          time.Hour,
		Clock:        func() time.Time { return now },
		DirectoryURL: directoryURL,
		HTTPClient: &http.Client{Transport: catalogRoundTripper(func(req *http.Request) (*http.Response, error) {
			if req.URL.String() == directoryURL {
				directoryReads.Add(1)
				return catalogResponse(directory), nil
			}
			docSends.Add(1)
			return catalogResponse(computeDoc), nil
		})},
	}
	if err := authorizeCatalogRead(t, cfg); err != nil {
		t.Fatalf("seed snapshot: %v", err)
	}

	now = now.Add(2 * cfg.TTL)
	directory = oversized
	docSends.Store(0)
	directoryReads.Store(0)
	staleErr := authorizeCatalogRead(t, cfg)
	staleReads := directoryReads.Load()

	cfg.Dir = t.TempDir()
	coldErr := authorizeCatalogRead(t, cfg)
	if !errors.Is(coldErr, gcp.ErrCatalogUnavailable) || staleErr != nil || staleReads != 1 || docSends.Load() != 0 {
		t.Fatalf("cold error = %v, stale error = %v, stale directory reads = %d, overflow doc sends = %d",
			coldErr, staleErr, staleReads, docSends.Load())
	}
}

func authorizeCatalogRead(t *testing.T, cfg gcp.CatalogConfig) error {
	t.Helper()

	grants := map[string]bool{"compute.instances.list": true}
	perms := gcp.NewPermissionResolver(grants, nil, nil)
	provider := gcp.NewProvider(gcp.NewCatalog(cfg), perms, gcp.NewTestRoleEvaluator(grants), "roles/viewer")
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet,
		"https://compute.googleapis.com/projects/p/zones/z/instances", nil)
	if err != nil {
		t.Fatal(err)
	}
	args := authreq.NewProviderArgs([]byte(`{"gcp_auth":{"service":"compute"}}`), "gcp")
	return provider.AuthorizeAction(t.Context(), authreq.NewView(req, ""), args)
}

func testCatalogDocFanout(t *testing.T) {
	t.Parallel()

	const wantPeak = 16
	const label = "catalog-fanout-test"
	dir := t.TempDir()
	directory := discoveryDirectory(repeatDocURL(computeDocURL, wantPeak+1)...)
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		var mu sync.Mutex
		var open, peak int
		changeOpen := func(delta int) {
			mu.Lock()
			defer mu.Unlock()
			open += delta
			peak = max(peak, open)
		}
		cfg := gcp.CatalogConfig{
			Dir:          dir,
			DirectoryURL: directoryURL,
			HTTPClient: &http.Client{Transport: catalogRoundTripper(func(req *http.Request) (*http.Response, error) {
				if req.URL.String() == directoryURL {
					return catalogResponse(directory), nil
				}
				response := catalogResponse(computeDoc)
				changeOpen(1)
				response.Body = &heldCatalogBody{ReadCloser: response.Body, release: release, changeOpen: changeOpen}
				return response, nil
			})},
		}
		done := make(chan error, 1)
		go func() {
			pprof.Do(t.Context(), pprof.Labels(label, t.Name()), func(ctx context.Context) {
				_, err := gcp.NewCatalog(cfg).MethodIndex(ctx, "compute")
				done <- err
			})
		}()
		synctest.Wait()
		held := open
		workers, profileErr := countCatalogWorkers(label, t.Name())
		close(release)
		err := <-done
		if profileErr != nil {
			t.Fatal(profileErr)
		}
		if workers != wantPeak {
			t.Errorf("fetchAllDocs workers at barrier = %d, want %d (open HTTP bodies = %d)", workers, wantPeak, held)
		}
		if err != nil || held != wantPeak || peak != wantPeak || open != 0 {
			t.Fatalf("held bodies = %d, peak = %d, remaining = %d, catalog error = %v, want %d at barrier and peak",
				held, peak, open, err, wantPeak)
		}
	})
}

func countCatalogWorkers(label, value string) (int, error) {
	var profile bytes.Buffer
	if err := pprof.Lookup("goroutine").WriteTo(&profile, 1); err != nil {
		return 0, err
	}

	// Debug level 1 groups identical stacks and labels under a leading count.
	// Include workers waiting for a slot and workers already reading a body.
	labelLine := "# labels: {" + strconv.Quote(label) + ":" + strconv.Quote(value) + "}\n"
	const workerFrame = "github.com/cynative/cynative/internal/auth/gcp.fetchAllDocs.func"
	_, stacks, _ := strings.Cut(profile.String(), "\n") // Drop the profile header.
	var workers int
	for entry := range strings.SplitSeq(stacks, "\n\n") {
		if !strings.Contains(entry, labelLine) || !strings.Contains(entry, workerFrame) {
			continue
		}
		count, _, _ := strings.Cut(entry, " ")
		n, err := strconv.Atoi(count)
		if err != nil {
			return 0, err
		}
		workers += n
	}
	return workers, nil
}

func TestGCPCatalog_DefaultDocumentByteLimit(t *testing.T) {
	t.Parallel()

	const limit = 16 << 20
	for _, tc := range []struct {
		name string
		size int
		err  error
	}{
		{name: "exact", size: limit},
		{name: "excess", size: limit + 1, err: gcp.ErrCatalogUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			cfg := gcp.CatalogConfig{
				Dir:          t.TempDir(),
				DirectoryURL: directoryURL,
				HTTPClient: &http.Client{
					Transport: catalogRoundTripper(func(req *http.Request) (*http.Response, error) {
						if req.URL.String() == directoryURL {
							return catalogResponse(discoveryDirectory(computeDocURL)), nil
						}
						return catalogResponse(computeDoc + strings.Repeat(" ", tc.size-len(computeDoc))), nil
					}),
				},
			}
			_, err := gcp.NewCatalog(cfg).MethodIndex(t.Context(), "compute")
			if !errors.Is(err, tc.err) {
				t.Fatalf("MethodIndex with %d-byte document = %v, want %v", tc.size, err, tc.err)
			}
		})
	}
}

func TestGCPIAMDataset_ByteLimit(t *testing.T) {
	t.Parallel()

	const limit = 32 << 20
	for _, tc := range []struct {
		name string
		size int
		err  error
	}{
		{name: "exact", size: limit},
		{name: "excess", size: limit + 1, err: cloudauth.ErrBodyTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			client := &http.Client{Transport: catalogRoundTripper(func(*http.Request) (*http.Response, error) {
				return catalogResponse(strings.Repeat(" ", tc.size)), nil
			})}
			const url = "https://discovery.example/iam.json"
			body, err := gcp.NewIAMDatasetFetcher(client, url)(t.Context())
			if tc.err != nil {
				if !errors.Is(err, tc.err) || !errors.Is(err, gcp.ErrIAMDatasetUnavailable) || len(body) != 0 {
					t.Errorf("IAM dataset with %d bytes = %d bytes, %v, want both size and dataset errors",
						tc.size, len(body), err)
				}
				return
			}
			if err != nil || len(body) != tc.size {
				t.Errorf("IAM dataset with %d bytes = %d bytes, %v, want exact success", tc.size, len(body), err)
			}
		})
	}
}

func TestGCPIdentity_OversizeTokeninfo(t *testing.T) {
	t.Parallel()

	const tokeninfoCap = 1 << 20
	const tokeninfo = `{"email":"me@example.com","email_verified":"true"}`
	exact := tokeninfo + strings.Repeat(" ", tokeninfoCap-len(tokeninfo))
	for _, tt := range []struct {
		name string
		body string
		want string
		err  error
	}{
		{name: "exact", body: exact, want: "me@example.com"},
		{name: "oversize", body: exact + " ", err: cloudauth.ErrBodyTooLarge},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			client := &http.Client{Transport: catalogRoundTripper(func(*http.Request) (*http.Response, error) {
				return catalogResponse(tt.body), nil
			})}
			source := oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "fixture"})
			got, err := gcp.ProbeTokeninfo(t.Context(), client, "https://tokeninfo.example", source)
			if got != tt.want || !errors.Is(err, tt.err) {
				t.Fatalf("ProbeTokeninfo = %q, %v, want %q, %v", got, err, tt.want, tt.err)
			}
		})
	}
}

func testCatalogDocumentOverflow(t *testing.T) {
	t.Parallel()

	const storageDocURL = "https://discovery.example/storage"
	directory := `{"items":[{"name":"compute","discoveryRestUrl":"` + computeDocURL +
		`"},{"name":"storage","discoveryRestUrl":"` + storageDocURL + `"}]}`
	oversized := strings.ReplaceAll(computeDoc, "compute", "storage") + " "
	var sends atomic.Int32
	cfg := gcp.CatalogConfig{
		Dir:          t.TempDir(),
		TTL:          time.Hour,
		DirectoryURL: directoryURL,
		HTTPClient: &http.Client{Transport: catalogRoundTripper(func(req *http.Request) (*http.Response, error) {
			sends.Add(1)
			switch req.URL.String() {
			case directoryURL:
				return catalogResponse(directory), nil
			case storageDocURL:
				return catalogResponse(oversized), nil
			default:
				return catalogResponse(computeDoc), nil
			}
		})},
	}
	const items, fanout = 2, 2
	cfg = gcp.WithCatalogLimits(cfg, int64(len(directory)), int64(len(computeDoc)), items, fanout)

	if err := authorizeCatalogRead(t, cfg); err != nil {
		t.Fatalf("document at the cap should authorize the read: %v", err)
	}
	cached := gcp.NewCatalog(cfg)
	if _, err := cached.MethodIndex(t.Context(), "storage"); !errors.Is(err, gcp.ErrClassifierUnknownOp) {
		t.Fatalf("oversized document should be missing from the cached partial catalog, got %v", err)
	}
	if got, want := sends.Load(), int32(1+items); got != want {
		t.Errorf("catalog requests = %d, want %d (one directory and two documents)", got, want)
	}
}

func discoveryDirectory(docURLs ...string) string {
	var body strings.Builder
	body.WriteString(`{"items":[`)
	for i, docURL := range docURLs {
		if i != 0 {
			body.WriteByte(',')
		}
		body.WriteString(`{"name":"compute","discoveryRestUrl":`)
		body.WriteString(strconv.Quote(docURL))
		body.WriteByte('}')
	}
	body.WriteString(`]}`)
	return body.String()
}

func repeatDocURL(docURL string, count int) []string {
	urls := make([]string, count)
	for i := range urls {
		urls[i] = docURL
	}
	return urls
}

func catalogResponse(body string) *http.Response {
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}
}

type catalogRoundTripper func(*http.Request) (*http.Response, error)

func (rt catalogRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) { return rt(req) }

type heldCatalogBody struct {
	io.ReadCloser

	release    <-chan struct{}
	changeOpen func(int)
}

func (b *heldCatalogBody) Read(p []byte) (int, error) {
	<-b.release
	return b.ReadCloser.Read(p)
}

func (b *heldCatalogBody) Close() error {
	b.changeOpen(-1)
	return b.ReadCloser.Close()
}
