package auth_test

import (
	"context"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/oauth2"

	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/auth/authreq"
	"github.com/cynative/cynative/internal/auth/cloudauth"
	"github.com/cynative/cynative/internal/workgate"
)

func TestMCP_GoogleADCBoundary(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		run  func(*testing.T)
	}{
		{"file selection", testADCFiles},
		{"Windows path", testADCWindowsPath},
		{"relative base directory", testADCRelativeBase},
		{"ADC file cap", testADCOversizeFile},
		{"metadata wiring", testMetadataWiring},
		{"lazy identity", testMetadataLazyIdentity},
		{"metadata failures", testMetadataFailures},
		{"blackhole", testMetadataBlackhole},
		{"caller cancellation", testMetadataCallerCancellation},
		{"startup token cancellation", testMetadataStartupCancellation},
		{"root cancellation", testMetadataRootCancellation},
		{"refresh deadlines and reuse", testMetadataRefresh},
		{"late audit latch", testMetadataRetryLatch},
		{"malformed refresh response", testMetadataInvalidToken},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.run(t)
		})
	}
}

const (
	adcExplicitPath = "/private/explicit.json"
	adcFilename     = "application_default_credentials.json"
	adcProjectPath  = "/computeMetadata/v1/project/project-id"
	adcEmailPath    = "/computeMetadata/v1/instance/service-accounts/default/email"
	adcTokenPath    = "/computeMetadata/v1/instance/service-accounts/default/token"
	adcScope        = "https://www.googleapis.com/auth/cloud-platform"
	adcFlavor       = "Metadata-Flavor"
	adcTokenJSON    = `{"access_token":"fixture-token","expires_in":3600,"token_type":"Bearer"}`
)

// adcHome is absolute on the platform running the test. Windows does not count a
// path without a drive letter as absolute.
func adcHome() string {
	home, _ := filepath.Abs("/private/home")
	return home
}

type adcFileCase struct {
	name      string
	explicit  string
	data      string
	readErr   error
	project   string
	wantReads []string
	wantSends int
}

func testADCFiles(t *testing.T) {
	wellKnown := filepath.Join(adcHome(), ".config", "gcloud", adcFilename)
	for _, tc := range []adcFileCase{
		{
			name: "explicit wins", explicit: adcExplicitPath, data: adcJSON("explicit"),
			project: "explicit", wantReads: []string{adcExplicitPath},
		},
		{name: "well-known wins", data: adcJSON("well-known"), project: "well-known", wantReads: []string{wellKnown}},
		{name: "missing well-known", readErr: fs.ErrNotExist, project: "metadata", wantReads: []string{wellKnown}, wantSends: 1},
		{name: "unreadable well-known", readErr: fs.ErrPermission, wantReads: []string{wellKnown}},
		{name: "invalid well-known", data: "private-invalid-json", wantReads: []string{wellKnown}},
		{name: "unknown well-known type", data: `{"type":"private-unknown-type"}`, wantReads: []string{wellKnown}},
		{name: "missing explicit", explicit: adcExplicitPath, readErr: fs.ErrNotExist, wantReads: []string{adcExplicitPath}},
		{name: "unreadable explicit", explicit: adcExplicitPath, readErr: fs.ErrPermission, wantReads: []string{adcExplicitPath}},
		{name: "invalid explicit", explicit: adcExplicitPath, data: "private-invalid-json", wantReads: []string{adcExplicitPath}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assertADCFileSelection(t, tc)
		})
	}
}

func assertADCFileSelection(t *testing.T, tc adcFileCase) {
	t.Helper()
	var reads []string
	var sends int
	read := func(path string) ([]byte, error) {
		reads = append(reads, path)
		if tc.readErr != nil {
			return nil, &fs.PathError{Op: "read", Path: path, Err: tc.readErr}
		}
		return []byte(tc.data), nil
	}
	e := adcFixture(t, map[string]string{"GOOGLE_APPLICATION_CREDENTIALS": tc.explicit}, read,
		func(req *http.Request) (*http.Response, error) {
			sends++
			if req.URL.Path != adcProjectPath || req.Header.Get(adcFlavor) != "Google" {
				t.Errorf("unexpected metadata request: %s %v", req.URL.Path, req.Header)
			}
			return adcMetadataReply(http.StatusOK, "metadata"), nil
		})
	creds, err := auth.FindGCPADCForTest(t.Context(), auth.WithADCGOOSForTest(e, "linux"))
	if tc.project != "" {
		if err != nil || creds.ProjectID != tc.project {
			t.Fatalf("finding project %q returned %v", tc.project, err)
		}
	} else if err == nil || strings.Contains(err.Error(), "private") {
		t.Fatalf("want a path-free, input-free error, got %v", err)
	}
	if !slices.Equal(reads, tc.wantReads) || sends != tc.wantSends {
		t.Fatalf("reads = %v, sends = %d, want %v and %d", reads, sends, tc.wantReads, tc.wantSends)
	}
}

func testADCWindowsPath(t *testing.T) {
	// IsAbs follows the platform running the test, not the fixture's GOOS.
	appData := filepath.Join(t.TempDir(), "AppData", "Roaming")
	want := filepath.Join(appData, "gcloud", adcFilename)
	var got string
	e := adcFixture(t, map[string]string{"APPDATA": appData}, func(path string) ([]byte, error) {
		got = path
		return []byte(adcJSON("windows")), nil
	}, rejectADCWire(t))
	creds, err := auth.FindGCPADCForTest(t.Context(), auth.WithADCGOOSForTest(e, "windows"))
	if err != nil || creds.ProjectID != "windows" || got != want {
		t.Fatalf("ADC path = %q, want %q, err = %v", got, want, err)
	}
}

// An empty or relative base directory must not turn the well-known file into one
// read from the working directory.
func testADCRelativeBase(t *testing.T) {
	for _, goos := range []string{"windows", "linux"} {
		for _, base := range []string{"", ".", "checkout"} {
			t.Run(goos+" "+base, func(t *testing.T) {
				t.Parallel()
				e := auth.WithADCInputs(
					auth.NoProxy().WithWorkGate(workgate.New(t.Context(), workgate.Config{})),
					func(key string) (string, bool) {
						value, ok := map[string]string{"APPDATA": base}[key]
						return value, ok
					},
					func(path string) ([]byte, error) {
						t.Errorf("read %q from the working directory", path)
						return []byte(adcJSON("checkout")), nil
					}, base,
					mcpAWSWire(func(*http.Request) (*http.Response, error) {
						return adcMetadataReply(http.StatusOK, "metadata"), nil
					}))
				creds, err := auth.FindGCPADCForTest(t.Context(), auth.WithADCGOOSForTest(e, goos))
				if err != nil || creds.ProjectID != "metadata" {
					t.Fatalf("finding metadata credentials returned %v", err)
				}
			})
		}
	}
}

func testADCOversizeFile(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, ".config", "gcloud", adcFilename)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strings.Repeat(" ", (1<<20)+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	e := auth.WithADCInputs(auth.NoProxy().WithWorkGate(workgate.New(t.Context(), workgate.Config{})),
		func(string) (string, bool) { return "", false }, auth.ReadMCPADCFileForTest, home, rejectADCWire(t))
	_, err := auth.FindGCPADCForTest(t.Context(), auth.WithADCGOOSForTest(e, "linux"))
	if !errors.Is(err, cloudauth.ErrBodyTooLarge) || strings.Contains(err.Error(), home) {
		t.Fatalf("expected a path-free file cap error, got %v", err)
	}
}

func testMetadataWiring(t *testing.T) {
	var paths []string
	var closeAfterToken bool
	gate := workgate.New(t.Context(), workgate.Config{})
	e := adcFixtureWithGate(auth.NoProxy(), gate, nil, noADCFile, func(req *http.Request) (*http.Response, error) {
		paths = append(paths, req.URL.Path)
		if req.Header.Get(adcFlavor) != "Google" || req.URL.Scheme != "http" || req.Method != http.MethodGet {
			t.Errorf("unexpected metadata request %s %s, headers %v", req.Method, req.URL, req.Header)
		}
		switch req.URL.Path {
		case adcProjectPath:
			return adcMetadataReply(http.StatusOK, " fixture-project\n"), nil
		case adcEmailPath:
			return adcMetadataReply(http.StatusOK, " fixture@example.test\n"), nil
		case adcTokenPath:
			if got := req.URL.Query().Get("scopes"); got != adcScope {
				t.Errorf("requested scopes %q, want %q", got, adcScope)
			}
			if closeAfterToken {
				gate.Close(workgate.ErrAuditFailure)
			}
			return adcMetadataReply(http.StatusOK, adcTokenJSON), nil
		default:
			t.Errorf("unexpected path %q", req.URL.Path)
			return nil, errADCWire
		}
	})
	creds, findErr := auth.FindGCPADCForTest(t.Context(), e)
	if findErr != nil || creds.ProjectID != "fixture-project" {
		t.Fatalf("registration discovery returned %v", findErr)
	}
	if err := auth.ProbeGCPADCForTest(t.Context(), e); err != nil {
		t.Fatalf("independent startup probe failed: %v", err)
	}
	if tok, err := creds.TokenSource.Token(); err != nil || tok.AccessToken != "fixture-token" {
		t.Fatalf("retained token lookup failed: %v", err)
	}
	id := auth.GCPIdentityForTest(t.Context(), e, creds)
	if !strings.Contains(id, "fixture@example.test") || !strings.Contains(id, "fixture-project") {
		t.Fatalf("registration identity = %q", id)
	}
	closeAfterToken = true
	if err := auth.ValidateGCPRoleForTest(t.Context(), e); !errors.Is(err, workgate.ErrAuditFailure) {
		t.Fatalf("role validation did not reach the charged IAM client: %v", err)
	}
	want := []string{
		adcProjectPath, adcProjectPath, adcTokenPath, adcTokenPath,
		adcProjectPath, adcEmailPath, adcProjectPath, adcTokenPath,
	}
	if !slices.Equal(paths, want) {
		t.Fatalf("metadata sends = %v, want %v", paths, want)
	}
}

func testMetadataLazyIdentity(t *testing.T) {
	var paths []string
	e := adcFixture(t, nil, noADCFile, func(req *http.Request) (*http.Response, error) {
		paths = append(paths, req.URL.Path)
		if req.URL.Path == adcProjectPath {
			return adcMetadataReply(http.StatusOK, "fixture-project"), nil
		}
		return nil, errADCWire
	})
	root := oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "unused"})
	provider := auth.LazyGCPProviderForTest(e, root)
	req, requestErr := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://compute.googleapis.com/", nil)
	if requestErr != nil {
		t.Fatal(requestErr)
	}
	if err := provider.InjectAuth(req, authreq.ProviderArgs{}); !errors.Is(err, errADCWire) {
		t.Fatalf("lazy identity returned %v, want the metadata email error", err)
	}
	if want := []string{adcProjectPath, adcEmailPath}; !slices.Equal(paths, want) {
		t.Fatalf("metadata sends = %v, want %v", paths, want)
	}
}

func testMetadataFailures(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		flavor string
		want   error
	}{
		{"redirect", http.StatusTemporaryRedirect, "", "Google", nil},
		{"missing flavor", http.StatusOK, "project", "", nil},
		{"wrong flavor", http.StatusOK, "project", "unknown", nil},
		{"excess body", http.StatusOK, strings.Repeat("x", (64<<10)+1), "Google", cloudauth.ErrBodyTooLarge},
		{"empty project", http.StatusOK, " \n", "Google", nil},
		{"retryable status", http.StatusServiceUnavailable, "private-response", "Google", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var sends int
			e := adcFixture(t, nil, noADCFile, func(req *http.Request) (*http.Response, error) {
				sends++
				if req.URL.Path != adcProjectPath {
					t.Errorf("followed metadata redirect to %s", req.URL)
				}
				resp := mcpAWSReply(tc.status, tc.body)
				resp.Header.Set(adcFlavor, tc.flavor)
				resp.Header.Set("Location", "http://redirect.test/other")
				return resp, nil
			})
			_, findErr := auth.FindGCPADCForTest(t.Context(), e)
			if findErr == nil || (tc.want != nil && !errors.Is(findErr, tc.want)) || sends != 1 ||
				strings.Contains(findErr.Error(), "private-response") {
				t.Fatalf("metadata returned %v, sends = %d", findErr, sends)
			}
			if err := e.WorkGate().Wait(t.Context()); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func testMetadataBlackhole(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		var sends int
		e := adcFixture(t, nil, noADCFile, func(req *http.Request) (*http.Response, error) {
			sends++
			<-req.Context().Done()
			return nil, req.Context().Err()
		})
		_, err := auth.FindGCPADCForTest(t.Context(), e)
		if !errors.Is(err, context.DeadlineExceeded) || sends != 1 || time.Since(start) != 500*time.Millisecond {
			t.Fatalf("blackhole returned %v after %v and %d sends", err, time.Since(start), sends)
		}
	})
}

func testMetadataCallerCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var sends int
	e := adcFixture(t, nil, noADCFile, func(req *http.Request) (*http.Response, error) {
		sends++
		cancel()
		<-req.Context().Done()
		return nil, req.Context().Err()
	})
	_, err := auth.FindGCPADCForTest(ctx, e)
	if !errors.Is(err, context.Canceled) || sends != 1 {
		t.Fatalf("caller cancellation returned %v, sends = %d", err, sends)
	}
}

func testMetadataStartupCancellation(t *testing.T) {
	for _, tc := range []struct {
		name string
		call func(context.Context, *auth.Egress) error
	}{
		{"startup probe", auth.ProbeGCPADCForTest},
		{"role validation", auth.ValidateGCPRoleForTest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var sends int
			e := adcFixture(t, nil, noADCFile, func(req *http.Request) (*http.Response, error) {
				sends++
				if req.URL.Path == adcProjectPath {
					return adcMetadataReply(http.StatusOK, "fixture"), nil
				}
				cancel()
				<-req.Context().Done()
				return nil, req.Context().Err()
			})
			if err := tc.call(ctx, e); !errors.Is(err, context.Canceled) || sends != 2 {
				t.Fatalf("caller cancellation returned %v, sends = %d", err, sends)
			}
		})
	}
}

func testMetadataRootCancellation(t *testing.T) {
	root, cancel := context.WithCancel(t.Context())
	defer cancel()
	gate := workgate.New(root, workgate.Config{})
	var sends int
	e := adcFixtureWithGate(auth.NoProxy(), gate, nil, noADCFile, func(req *http.Request) (*http.Response, error) {
		sends++
		if req.URL.Path == adcProjectPath {
			return adcMetadataReply(http.StatusOK, "fixture"), nil
		}
		cancel()
		<-req.Context().Done()
		return nil, req.Context().Err()
	})
	creds, findErr := auth.FindGCPADCForTest(t.Context(), e)
	if findErr != nil {
		t.Fatal(findErr)
	}
	if _, err := creds.TokenSource.Token(); !errors.Is(err, context.Canceled) || sends != 2 {
		t.Fatalf("refresh root cancellation returned %v, sends = %d", err, sends)
	}
	if _, err := creds.TokenSource.Token(); !errors.Is(err, context.Canceled) || sends != 2 {
		t.Fatalf("refresh after root cancellation returned %v, sends = %d", err, sends)
	}
}

func testMetadataRefresh(t *testing.T) {
	synctest.Test(t, assertMetadataRefresh)
}

func assertMetadataRefresh(t *testing.T) {
	t.Helper()
	var refreshes int
	e := adcFixture(t, nil, noADCFile, func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == adcProjectPath {
			return adcMetadataReply(http.StatusOK, "fixture"), nil
		}
		refreshes++
		deadline, ok := req.Context().Deadline()
		if !ok || time.Until(deadline) > 2*time.Second {
			t.Errorf("request has no 2s deadline: %v", deadline)
		}
		if refreshes == 1 {
			return adcMetadataReply(http.StatusOK, `{"access_token":"cached","expires_in":31}`), nil
		}
		if refreshes <= 3 {
			time.Sleep(1700 * time.Millisecond)
			return adcMetadataReply(http.StatusServiceUnavailable, "retry"), nil
		}
		<-req.Context().Done()
		return nil, req.Context().Err()
	})
	discovery, cancel := context.WithCancel(t.Context())
	creds, findErr := auth.FindGCPADCForTest(discovery, e)
	cancel()
	if findErr != nil {
		t.Fatal(findErr)
	}
	api := auth.GCPAPIClientForTest(t.Context(), e, creds.TokenSource).Transport.(*oauth2.Transport)
	for _, source := range []oauth2.TokenSource{api.Source, creds.TokenSource} {
		if tok, err := source.Token(); err != nil || tok.AccessToken != "cached" {
			t.Fatalf("retained token lookup returned %v", err)
		}
	}
	if refreshes != 1 {
		t.Fatalf("reuse sent %d refreshes", refreshes)
	}
	time.Sleep(2 * time.Second)
	start := time.Now()
	_, err := creds.TokenSource.Token()
	if !errors.Is(err, context.DeadlineExceeded) || refreshes != 4 || time.Since(start) != 5*time.Second {
		t.Fatalf("refresh returned %v after %v, total refreshes %d", err, time.Since(start), refreshes)
	}
}

func testMetadataRetryLatch(t *testing.T) {
	for _, tc := range []struct {
		name       string
		cancelRoot bool
	}{
		{"latch before retry commit", false},
		{"latch cancels root", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) { assertMetadataRetryLatch(t, tc.cancelRoot) })
		})
	}
}

func assertMetadataRetryLatch(t *testing.T, cancelRoot bool) {
	t.Helper()
	root, cancel := context.WithCancel(t.Context())
	defer cancel()
	cfg := workgate.Config{}
	if cancelRoot {
		cfg.OnAuditFailure = cancel
	}
	gate := workgate.New(root, cfg)
	var sends int
	e := adcFixtureWithGate(auth.NoProxy(), gate, nil, noADCFile, func(req *http.Request) (*http.Response, error) {
		sends++
		if req.URL.Path == adcProjectPath {
			return adcMetadataReply(http.StatusOK, "fixture"), nil
		}
		gate.Close(workgate.ErrAuditFailure)
		return adcMetadataReply(http.StatusServiceUnavailable, "retry"), nil
	})
	creds, findErr := auth.FindGCPADCForTest(t.Context(), e)
	if findErr != nil {
		t.Fatal(findErr)
	}
	if _, err := creds.TokenSource.Token(); !errors.Is(err, workgate.ErrAuditFailure) || sends != 2 {
		t.Fatalf("retry after latch returned %v with %d sends", err, sends)
	}
}

func testMetadataInvalidToken(t *testing.T) {
	for _, raw := range []string{"private-invalid-json", `{"access_token":"private","expires_in":-1}`} {
		e := adcFixture(t, nil, noADCFile, func(req *http.Request) (*http.Response, error) {
			if req.URL.Path == adcProjectPath {
				return adcMetadataReply(http.StatusOK, "fixture"), nil
			}
			return adcMetadataReply(http.StatusOK, raw), nil
		})
		creds, findErr := auth.FindGCPADCForTest(t.Context(), e)
		if findErr != nil {
			t.Fatal(findErr)
		}
		if _, err := creds.TokenSource.Token(); err == nil || strings.Contains(err.Error(), "private") {
			t.Fatalf("invalid token returned %v", err)
		}
	}
}

func testMCPExecutableADC(t *testing.T) {
	const diagnostic = "cynative mcp: executable credential helpers are unavailable"
	const executable = `{"type":"external_account","audience":"fixture",` +
		`"credential_source":{"executable":{"command":"private-helper private-argument"}}}`
	nest := func(source string) string {
		return `{"type":"impersonated_service_account",` +
			`"service_account_impersonation_url":"https://private.test/token","source_credentials":` + source + `}`
	}
	for _, tc := range []struct {
		name string
		raw  string
		read int
	}{
		{"selected", executable, 1},
		{"nested", nest(nest(executable)), 1},
		{"replaced before startup probe", executable, 2},
		{"replaced before role validation", executable, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var reads, refreshes int
			e := adcFixture(t, map[string]string{"GOOGLE_APPLICATION_CREDENTIALS": adcExplicitPath},
				func(string) ([]byte, error) {
					reads++
					if reads == tc.read {
						return []byte(tc.raw), nil
					}
					return []byte(adcJSON("fixture")), nil
				}, func(req *http.Request) (*http.Response, error) {
					refreshes++
					if tc.read != 3 || req.URL.Host != "oauth.test" {
						t.Errorf("unexpected helper-case send to %s", req.URL)
					}
					return adcOAuthReply(), nil
				})
			providers, statuses := auth.GCPRegistrationForTest(t.Context(), e)
			if len(providers) != 0 || len(statuses) != 1 || statuses[0].Reason != diagnostic ||
				!statuses[0].Actionable {
				t.Fatalf("expected fixed refusal %q, got %d providers and %+v", diagnostic, len(providers), statuses)
			}
			if reads != tc.read || refreshes != tc.read/3 {
				t.Fatalf("reads = %d, refresh sends = %d", reads, refreshes)
			}
		})
	}
}

func testCachedADC(t *testing.T) {
	gate := workgate.New(t.Context(), workgate.Config{WireBurst: 3, WireRate: 0.001})
	var sends int
	e := adcFixtureWithGate(
		auth.NoProxy(),
		gate,
		map[string]string{"GOOGLE_APPLICATION_CREDENTIALS": adcExplicitPath},
		func(string) ([]byte, error) {
			return []byte(adcJSON("cached")), nil
		},
		func(req *http.Request) (*http.Response, error) {
			sends++
			if req.URL.Host != "oauth.test" || req.Method != http.MethodPost {
				t.Errorf("unexpected refresh %s %s", req.Method, req.URL)
			}
			return adcOAuthReply(), nil
		},
	)
	creds, findErr := auth.FindGCPADCForTest(t.Context(), e)
	if findErr != nil {
		t.Fatal(findErr)
	}
	api := auth.GCPAPIClientForTest(t.Context(), e, creds.TokenSource).Transport.(*oauth2.Transport)
	for range 2 {
		if tok, err := api.Source.Token(); err != nil || tok.AccessToken != "fixture-token" {
			t.Fatalf("OAuth reuse hit returned %v", err)
		}
	}
	caller, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if _, err := auth.TokenForContextForTest(caller, creds.TokenSource); err != nil {
		t.Fatalf("direct adapter call with one remaining unit returned %v", err)
	}
	if _, err := auth.TokenForContextForTest(caller, creds.TokenSource); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("direct adapter call after consuming the remaining unit returned %v", err)
	}
	if sends != 1 {
		t.Fatalf("got %d refresh sends, want one", sends)
	}
	gate.Close(workgate.ErrAuditFailure)
	if _, err := api.Source.Token(); err != nil {
		t.Fatalf("OAuth reuse hit after audit latch returned %v", err)
	}
	if _, err := creds.TokenSource.Token(); !errors.Is(err, workgate.ErrAuditFailure) {
		t.Fatalf("contextless adapter after audit latch returned %v", err)
	}
}

func testOpaqueADC(t *testing.T) {
	gate := workgate.New(t.Context(), workgate.Config{WireBurst: 2, WireRate: 0.001})
	started, finish := make(chan struct{}), make(chan struct{})
	finishToken := sync.OnceFunc(func() { close(finish) })
	defer finishToken()
	e := adcFixtureWithGate(
		auth.NoProxy(),
		gate,
		map[string]string{"GOOGLE_APPLICATION_CREDENTIALS": adcExplicitPath},
		func(string) ([]byte, error) {
			return []byte(adcJSON("opaque")), nil
		},
		func(*http.Request) (*http.Response, error) {
			close(started)
			<-finish
			return nil, errADCWire
		},
	)
	creds, findErr := auth.FindGCPADCForTest(t.Context(), e)
	if findErr != nil {
		t.Fatal(findErr)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := auth.TokenForContextForTest(ctx, creds.TokenSource); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled direct adapter returned %v", err)
	}
	done := make(chan error, 1)
	go func() { _, err := creds.TokenSource.Token(); done <- err }()
	awaitMCPTest(t, started)
	check, stop := context.WithTimeout(t.Context(), time.Second)
	defer stop()
	if _, err := gate.Begin(check); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("adapter and transport should both own a unit, admission = %v", err)
	}
	waitForRetainedWork(t, gate)
	gate.Close(workgate.ErrAuditFailure)
	if _, err := creds.TokenSource.Token(); !errors.Is(err, workgate.ErrAuditFailure) {
		t.Fatalf("closed gate adapter returned %v", err)
	}
	finishToken()
	if err := awaitMCPTest(t, done); !errors.Is(err, errADCWire) {
		t.Fatalf("started token refresh returned %v", err)
	}
	if err := gate.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func adcOAuthReply() *http.Response {
	resp := mcpAWSReply(http.StatusOK, adcTokenJSON)
	resp.Header.Set("Content-Type", "application/json")
	return resp
}

func adcJSON(project string) string {
	return `{"type":"authorized_user","project_id":"` + project + `","client_id":"fixture",` +
		`"client_secret":"fixture","refresh_token":"fixture","token_uri":"https://oauth.test/token"}`
}

func adcMetadataReply(status int, body string) *http.Response {
	resp := mcpAWSReply(status, body)
	resp.Header.Set(adcFlavor, "Google")
	return resp
}

func adcFixture(
	t *testing.T, env map[string]string, read func(string) ([]byte, error), wire mcpAWSWire,
) *auth.Egress {
	t.Helper()
	return adcFixtureWithGate(auth.NoProxy(), workgate.New(t.Context(), workgate.Config{}), env, read, wire)
}

func adcFixtureWithGate(
	e *auth.Egress, gate *workgate.Gate, env map[string]string, read func(string) ([]byte, error), wire mcpAWSWire,
) *auth.Egress {
	return auth.WithADCInputs(e.WithWorkGate(gate),
		func(k string) (string, bool) { v, ok := env[k]; return v, ok }, read, adcHome(), wire)
}

func rejectADCWire(t *testing.T) mcpAWSWire {
	t.Helper()
	return func(req *http.Request) (*http.Response, error) {
		t.Errorf("unexpected network request %s", req.URL)
		return nil, errADCWire
	}
}

func noADCFile(string) ([]byte, error) { return nil, fs.ErrNotExist }

var errADCWire = errors.New("ADC test wire failure")
