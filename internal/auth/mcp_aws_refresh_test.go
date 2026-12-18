package auth_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/logincreds"
	"github.com/aws/aws-sdk-go-v2/credentials/ssocreds"

	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/workgate"
)

const (
	refreshFailure = "cynative mcp: AWS credential refresh failed"
	bundleCanary   = "non-certificate input must not be retained"
	refreshSession = "mcp-fixture"
)

// The SDK reads its own environment. Isolate the test from the operator's
// profiles and provide a real AWS_CA_BUNDLE through both passes of the loader.
func TestMCPAWS_RealRefresh(t *testing.T) {
	t.Parallel()
	for _, flow := range []string{"web", "sso", "login", "bad-ca"} {
		t.Run(flow, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestMCPAWSRefreshProcess$", "--", flow, dir)
			cmd.Env = []string{
				"GORACE=atexit_sleep_ms=0", "HOME=" + dir, "USERPROFILE=" + dir,
				"AWS_CONFIG_FILE=" + filepath.Join(dir, "config"),
				"AWS_SHARED_CREDENTIALS_FILE=" + filepath.Join(dir, "credentials"),
				"AWS_CA_BUNDLE=" + filepath.Join(dir, "roots.pem"),
				"AWS_LOGIN_CACHE_DIRECTORY=" + dir, "AWS_EC2_METADATA_DISABLED=true",
				"AWS_DEFAULTS_MODE=auto", "AWS_EXECUTION_ENV=fixture",
				"AWS_PROFILE=default", "AWS_REGION=" + mcpAWSRegion, "AWS_MAX_ATTEMPTS=1",
			}
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("refresh fixture: %v\n%s", err, out)
			}
		})
	}
}

func TestMCPAWSRefreshProcess(t *testing.T) {
	t.Parallel()
	args := flag.Args()
	if len(args) != 2 {
		return
	}
	flow, dir := args[0], args[1]
	profile, host := refreshProfile(t, flow, dir)
	writeRefreshFile(t, filepath.Join(dir, "config"), []byte("[default]\nca_bundle = missing.pem\n"+profile))
	ca, want, _ := testCA(t)
	if flow == "bad-ca" {
		ca = nil
	}
	writeRefreshFile(t, filepath.Join(dir, "roots.pem"), append(ca, bundleCanary...))

	// Only the finished transports are replaced. Reaching the SDK's placeholder
	// would fail before this stub and would leave the gate's sole token intact.
	gate := workgate.New(t.Context(), workgate.Config{WireBurst: 1, WireRate: 0.001})
	transport := &caTransports{reply: func(req *http.Request) *http.Response {
		if req.URL.Hostname() != host || req.Method != http.MethodPost {
			t.Errorf("unexpected refresh route: %s %s", req.Method, req.URL.Hostname())
		}
		return mcpAWSReply(http.StatusBadRequest, "{\"message\":\"private endpoint detail\"}")
	}}
	egress := auth.WithAWSTransport(auth.NoProxy().WithWorkGate(gate), transport.wire)
	cfg, err := auth.LoadAWSSDKConfigForTest(t.Context(), egress)
	if flow == "bad-ca" {
		if !errors.Is(err, auth.ErrMCPAWSCA) || transport.sends.Load() != 0 {
			t.Fatalf("invalid env CA: %v, sends = %d", err, transport.sends.Load())
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	assertNoBundleCanary(t, cfg)
	wantRuntime := aws.RuntimeEnvironment{EnvironmentIdentifier: "fixture", Region: mcpAWSRegion}
	if cfg.DefaultsMode != aws.DefaultsModeAuto || cfg.RuntimeEnvironment != wantRuntime ||
		transport.sends.Load() != 0 {
		t.Fatal("auto mode lost the environment or contacted disabled instance metadata")
	}

	_, err = cfg.Credentials.Retrieve(t.Context())
	_, served := transport.snapshot()
	if err == nil || err.Error() != refreshFailure || len(served) != 1 {
		t.Fatalf("refresh error = %v, sends = %d", err, len(served))
	}
	assertCARootsPlaced(t, transport, served[0], want)
	assertMCPGateExhausted(t, gate)
}

func assertNoBundleCanary(t *testing.T, cfg aws.Config) {
	t.Helper()
	for _, source := range cfg.ConfigSources {
		opts, ok := source.(awsconfig.LoadOptions)
		if !ok {
			continue
		}
		reader, ok := opts.CustomCABundle.(*bytes.Reader)
		if !ok {
			t.Fatal("missing SDK bundle reader")
		}
		pemData := make([]byte, reader.Size())
		if _, err := reader.ReadAt(pemData, 0); err != nil && !errors.Is(err, io.EOF) {
			t.Fatal(err)
		}
		if len(pemData) == 0 || bytes.Contains(pemData, []byte(bundleCanary)) {
			t.Fatal("SDK retained operator bundle or lacks placeholder CA")
		}
		return
	}
	t.Fatal("missing SDK load options")
}

func writeRefreshFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func refreshProfile(t *testing.T, flow, dir string) (string, string) {
	t.Helper()
	switch flow {
	case "sso":
		path, err := ssocreds.StandardCachedTokenFilepath(refreshSession)
		if err != nil || !filepath.IsLocal(relativePath(t, dir, path)) {
			t.Fatal("SSO cache outside fixture")
		}
		writeRefreshFile(t, path, []byte(`{"accessToken":"old","refreshToken":"fixture","clientId":"fixture",
			"clientSecret":"fixture","registrationExpiresAt":"2099-01-01T00:00:00Z","expiresAt":"2000-01-01T00:00:00Z"}`))
		return "sso_session = " + refreshSession + "\nsso_account_id = 000000000000\nsso_role_name = fixture\n" +
				"[sso-session " + refreshSession + "]\nsso_start_url = https://fixture.invalid/start\nsso_region = us-east-1\n",
			"oidc.us-east-1.amazonaws.com"
	case "login":
		path, err := logincreds.StandardCachedTokenFilepath(refreshSession, dir)
		if err != nil {
			t.Fatal(err)
		}
		writeRefreshFile(t, path, expiredSignIn(t))
		return "login_session = " + refreshSession + "\n", "us-east-1.signin.aws.amazon.com"
	default:
		path := filepath.Join(dir, "identity")
		writeRefreshFile(t, path, []byte("fixture-token"))
		return "role_arn = arn:aws:iam::000000000000:role/fixture\nweb_identity_token_file = " + path + "\n",
			"sts.us-east-1.amazonaws.com"
	}
}

func relativePath(t *testing.T, dir, path string) string {
	t.Helper()
	rel, err := filepath.Rel(dir, path)
	if err != nil {
		t.Fatal(err)
	}
	return rel
}

func expiredSignIn(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(map[string]any{
		"accessToken": map[string]string{
			"accessKeyId": "old", "secretAccessKey": "fixture", "sessionToken": "fixture",
			"accountId": "000000000000", "expiresAt": "2000-01-01T00:00:00Z",
		},
		"clientId": "fixture", "refreshToken": "fixture",
		"dpopKey": string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})),
	})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestMCPAWS_RefreshDiagnostics(t *testing.T) {
	t.Parallel()
	egress := auth.NoProxy().WithWorkGate(workgate.New(t.Context(), workgate.Config{}))
	for _, reason := range []error{
		workgate.ErrShutdown, workgate.ErrAuditFailure, context.Canceled, context.DeadlineExceeded, errors.New("raw"),
	} {
		provider := aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: "partial"}, fmt.Errorf("untrusted provider text: %w", reason)
		})
		creds, err := auth.AWSBoundCredentialsForTest(egress, provider, 0).Retrieve(t.Context())
		want := reason.Error()
		if want == "raw" {
			want = refreshFailure
		}
		if creds.AccessKeyID != "" || err == nil || err.Error() != want {
			t.Fatalf("unexpected refresh result or diagnostic for %v", reason)
		}
	}
}
