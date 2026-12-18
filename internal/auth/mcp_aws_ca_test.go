package auth_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/feature/ec2/imds"

	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/workgate"
)

const (
	mcpAWSCADiagnostic  = "cynative mcp: the custom AWS CA bundle could not be loaded"
	mcpAWSConfigFailure = "cynative mcp: AWS configuration could not be loaded"
	mcpAWSCAMaxBytes    = 1 << 20
	mcpAWSIMDSRegion    = "eu-west-3"
)

// testCA returns an in-memory CA's PEM, its pool, and a leaf it signed.
func testCA(t *testing.T) ([]byte, *x509.CertPool, *x509.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fixture CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "sts.test"}, DNSNames: []string{"sts.test"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)

	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), pool, leaf
}

type caOpener struct {
	mu     sync.Mutex
	files  map[string][]byte
	err    error
	paths  []string
	closes int
}

func (o *caOpener) open(path string) (io.ReadCloser, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.paths = append(o.paths, path)
	if o.err != nil {
		return nil, o.err
	}
	content, ok := o.files[path]
	if !ok {
		return nil, os.ErrNotExist
	}

	return countedCloser{Reader: bytes.NewReader(content), opener: o}, nil
}

func (o *caOpener) closed() int {
	o.mu.Lock()
	defer o.mu.Unlock()

	return o.closes
}

type countedCloser struct {
	io.Reader

	opener *caOpener
}

func (c countedCloser) Close() error {
	c.opener.mu.Lock()
	defer c.opener.mu.Unlock()
	c.opener.closes++

	return nil
}

func TestReadMCPAWSRoots(t *testing.T) {
	t.Parallel()

	envPEM, envPool, _ := testCA(t)
	profilePEM, _, _ := testCA(t)
	padded := append(bytes.Clone(envPEM), bytes.Repeat([]byte("\n"), mcpAWSCAMaxBytes-len(envPEM))...)
	for _, tc := range []struct {
		name, envPath, profilePath, want string
		content                          []byte
		openErr                          error
		wantPool                         *x509.CertPool
	}{
		{
			name: "env beats profile", envPath: "/env/ca.pem", profilePath: "/profile/ca.pem", want: "/env/ca.pem",
			content: envPEM, wantPool: envPool,
		},
		{name: "relative path", profilePath: "certs/ca.pem", want: "certs/ca.pem", content: envPEM, wantPool: envPool},
		{name: "literal tilde", profilePath: "~/ca.pem", want: "~/ca.pem", content: envPEM, wantPool: envPool},
		{name: "exactly the cap", envPath: "/ca.pem", want: "/ca.pem", content: padded, wantPool: envPool},
		{name: "open error", envPath: "/ca.pem", want: "/ca.pem", openErr: errors.New("/private/ca.pem: denied")},
		{name: "over the cap", envPath: "/ca.pem", want: "/ca.pem", content: append(bytes.Clone(padded), '\n')},
		{name: "not PEM", envPath: "/ca.pem", want: "/ca.pem", content: []byte("not pem")},
		{name: "empty", envPath: "/ca.pem", want: "/ca.pem", content: []byte{}},
		{name: "comment only", envPath: "/ca.pem", want: "/ca.pem", content: []byte("# no certificates\n")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			opener := &caOpener{
				files: map[string][]byte{tc.want: tc.content, "/profile/ca.pem": profilePEM},
				err:   tc.openErr,
			}
			pool, err := auth.ReadMCPAWSRoots(
				opener.open,
				awsconfig.EnvConfig{
					CustomCABundle: tc.envPath,
				},
				&awsconfig.SharedConfig{CustomCABundle: tc.profilePath},
			)
			if len(opener.paths) != 1 || opener.paths[0] != tc.want {
				t.Fatalf("opened %q, want %q", opener.paths, tc.want)
			}
			if tc.wantPool == nil {
				assertCAReadRefused(t, opener, tc.openErr, pool, err)

				return
			}
			if err != nil || opener.closed() != 1 {
				t.Fatalf("read returned %v, closed %d times", err, opener.closed())
			}
			if pool == nil || !pool.Equal(tc.wantPool) {
				t.Fatal("the pool must contain only the selected CA")
			}
		})
	}
	t.Run("no bundle", func(t *testing.T) {
		t.Parallel()
		opener := &caOpener{}
		pool, err := auth.ReadMCPAWSRoots(opener.open, awsconfig.EnvConfig{}, &awsconfig.SharedConfig{
			Source: &awsconfig.SharedConfig{CustomCABundle: "/source/ca.pem"},
		})
		if pool != nil || err != nil || len(opener.paths) != 0 {
			t.Fatalf("read %q: %v, %v", opener.paths, pool, err)
		}
	})
}

func assertCAReadRefused(
	t *testing.T, opener *caOpener, openErr error, pool *x509.CertPool, err error,
) {
	t.Helper()
	if !errors.Is(err, auth.ErrMCPAWSCA) || err.Error() != mcpAWSCADiagnostic || pool != nil {
		t.Fatalf("read returned %v", err)
	}
	if openErr == nil && opener.closed() != 1 {
		t.Fatalf("closed %d times", opener.closed())
	}
}

// caTransports records every finished AWS transport and which one served a request.
type caTransports struct {
	mu     sync.Mutex
	all    []*http.Transport
	served []*http.Transport
	sends  atomic.Int32
	reply  func(*http.Request) *http.Response
}

func (c *caTransports) wire(tr *http.Transport, _ *net.Dialer) http.RoundTripper {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.all = append(c.all, tr)

	return mcpAWSWire(func(req *http.Request) (*http.Response, error) {
		c.sends.Add(1)
		c.mu.Lock()
		c.served = append(c.served, tr)
		c.mu.Unlock()

		return c.reply(req), nil
	})
}

func (c *caTransports) snapshot() ([]*http.Transport, []*http.Transport) {
	c.mu.Lock()
	defer c.mu.Unlock()

	return append([]*http.Transport(nil), c.all...), append([]*http.Transport(nil), c.served...)
}

func caEgress(
	t *testing.T, env awsconfig.EnvConfig, gate *workgate.Gate, opener *caOpener, transports *caTransports,
) *auth.Egress {
	t.Helper()
	e := mcpAWSRealEgress(t, env, gate, nil)
	e = auth.WithAWSCAOpener(e, opener.open)

	return auth.WithAWSTransport(e, transports.wire)
}

// mainTransport sends once through the loaded config's HTTP client and
// returns the transport that served it.
func mainTransport(t *testing.T, cfg aws.Config, transports *caTransports) *http.Transport {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://sts.us-east-1.amazonaws.com/", nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := cfg.HTTPClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	_, served := transports.snapshot()

	return served[len(served)-1]
}

func rootsOf(tr *http.Transport) *x509.CertPool {
	if tr.TLSClientConfig == nil {
		return nil
	}

	return tr.TLSClientConfig.RootCAs
}

// assertCARootsPlaced checks that the main and IMDS transports trust the
// bundle alone and the container transport keeps the system roots.
func assertCARootsPlaced(t *testing.T, transports *caTransports, main *http.Transport, pool *x509.CertPool) {
	t.Helper()
	all, _ := transports.snapshot()
	if len(all) != 3 {
		t.Fatalf("built %d charged transports, want main, IMDS and container", len(all))
	}
	for _, tr := range all {
		roots := rootsOf(tr)
		switch {
		case tr == main, tr.ResponseHeaderTimeout == 500*time.Millisecond:
			if roots == nil || !roots.Equal(pool) {
				t.Fatal("the main or IMDS transport lacks the bundle")
			}
		case roots != nil:
			t.Fatal("the container transport carries the bundle")
		}
	}
}

// assertLeafTrust checks that roots verify the fixture leaf and the system
// roots do not.
func assertLeafTrust(t *testing.T, leaf *x509.Certificate, roots *x509.CertPool) {
	t.Helper()
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: "sts.test", Roots: roots}); err != nil {
		t.Fatalf("the bundle does not verify its leaf: %v", err)
	}
	system, err := x509.SystemCertPool()
	if err != nil {
		t.Fatal(err)
	}
	if _, verifyErr := leaf.Verify(x509.VerifyOptions{DNSName: "sts.test", Roots: system}); verifyErr == nil {
		t.Fatal("the fixture leaf verified against the system roots")
	}
}

func TestMCPAWS_CARoots(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		profile string
		envPath string
	}{
		{name: "profile ca_bundle", profile: mcpAWSStaticProfile + "ca_bundle = /fixture/profile-ca.pem\n"},
		{name: "environment bundle", profile: mcpAWSStaticProfile, envPath: "/fixture/env-ca.pem"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			caPEM, pool, leaf := testCA(t)
			env := awsProfileFixture(t, tc.profile)
			env.CustomCABundle = tc.envPath
			opener := &caOpener{files: map[string][]byte{
				"/fixture/profile-ca.pem": caPEM, "/fixture/env-ca.pem": caPEM,
			}}
			transports := &caTransports{reply: func(*http.Request) *http.Response {
				return mcpAWSReply(http.StatusOK, mcpAWSCallerIdentityOK)
			}}
			cfg, err := auth.LoadAWSSDKConfigForTest(t.Context(),
				caEgress(t, env, workgate.New(t.Context(), workgate.Config{}), opener, transports))
			if err != nil {
				t.Fatal(err)
			}
			main := mainTransport(t, cfg, transports)
			assertCARootsPlaced(t, transports, main, pool)
			assertLeafTrust(t, leaf, rootsOf(main))
		})
	}
	t.Run("source profile bundle is not selected", func(t *testing.T) {
		t.Parallel()
		env := awsProfileFixture(t, "[profile chosen]\nrole_arn = arn:aws:iam::000000000000:role/fixture\n"+
			"source_profile = base\n[profile base]\naws_access_key_id = fixture-key\n"+
			"aws_secret_access_key = fixture-secret\nca_bundle = /fixture/source-ca.pem\n")
		opener := &caOpener{}
		transports := &caTransports{reply: func(*http.Request) *http.Response {
			return mcpAWSReply(http.StatusOK, mcpAWSCallerIdentityOK)
		}}
		cfg, err := auth.LoadAWSSDKConfigForTest(t.Context(),
			caEgress(t, env, workgate.New(t.Context(), workgate.Config{}), opener, transports))
		if err != nil {
			t.Fatal(err)
		}
		if roots := rootsOf(mainTransport(t, cfg, transports)); roots != nil || len(opener.paths) != 0 {
			t.Fatalf("source profile bundle applied: opened %q", opener.paths)
		}
	})
}

func TestMCPAWS_SDKNeverOpensCA(t *testing.T) {
	t.Parallel()

	t.Run("bundle served by the opener", func(t *testing.T) {
		t.Parallel()
		caPEM, pool, _ := testCA(t)
		env := awsProfileFixture(t, mcpAWSStaticProfile+"ca_bundle = /nonexistent/ca.pem\n")
		opener := &caOpener{files: map[string][]byte{"/nonexistent/ca.pem": caPEM}}
		transports := &caTransports{reply: func(*http.Request) *http.Response {
			return mcpAWSReply(http.StatusOK, mcpAWSCallerIdentityOK)
		}}
		cfg, err := auth.LoadAWSSDKConfigForTest(t.Context(),
			caEgress(t, env, workgate.New(t.Context(), workgate.Config{}), opener, transports))
		if err != nil {
			t.Fatal(err)
		}
		if roots := rootsOf(mainTransport(t, cfg, transports)); roots == nil || !roots.Equal(pool) {
			t.Fatal("the main transport lacks the bundle")
		}
	})
	t.Run("bundle added after preflight", func(t *testing.T) {
		t.Parallel()
		const profile = mcpAWSStaticProfile + "defaults_mode = auto\nec2_metadata_service_endpoint = http://metadata.test\n"
		env := awsProfileFixture(t, profile)
		env.EC2IMDSClientEnableState = imds.ClientEnabled
		transports := &caTransports{reply: func(req *http.Request) *http.Response {
			return mcpAWSMetadataReply(req.URL.Path)
		}}
		e := caEgress(t, env, workgate.New(t.Context(), workgate.Config{}), &caOpener{}, transports)
		loader := realAWSLoader(env, mcpAWSRegion)
		e = auth.WithAWSFinalLoader(e,
			func(ctx context.Context, options ...func(*awsconfig.LoadOptions) error) (aws.Config, error) {
				late := profile + "ca_bundle = /nonexistent/late-ca.pem\n"
				if err := os.WriteFile(env.SharedConfigFile, []byte(late), 0o600); err != nil {
					t.Fatal(err)
				}

				return loader(ctx, options...)
			})
		_, err := auth.LoadAWSSDKConfigForTest(t.Context(), e)
		if !errors.Is(err, auth.ErrMCPAWSCA) || err.Error() != mcpAWSCADiagnostic || transports.sends.Load() != 0 {
			t.Fatalf("late bundle: %v after %d sends", err, transports.sends.Load())
		}
	})
	t.Run("placeholder CA failure", func(t *testing.T) {
		t.Parallel()
		env := awsProfileFixture(t, mcpAWSStaticProfile)
		transports := &caTransports{}
		e := caEgress(t, env, workgate.New(t.Context(), workgate.Config{}), &caOpener{}, transports)
		e = auth.WithAWSPlaceholderCA(e, func() ([]byte, error) { return nil, errors.New("no entropy") })
		e = auth.WithAWSFinalLoader(
			e,
			func(context.Context, ...func(*awsconfig.LoadOptions) error) (aws.Config, error) {
				t.Fatal("loaded without a placeholder bundle")

				return aws.Config{}, nil
			},
		)
		_, err := auth.LoadAWSSDKConfigForTest(t.Context(), e)
		if err == nil || err.Error() != mcpAWSConfigFailure || transports.sends.Load() != 0 {
			t.Fatalf("placeholder failure: %v after %d sends", err, transports.sends.Load())
		}
	})
}

func TestMCPAWS_CASelectionChanged(t *testing.T) {
	t.Parallel()

	caPEM, _, _ := testCA(t)
	for _, tc := range []struct {
		name, preflightProfile, preflightEnv, loadedProfile, loadedEnv string
	}{
		{name: "profile path appeared", loadedProfile: "/late/ca.pem"},
		{name: "profile path vanished", preflightProfile: "/fixture/ca.pem"},
		{name: "profile path moved", preflightProfile: "/fixture/ca.pem", loadedProfile: "/moved/ca.pem"},
		{name: "environment path differs", preflightEnv: "/fixture/ca.pem", loadedEnv: "/other/ca.pem"},
		{name: "environment path vanished", preflightEnv: "/fixture/ca.pem"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			profile := mcpAWSStaticProfile
			if tc.preflightProfile != "" {
				profile += "ca_bundle = " + tc.preflightProfile + "\n"
			}
			env := awsProfileFixture(t, profile)
			env.CustomCABundle = tc.preflightEnv
			loadedEnv := env
			loadedEnv.CustomCABundle = tc.loadedEnv
			transports := &caTransports{}
			e := caEgress(t, env, workgate.New(t.Context(), workgate.Config{}),
				&caOpener{files: map[string][]byte{"/fixture/ca.pem": caPEM}}, transports)
			e = auth.WithAWSFinalLoader(e,
				func(context.Context, ...func(*awsconfig.LoadOptions) error) (aws.Config, error) {
					return aws.Config{ConfigSources: []any{
						loadedEnv, awsconfig.SharedConfig{Profile: "chosen", CustomCABundle: tc.loadedProfile},
					}}, nil
				})
			_, err := auth.LoadAWSSDKConfigForTest(t.Context(), e)
			if !errors.Is(err, auth.ErrMCPAWSCA) || err.Error() != mcpAWSCADiagnostic || transports.sends.Load() != 0 {
				t.Fatalf("changed selection: %v after %d sends", err, transports.sends.Load())
			}
		})
	}
}

func TestMCPAWS_DefaultsModeAutoUsesChargedIMDS(t *testing.T) {
	t.Parallel()

	oldPEM, _, _ := testCA(t)
	caPEM, pool, _ := testCA(t)
	env := awsProfileFixture(t, mcpAWSStaticProfile+"region = us-west-2\ndefaults_mode = auto\n"+
		"ec2_metadata_service_endpoint = http://metadata.test\nca_bundle = /fixture/ca.pem\n")
	env.EC2IMDSClientEnableState = imds.ClientEnabled
	gate := workgate.New(t.Context(), workgate.Config{WireBurst: 2, WireRate: 0.001})
	transports := &caTransports{reply: func(req *http.Request) *http.Response {
		if req.URL.Path == "/latest/dynamic/instance-identity/document" {
			return mcpAWSReply(http.StatusOK, `{"region":"`+mcpAWSIMDSRegion+`"}`)
		}

		return mcpAWSMetadataReply(req.URL.Path)
	}}
	const path = "/fixture/ca.pem"
	opener := &caOpener{files: map[string][]byte{path: oldPEM}}
	e := caEgress(t, env, gate, opener, transports)
	load := realAWSLoader(env, mcpAWSRegion)
	e = auth.WithAWSFinalLoader(e,
		func(ctx context.Context, options ...func(*awsconfig.LoadOptions) error) (aws.Config, error) {
			cfg, err := load(ctx, options...)
			if n := transports.sends.Load(); n != 0 {
				t.Errorf("sent %d metadata requests before checking the loaded CA path", n)
			}
			// A replacement at the same path must be picked up before the first send.
			opener.files[path] = caPEM
			return cfg, err
		})
	cfg, err := auth.LoadAWSSDKConfigForTest(t.Context(), e)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DefaultsMode != aws.DefaultsModeAuto || len(opener.paths) != 1 || opener.paths[0] != path {
		t.Fatalf("mode = %q, CA reads = %v", cfg.DefaultsMode, opener.paths)
	}
	if cfg.RuntimeEnvironment.EC2InstanceMetadataRegion != mcpAWSIMDSRegion {
		t.Fatalf("auto mode IMDS region = %q", cfg.RuntimeEnvironment.EC2InstanceMetadataRegion)
	}
	_, served := transports.snapshot()
	if len(served) != 2 {
		t.Fatalf("auto mode made %d metadata sends, want token and region", len(served))
	}
	for _, tr := range served {
		if roots := rootsOf(
			tr,
		); tr.ResponseHeaderTimeout != 500*time.Millisecond || roots == nil ||
			!roots.Equal(pool) {
			t.Fatal("a metadata request bypassed the IMDS transport")
		}
	}
	assertMCPGateExhausted(t, gate)
}

func TestMCPAWS_DefaultsModeAutoUnavailable(t *testing.T) {
	t.Parallel()
	t.Run("no metadata", func(t *testing.T) {
		t.Parallel()
		cfg, err := loadAWSWithoutMetadata(t, false)
		if err != nil || cfg.DefaultsMode != aws.DefaultsModeAuto ||
			cfg.RuntimeEnvironment.EC2InstanceMetadataRegion != "" {
			t.Fatalf("metadata unavailable: mode=%q region=%q err=%v",
				cfg.DefaultsMode, cfg.RuntimeEnvironment.EC2InstanceMetadataRegion, err)
		}
	})
	t.Run("cancelled during discovery", func(t *testing.T) {
		t.Parallel()
		_, err := loadAWSWithoutMetadata(t, true)
		if err == nil || err.Error() != mcpAWSConfigFailure {
			t.Fatalf("cancelled metadata probe: %v", err)
		}
	})
}

func loadAWSWithoutMetadata(t *testing.T, cancelProbe bool) (aws.Config, error) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	env := awsProfileFixture(t, mcpAWSStaticProfile+"defaults_mode = auto\n")
	env.EC2IMDSClientEnableState = imds.ClientEnabled
	transports := &caTransports{reply: func(req *http.Request) *http.Response {
		if req.URL.Path == "/latest/api/token" {
			return mcpAWSMetadataReply(req.URL.Path)
		}
		if cancelProbe {
			cancel()
		}
		return mcpAWSReply(http.StatusNotFound, "private metadata response")
	}}
	cfg, err := auth.LoadAWSSDKConfigForTest(ctx,
		caEgress(t, env, workgate.New(t.Context(), workgate.Config{}), &caOpener{}, transports))
	if transports.sends.Load() != 2 {
		t.Fatalf("metadata requests = %d, want token and region", transports.sends.Load())
	}
	return cfg, err
}

func testMCPAWSCA(t *testing.T) {
	caPEM, _, _ := testCA(t)
	oversized := append(bytes.Clone(caPEM), bytes.Repeat([]byte("\n"), mcpAWSCAMaxBytes)...)
	for _, tc := range []struct {
		name     string
		envPath  string
		profile  string
		content  []byte
		register bool
	}{
		{name: "environment bundle", envPath: "/fixture/ca.pem", content: caPEM, register: true},
		{name: "profile bundle", profile: "ca_bundle = /fixture/ca.pem\n", content: caPEM, register: true},
		{name: "unreadable", envPath: "/fixture/missing.pem", content: caPEM},
		{name: "oversized", profile: "ca_bundle = /fixture/ca.pem\n", content: oversized},
		{name: "not PEM", envPath: "/fixture/ca.pem", content: []byte("not pem")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			env := awsProfileFixture(t, mcpAWSStaticProfile+tc.profile)
			env.CustomCABundle = tc.envPath
			transports := &caTransports{reply: func(*http.Request) *http.Response {
				return mcpAWSReply(http.StatusOK, mcpAWSCallerIdentityOK)
			}}
			e := caEgress(t, env, workgate.New(t.Context(), workgate.Config{}),
				&caOpener{files: map[string][]byte{"/fixture/ca.pem": tc.content}}, transports)
			if !tc.register {
				assertAWSRegistrationRefused(t, e, auth.ErrMCPAWSCA, mcpAWSCADiagnostic)
				if transports.sends.Load() != 0 {
					t.Fatalf("refused registration sent %d requests", transports.sends.Load())
				}

				return
			}
			providers, statuses := auth.AWSRegistrationForTest(t.Context(), e, func() {})
			// AWS registration also returns the managed eks provider.
			if len(providers) != 2 || len(statuses) != 1 || !statuses[0].Available {
				t.Fatalf("registered %d providers with status %+v", len(providers), statuses)
			}
		})
	}
}

func TestMCPAWS_ShadowedProfileCABundle(t *testing.T) {
	t.Parallel()
	caPEM, _, _ := testCA(t)
	env := awsProfileFixture(t, mcpAWSStaticProfile+"ca_bundle = shadowed.pem\n")
	env.CustomCABundle = "/fixture/ca.pem"
	opener := &caOpener{files: map[string][]byte{env.CustomCABundle: caPEM}}
	e := caEgress(t, env, workgate.New(t.Context(), workgate.Config{}), opener, &caTransports{})
	e = auth.WithAWSFinalLoader(e,
		func(context.Context, ...func(*awsconfig.LoadOptions) error) (aws.Config, error) {
			return aws.Config{ConfigSources: []any{
				env, awsconfig.SharedConfig{Profile: "chosen", CustomCABundle: "new.pem"},
			}}, nil
		})
	if _, err := auth.LoadAWSSDKConfigForTest(t.Context(), e); err != nil ||
		len(opener.paths) != 1 || opener.paths[0] != env.CustomCABundle {
		t.Fatalf("shadowed bundle changed selection: paths=%v err=%v", opener.paths, err)
	}
}
