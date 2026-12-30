package aws_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"syscall"
	"testing"
	"testing/iotest"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/credentials/ec2rolecreds"
	"github.com/aws/aws-sdk-go-v2/credentials/ssocreds"
	"github.com/aws/aws-sdk-go-v2/feature/ec2/imds"
	"github.com/aws/aws-sdk-go-v2/service/iam"

	awshardening "github.com/cynative/cynative/internal/auth/aws"
)

type wireFunc func(*http.Request) (*http.Response, error)

func (f wireFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func replyWith(status int, body string) wireFunc {
	return func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: req,
		}, nil
	}
}

// iamError returns the error of a real IAM client that received this reply.
func iamError(t *testing.T, status int, code, message string) error {
	t.Helper()
	body := `<ErrorResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><Error><Type>Sender</Type><Code>` +
		code + `</Code><Message>` + message + `</Message></Error></ErrorResponse>`
	client := iam.New(iam.Options{
		Region: "us-east-1", Retryer: aws.NopRetryer{},
		Credentials: credentials.NewStaticCredentialsProvider("fixture", "fixture", ""),
		HTTPClient:  &http.Client{Transport: replyWith(status, body)},
	})
	_, err := client.SimulateCustomPolicy(t.Context(), &iam.SimulateCustomPolicyInput{
		ActionNames: []string{"iam:GetUser"}, PolicyInputList: []string{"{}"},
	})
	if err == nil {
		t.Fatal("the fixture reply did not fail the call")
	}

	return err
}

func TestFailureEvidence_IAM(t *testing.T) {
	t.Parallel()
	const denial = "User: arn:aws:iam::111111111111:user/fixture is not authorized to perform: " +
		"iam:SimulateCustomPolicy on resource: * because no identity-based policy allows it"
	for _, tc := range []struct {
		name, code, message          string
		status                       int
		permission                   string
		expired, rejected, throttled bool
	}{
		{name: "named denial", code: "AccessDenied", message: denial, status: 403, permission: "iam:SimulateCustomPolicy"},
		{name: "bare denial", code: "AccessDenied", message: "Forbidden", status: 403},
		{name: "other code", code: "InvalidInput", message: denial, status: 400},
		{name: "expired token", code: "ExpiredToken", message: "expired", status: 403, expired: true},
		{name: "unknown key", code: "InvalidClientTokenId", message: "invalid", status: 403, rejected: true},
		{name: "throttled", code: "Throttling", message: "Rate exceeded", status: 400, throttled: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := iamError(t, tc.status, tc.code, tc.message)
			if got := awshardening.MissingPermission(err); got != tc.permission {
				t.Errorf("MissingPermission = %q, want %q", got, tc.permission)
			}
			if awshardening.CredentialsExpired(err) != tc.expired ||
				awshardening.CredentialsRejected(err) != tc.rejected ||
				awshardening.Throttled(err) != tc.throttled || awshardening.CredentialsAbsent(err) {
				t.Errorf("wrong evidence for %v", err)
			}
		})
	}
}

func TestFailureEvidence_SSO(t *testing.T) {
	t.Parallel()
	expired, invalid := &ssocreds.TokenExpiredError{}, &ssocreds.InvalidTokenError{}
	if !awshardening.CredentialsExpired(expired) || awshardening.CredentialsRejected(expired) {
		t.Error("an expired SSO session was not reported as expired")
	}
	if awshardening.CredentialsExpired(invalid) || !awshardening.CredentialsRejected(invalid) {
		t.Error("the SDK's ambiguous SSO error was reported as an expiration")
	}
	if awshardening.MissingPermission(expired) != "" {
		t.Error("an SSO error named a permission")
	}
}

func TestCredentialsAbsent(t *testing.T) {
	t.Parallel()
	failWith := func(err error) wireFunc {
		return func(*http.Request) (*http.Response, error) { return nil, err }
	}
	for _, tc := range []struct {
		name     string
		disabled bool
		wire     wireFunc
		want     bool
	}{
		{name: "no role", wire: replyWith(http.StatusNotFound, ""), want: true},
		{name: "metadata disabled", disabled: true, want: true},
		{name: "nothing listens", wire: failWith(&net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}), want: true},
		{name: "connection reset", wire: failWith(&net.OpError{Op: "read", Err: syscall.ECONNRESET})},
		{name: "reply broke off", wire: func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK, Header: http.Header{}, Request: req,
				Body: io.NopCloser(iotest.ErrReader(io.ErrUnexpectedEOF)),
			}, nil
		}},
		{name: "refused", wire: replyWith(http.StatusForbidden, "")},
		{name: "malformed role", wire: replyWith(http.StatusOK, "fixture-role")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			state := imds.ClientEnabled // The default reads the operator's environment.
			if tc.disabled {
				state = imds.ClientDisabled
			}
			client := imds.New(imds.Options{
				ClientEnableState: state, Retryer: aws.NopRetryer{}, HTTPClient: &http.Client{Transport: tc.wire},
			})
			provider := ec2rolecreds.New(func(o *ec2rolecreds.Options) { o.Client = client })
			_, err := provider.Retrieve(t.Context())
			if err == nil || awshardening.CredentialsAbsent(err) != tc.want {
				t.Fatalf("CredentialsAbsent(%v) = %v, want %v", err, !tc.want, tc.want)
			}
		})
	}
	if awshardening.CredentialsAbsent(errors.Join(context.Canceled)) {
		t.Error("an unrelated error counted as absent credentials")
	}
}
