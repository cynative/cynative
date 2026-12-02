package aws_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"testing"

	"github.com/cynative/cynative/internal/auth/aws"
	"github.com/cynative/cynative/internal/auth/cloudauth"
)

func TestAWSMetadataFetchers_ByteLimit(t *testing.T) {
	t.Parallel()

	const limit = 256 << 20
	const url = "https://metadata.example/catalog"
	client := &http.Client{Transport: oversizedMetadataTransport{bytes: limit + 1}}
	serviceRef := aws.NewServiceRefFetcher(client, url)
	tests := []struct {
		name  string
		fetch func(context.Context) ([]byte, error)
		err   error
	}{
		{name: "model archive", fetch: aws.NewModelArchiveFetcher(client, url), err: aws.ErrSmithyUnavailable},
		{name: "IAM dataset", fetch: aws.NewIAMDatasetFetcher(client, url), err: aws.ErrIAMDatasetUnavailable},
		{
			name: "Service Reference",
			fetch: func(ctx context.Context) ([]byte, error) {
				return serviceRef(ctx, "s3")
			},
			err: aws.ErrServiceRefUnavailable,
		},
	}
	// Run these reads in sequence to limit the concurrent allocation inside the fetchers.
	for _, tc := range tests {
		body, err := tc.fetch(t.Context())
		if !errors.Is(err, cloudauth.ErrBodyTooLarge) || !errors.Is(err, tc.err) || len(body) != 0 {
			t.Errorf("%s fetch with %d bytes = %d bytes, %v, want size error and %v",
				tc.name, limit+1, len(body), err, tc.err)
		}
	}
}

type oversizedMetadataTransport struct {
	bytes int64
}

func (rt oversizedMetadataTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(io.LimitReader(zeroReader{}, rt.bytes)),
	}, nil
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}
