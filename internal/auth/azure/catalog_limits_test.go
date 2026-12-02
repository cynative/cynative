package azure_test

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/cynative/cynative/internal/auth/azure"
)

const (
	limitEndpointsPath  = "/metadata/endpoints"
	limitOperationsPath = "/providers/Microsoft.Authorization/providerOperations"
)

func TestAzureCatalog_ByteLimit(t *testing.T) {
	t.Parallel()

	t.Run("metadata endpoints", func(t *testing.T) {
		t.Parallel()

		cat, calls := azureCatalogWithOversizedResponse(t, limitEndpointsPath)
		_, err := cat.ResolveCloud(t.Context(), azure.ParsedHost{Host: "management.azure.com"})
		if !errors.Is(err, azure.ErrCatalogUnavailable) || calls[limitEndpointsPath] != 1 ||
			calls[limitOperationsPath] != 0 {
			t.Fatalf("oversized endpoints error = %v, requests = %v, want catalog error and endpoints only", err, calls)
		}
	})
	t.Run("providerOperations", func(t *testing.T) {
		t.Parallel()

		cat, calls := azureCatalogWithOversizedResponse(t, limitOperationsPath)
		if _, err := cat.ResolveCloud(t.Context(), azure.ParsedHost{Host: "management.azure.com"}); err != nil {
			t.Fatalf("ResolveCloud with valid endpoints: %v", err)
		}
		types, err := cat.ResourceTypes(t.Context(), "Microsoft.Compute")
		if !errors.Is(err, azure.ErrCatalogUnavailable) || calls[limitEndpointsPath] != 1 ||
			calls[limitOperationsPath] != 1 {
			t.Fatalf("oversized providerOperations resource types = %v, error = %v, requests = %v, want catalog error",
				types, err, calls)
		}
	})
}

func azureCatalogWithOversizedResponse(t *testing.T, path string) (azure.PeekableCatalog, map[string]int) {
	t.Helper()

	const limit = 64 << 20
	const baseURL = "https://management.azure.com"
	bodies := map[string]string{
		limitEndpointsPath:  armEndpointsBody("management.azure.com"),
		limitOperationsPath: `{"value":[{"name":"Microsoft.Compute","resourceTypes":[{"name":"virtualMachines"}]}]}`,
	}
	calls := map[string]int{}
	client := &http.Client{Transport: azureCatalogTransport(func(req *http.Request) (*http.Response, error) {
		requestPath := req.URL.Path
		calls[requestPath]++
		body, ok := bodies[requestPath]
		if !ok {
			return nil, errors.New("unexpected Azure catalog request")
		}
		var reader io.Reader = strings.NewReader(body)
		if requestPath == path {
			// Whitespace keeps the oversized JSON valid if the fetcher admits it.
			padding := strings.NewReader(strings.Repeat(" ", limit+1-len(body)))
			reader = io.MultiReader(reader, padding)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(reader)}, nil
	})}
	return azure.NewCatalog(azure.CatalogConfig{
		Dir:          t.TempDir(),
		HTTPClient:   client,
		MetadataURLs: map[string]string{"AzureCloud": baseURL + limitEndpointsPath},
		BaseURL:      baseURL,
	}), calls
}

type azureCatalogTransport func(*http.Request) (*http.Response, error)

func (rt azureCatalogTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return rt(req)
}
