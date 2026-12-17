package gcp

import (
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"time"

	"github.com/cynative/cynative/internal/cache"
)

// DefaultDiscoveryDirectoryURL is the canonical Discovery directory endpoint.
const DefaultDiscoveryDirectoryURL = "https://discovery.googleapis.com/discovery/v1/apis"

// defaultHTTPTimeout is the per-request timeout for Discovery HTTPS fetches.
const defaultHTTPTimeout = 30 * time.Second

// v2 snapshots may contain incomplete multi-version services. Never serve one
// as a warm hit or a stale fallback after upgrading.
const discoveryCacheFile = "discovery.v3.json"

// CatalogConfig configures the real Discovery-backed catalog.
type CatalogConfig struct {
	cache.Config

	DirectoryURL string // defaults to DefaultDiscoveryDirectoryURL.
	BaseURL      string // base for resolving relative discoveryRestUrl (tests); "" in prod.
	HTTPClient   *http.Client
	limits       catalogLimits
}

// NewCatalog builds a Catalog whose fetcher performs real HTTPS GETs and caches
// the parsed DiscoveryData under Dir/catalog/ with a .meta TTL sidecar. A
// partial fetch caches only complete services until the TTL expires.
func NewCatalog(cfg CatalogConfig) Catalog {
	cfg = applyDefaults(cfg)
	tc := &cache.TTLCache[DiscoveryData]{
		DataPath: filepath.Join(cfg.Dir, "catalog", discoveryCacheFile),
		MetaPath: filepath.Join(cfg.Dir, "catalog", discoveryCacheFile+".meta"),
		TTL:      cfg.TTL,
		Clock:    cfg.Clock,
		Fetch: func(ctx context.Context) ([]byte, error) {
			data, err := fetchCatalog(ctx, cfg)
			if err != nil {
				return nil, err
			}
			return json.Marshal(data)
		},
		Parse: parseDiscoveryData,
	}
	c := newCatalog(func(ctx context.Context) (DiscoveryData, error) {
		if d := tc.Get(ctx); d != nil {
			return *d, nil
		}
		return DiscoveryData{}, ErrCatalogUnavailable
	})
	c.peek = tc.Peek
	return c
}
