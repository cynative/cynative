package gcp

// NewTestRoleEvaluator exposes the role evaluator used by the provider tests.
var NewTestRoleEvaluator = newRoleEvaluator //nolint:gochecknoglobals // test export.

// WithCatalogLimits overrides the Discovery limits for tests.
func WithCatalogLimits(cfg CatalogConfig, directoryBytes, documentBytes int64, items, fanout int) CatalogConfig {
	cfg.limits = catalogLimits{
		directoryBytes: directoryBytes,
		documentBytes:  documentBytes,
		items:          items,
		fanout:         fanout,
	}
	return cfg
}
