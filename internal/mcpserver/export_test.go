package mcpserver

import "context"

// FixedRPCMessageForTest exposes the code mapping to contract tests.
func FixedRPCMessageForTest(code int64) string { return fixedRPCMessage(code) }

// WithRedirectsForTest instruments the per-call redirect state setup.
func WithRedirectsForTest(s *Server, create func(context.Context, string) (context.Context, func() string)) {
	s.redirects = create
}
