package mcpserver

import (
	"context"
	"encoding/json"
)

// FixedRPCMessageForTest exposes the code mapping to contract tests.
func FixedRPCMessageForTest(code int64) string { return fixedRPCMessage(code) }

// WithRedirectsForTest instruments the per-call redirect state setup.
func WithRedirectsForTest(s *Server, create func(context.Context, string) (context.Context, func() string)) {
	s.redirects = create
}

// PendingCount returns the number of calls awaiting an SDK reply.
func PendingCount(s *Stdio) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.pending)
}

// ReservedCount returns the number of IDs held by outstanding output.
func ReservedCount(s *Stdio) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.reserved)
}

// CheckWireFrameForTest checks that both wire parsers rebuild only valid JSON.
func CheckWireFrameForTest(frame []byte) bool {
	in, err := decodeWireFrame(frame)
	if err == nil {
		for _, message := range in.messages {
			if message.methodRaw != nil && !json.Valid(message.requestBytes()) {
				return false
			}
		}
	}
	out, err := parseWireFrame(frame, true)
	if err != nil {
		return true
	}
	for _, message := range out.messages {
		rebuilt, rewriteErr := message.replyBytes(func(text string) string { return text })
		if rewriteErr == nil && !json.Valid(rebuilt) {
			return false
		}
	}
	return true
}
