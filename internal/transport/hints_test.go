package transport_test

import (
	"strings"
	"testing"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/auth"
)

func TestExecuteStructured_Hints(t *testing.T) {
	t.Parallel()

	const (
		document = `{"name":"fixture"}`
		secret   = `{"password":"x"}`
	)
	for _, tc := range []struct {
		name, media, body string
		limit             int
		want              audit.Hints
	}{
		{"exact fit", "application/json", document, len(document), 0},
		{"one byte over", "application/json", document, len(document) - 1, audit.HintCut},
		{"clipped text", "text/plain", strings.Repeat("a", 65), 64, audit.HintCut},
		{"withheld", "application/json", `{"name":"fixture"} trailing`, 1024, audit.HintWithheld},
		// Both replies look the same to the script, so both get the same hint.
		{"grown by redaction", "application/json", secret, len(secret), audit.HintCut},
		{"grown and over", "application/json", secret, len(secret) - 1, audit.HintCut},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx, hints := audit.WithHints(t.Context())
			resp, err := redactionResponse(tc.media, tc.body).ExecuteStructured(
				ctx, requestArgsForLocation(t, locationIssuer, tc.limit), []auth.Provider{&locationProvider{}},
			)
			if err != nil || resp.Truncated != (tc.want != 0) || hints.Value() != tc.want {
				t.Errorf("response = %+v (%v), hints = %b, want %b", resp, err, hints.Value(), tc.want)
			}
		})
	}
}
