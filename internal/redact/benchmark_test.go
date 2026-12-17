package redact_test

import (
	"strings"
	"testing"

	"github.com/cynative/cynative/internal/redact"
)

// BenchmarkRedact exercises roughly 32 KiB units at the default response limit.
func BenchmarkRedact(b *testing.B) {
	const size = 32 << 10
	repeat := func(s string) string { return strings.Repeat(s, (size-2)/len(s)) }
	const item = `{"name":"DB_PASSWORD","value":"test-value","region":"us-east-1","nextPageToken":"cursor"},`
	r := redact.New()
	for _, tc := range []struct{ name, input string }{
		{"JSON", "[" + strings.TrimSuffix(repeat(item), ",") + "]"},
		{"YAML", repeat("- name: DB_PASSWORD\n  value: test-value\n- name: DB_HOST\n  value: db.example\n")},
		{"XML", "<List>" + repeat("<Entry><Token>test-value</Token><Name>public</Name></Entry>") + "</List>"},
		{"prose", repeat("The service received a request for the next page.\n")},
		{"brackets", repeat("[")},
		{"options", "[" + strings.TrimSuffix(repeat(`"sh","-o",`), ",") + "]"},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(tc.input)))
			for b.Loop() {
				r.Redact(tc.input)
			}
		})
	}
}
