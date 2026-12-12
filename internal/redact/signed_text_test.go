package redact_test

import (
	"testing"

	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/redact"
)

// backslash is built from its code point so no tool or editor decodes the
// JSON escapes these rows depend on.
const backslash = string(rune(92))

type signedTextRow struct {
	name, in, want string
}

func runSignedTextRows(t *testing.T, rows []signedTextRow) {
	t.Helper()

	text := redact.NewSignedText(auth.IsSignedRedirectHost)
	legacy := redact.New()
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			t.Parallel()

			want := row.want
			if want == "" {
				want = row.in
			}
			if got := text.Redact(legacy.Redact(row.in)); got != want {
				t.Errorf("got  %q\nwant %q", got, want)
			}
		})
	}
}

func TestSignedText_AuditRows(t *testing.T) {
	t.Parallel()

	const hidden = " [redacted Location data]"
	escapedKey := `"` + backslash + `u0070assword"`
	runSignedTextRows(t, []signedTextRow{
		{
			name: "unicode-escaped key after URL",
			in:   `x https://codeload.github.com/o/r/tar.gz/main?token=fixture-opaque,{` + escapedKey + `:"fixture-secret"}`,
			want: `x https://codeload.github.com/o/r/tar.gz/main` + hidden + escapedKey +
				`:"[REDACTED:credential-field]"}`,
		},
		{
			name: "structured JSON",
			in:   `{"status":302,"headers":{"Location":["https://codeload.github.com/o/r/tar.gz/main?token=fixture-opaque"]}}`,
			want: `{"status":302,"headers":{"Location":["https://codeload.github.com/o/r/tar.gz/main` + hidden + `"]}}`,
		},
		{
			name: "escaped JSON",
			in:   `{"Location":"https:\/\/codeload.github.com\/o\/r?token=fixture-a&sig=fixture-b"}`,
			want: `{"Location":"https:\/\/codeload.github.com\/o\/r` + hidden + `"}`,
		},
		{
			name: "response dump",
			in:   "HTTP/1.1 302 Found\r\nLocation: https://codeload.github.com/o/r/tar.gz/main?token=fixture-opaque\r\n\r\n",
			want: "HTTP/1.1 302 Found\r\nLocation: https://codeload.github.com/o/r/tar.gz/main" + hidden + "\r\n\r\n",
		},
		{
			name: "pagination Location",
			in:   "Location: https://example.com/items?page=2&cursor=abc#x",
		},
		{
			name: "two lines with labels",
			in: "https://codeload.github.com/o/r?token=fixture-one archive label\r\n" +
				"https://release-assets.githubusercontent.com/x?token=fixture-two second label\r\n",
			want: "https://codeload.github.com/o/r" + hidden + " archive label\r\n" +
				"https://release-assets.githubusercontent.com/x" + hidden + " second label\r\n",
		},
		{
			name: "label in a JSON string",
			in:   `{"message":"https://codeload.github.com/o/r?token=fixture-opaque archive label","status":302}`,
			want: `{"message":"https://codeload.github.com/o/r` + hidden + ` archive label","status":302}`,
		},
		{
			name: "headers across lines",
			in:   "{\"headers\":{\"Content-Type\":[\"application/json\",\n\"text/plain\"]}}",
		},
	})
}

// TestSignedText_RecordedLimit pins accepted limit 7 in the redaction design.
// These rows record a known limit, not wanted behavior: a signed URL ends at
// raw whitespace, so what follows it stays readable.
func TestSignedText_RecordedLimit(t *testing.T) {
	t.Parallel()

	runSignedTextRows(t, []signedTextRow{
		{name: "space in path", in: "https://codeload.github.com/release candidate?token=fixture-opaque"},
		{
			name: "space in query",
			in:   "https://codeload.github.com/o/r?a=demo extra&token=fixture-opaque",
			want: "https://codeload.github.com/o/r [redacted Location data] extra&token=fixture-opaque",
		},
		{name: "line break before query", in: "https://codeload.github.com/o/r\n?token=fixture-opaque"},
	})
}
