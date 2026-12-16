package redact_test

import (
	"encoding/json"
	"encoding/xml"
	"net/http"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/redact"
)

func TestRedactBody_SelectionAndLimits(t *testing.T) {
	t.Parallel()

	r := redact.New()
	for _, tc := range []struct {
		name, media, body string
		cut               bool
	}{
		{"declared NDJSON", "application/x-ndjson", "{\"user\":1}\nnot JSON", false},
		{"declared JSON", "Application/JSON; charset=utf-8", `{"id":1} trailing`, false},
		{"declared XML", "text/xml", "<x></y>", false},
		{"declared YAML", "application/x-yaml", "x: [unfinished", false},
		{"invalid suffix type", "application/problem+json", "not JSON", false},
		{"cut declared", "application/json", "42", true},
		{"cut before JSON name", "text/plain", `{"value":"private"`, true},
		{"cut before YAML name", "", "- value: private\n  meta: host", true},
		{"cut inside malformed YAML", "", "- value: private\n  meta: [", true},
		{"cut XML", "", " <Root><Password>private", true},
		{"cut YAML sequence", "", "- --region\n- west", true},
		{"alias", "", "source: &pw private\npassword: *pw", false},
		{"flow alias", "", "x: {source: &pw private, password: *pw}", false},
		{"merge", "application/yaml", "defaults: &a {value: private}\nx: {<<: *a, name: DB_PASSWORD}", false},
		{"deep JSON", "", strings.Repeat("[", 150) + "0" + strings.Repeat("]", 150), false},
		{"deep fragment", "", "prefix " + strings.Repeat("[", 32<<10), false},
		{"failed fragments", "", strings.Repeat(`{"a":? `, 10), false},
		{"oversized YAML", "", "x: " + strings.Repeat("a", 1<<20), false},
		{"deep YAML", "text/yaml", strings.Repeat("[", 150) + "x" + strings.Repeat("]", 150), false},
		{"truncated string", "", `{"comment":"some ordinary text cut off here`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := r.RedactBody(
				tc.body,
				tc.media,
				tc.cut,
			); got.Text != withheldUnit || !got.Structured ||
				!got.Withheld {
				t.Errorf(
					"expected an omitted unit, got %.120q, structured=%t withheld=%t",
					got.Text,
					got.Structured,
					got.Withheld,
				)
			}
		})
	}
}

func TestRedactBody_JSONKeepsData(t *testing.T) {
	t.Parallel()

	const input = `{"value":[{"value":"private-1","Name":"DB_PASSWORD","name":"DB_HOST","value":"private-2"},` +
		`{"key":"api_key","VALUE":["private-3","private-4"]},{"name":"DB_HOST","value":"db.internal"}],` +
		`"nextPageToken":"cursor==","id":99999999999999999999,"ratio":1e999,"enabled":false,` +
		`"secret":{"secretKeyRef":{"name":"db-creds","key":"password"}},"token":null,` +
		`"errors":[{"password":123},{"password":false}],"n":1,"n":2}`
	const second = `{"ok":true,"kind":"ConfigMap","config.yaml":"name: DB_PASSWORD\nvalue: private-5\n"}`

	r := redact.New()
	got := r.RedactBody(input+"\n"+second, "application/json", false)
	first, last, ok := strings.Cut(got.Text, "\n")
	want := strings.NewReplacer(
		"private-1", "[REDACTED:credential-field]", "private-2", "[REDACTED:credential-field]",
		"private-3", "[REDACTED:credential-field]", "private-4", "[REDACTED:credential-field]",
	).Replace(input)
	if !ok || !got.Structured || got.Withheld || first != want || !json.Valid([]byte(last)) ||
		strings.Contains(last, "private-5") || !strings.Contains(last, "DB_PASSWORD") {
		t.Errorf("lost an object member or exposed a value in %s", got.Text)
	}
}

func TestRedactBody_XMLKeepsNamespaceAndData(t *testing.T) {
	t.Parallel()

	const public = `<?xml version="1.0"?><List><IsTruncated>false</IsTruncated><Name>a&amp;b</Name></List>`
	r := redact.New()
	if got := r.RedactBody(public, "application/xml", false); got.Text != public || !got.Structured {
		t.Fatalf("changed an ordinary response to %q", got.Text)
	}
	const input = `<s:List xmlns:s="urn:api" s:password="private-1" label="A &amp; B"><!--private-2-->` +
		`<s:SecretAccessKey><![CDATA[private-3]]><inner>private-4</inner></s:SecretAccessKey>` +
		`<s:IsTruncated>false</s:IsTruncated><s:NextContinuationToken>cursor==</s:NextContinuationToken></s:List>`
	got := r.RedactBody(input, "application/example+xml", false)
	var list struct {
		Label    string `xml:"label,attr"`
		Password string `xml:"urn:api password,attr"`
		Key      string `xml:"urn:api SecretAccessKey"`
		More     string `xml:"urn:api IsTruncated"`
		Next     string `xml:"urn:api NextContinuationToken"`
	}
	if err := xml.Unmarshal([]byte(got.Text), &list); err != nil || strings.Contains(got.Text, "private-") ||
		list.Key != "[REDACTED:credential-field]" || list.Password != list.Key || list.Label != "A & B" ||
		list.More != "false" || list.Next != "cursor==" {
		t.Fatalf("redacted XML = %q (%v)", got.Text, err)
	}
}

func TestRedactBody_YAMLKeepsReferences(t *testing.T) {
	t.Parallel()

	const input = `example: |
  ["unfinished
x: {password: private-1}
value: |
  - name: DB_PASSWORD
    value: |
      private-2
name: |
  "password": private-3
secret:
  secretName: public-reference
steps:
  - run: echo $PUBLIC
  - run: deploy --token private-4 --region us-east-1
args: [--password, private-5]
`
	got := redact.New().RedactBody(input, "application/vnd.example+yaml", false)
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(got.Text), &doc); err != nil || strings.Contains(got.Text, "private-") ||
		!strings.Contains(got.Text, "DB_PASSWORD") || !strings.Contains(got.Text, "public-reference") ||
		!strings.Contains(got.Text, "$PUBLIC") || !strings.Contains(got.Text, "--region us-east-1") {
		t.Fatalf("redacted YAML = %s (%v)", got.Text, err)
	}
}

func TestRedact_ProseAndHeaders(t *testing.T) {
	t.Parallel()
	r := redact.New()
	for _, input := range []string{
		"   \n", `func f() string { return "{" }`, "AccessDenied: token already expired",
		"Use Bearer <token> for this request.", "# README\n\n- first\n- second\n",
		"[client]\nregion=us-east-1\n", "build:\n\tgo build ./...\n",
		`test --no-password prompt`, "status == 2", "x = --option",
	} {
		got := r.RedactBody(input, "application/vnd.github.raw+json", false)
		if got.Withheld || got.Text != input {
			t.Errorf("damaged prose %q, got %q", input, got.Text)
		}
	}
	for _, input := range []string{
		`curl -H 'Authorization: Bearer private-1' -H 'Accept: text/plain' --region west`,
		`docker run -e DB_PASSWORD=private-2 --region west`,
		`app --region west --token "private-3`,
		`--region west --token private-4`,
		`west https%3A%2F%2Fuser%3Aprivate-5%40example.com%2Fdata`,
		`west https://user:private-6%40example.com/`,
		`west https://example.com?a=1&%70rivate_token%5B%5D=private-7&next=cursor`,
		`west https://example.com?a=1&ACCESS_TOKEN[x]=private-8&next=cursor`,
		"west\nAuthorization: Bearer private-9\r\nX: ok\r\n",
	} {
		if out := r.Redact(input); strings.Contains(out, "private-") || !strings.Contains(out, "west") {
			t.Errorf("Redact(%q) = %q", input, out)
		}
	}
	h := http.Header{"X-Config": []string{`{"password":"private-1","region":"west"}`}}
	r.RedactHeader(h)
	if got := h.Get("X-Config"); got != `{"password":"[REDACTED:credential-field]","region":"west"}` {
		t.Errorf("structured header = %s", got)
	}
}

func TestRedact_SharedQueryNamesAndTokenPrefixes(t *testing.T) {
	t.Parallel()
	r := redact.New()
	for _, key := range []string{"private_token", "access_token", "job_token", "feed_token", "rss_token"} {
		const rest = "&nextPageToken=cursor%2F%3D"
		prefix := "https://example.com/api?" + key + "="
		if got := r.Redact(prefix + "synthetic" + rest); got != prefix+"[REDACTED:credential-field]"+rest {
			t.Errorf("query %s = %q", key, got)
		}
	}
	for _, prefix := range []string{"glpat-", "gldt-", "glrt-", "glcbt-", "glptt-", "glagent-", "gloas-", "ABSK"} {
		if got := r.Redact(
			"read " + prefix + strings.Repeat("S", 40) + " here",
		); !strings.HasPrefix(got, "read [REDACTED:") ||
			!strings.HasSuffix(got, "] here") {
			t.Errorf("missed %s token in %q", prefix, got)
		}
	}
}

func TestRedact_SignedUnicodeNames(t *testing.T) {
	t.Parallel()
	for _, host := range []string{"ｃodeload.github.com", "codeload。github.com", "codeload．github.com", "code\u00adload.github.com", "%EF%BD%83odeload.github.com"} {
		url := "https://" + host + "/archive"
		for _, redactText := range []func(string) string{redact.NewMCP(auth.IsSignedRedirectHost).Redact, redact.NewSignedText(auth.IsSignedRedirectHost).Redact} {
			if got := redactText(url + "?ticket=private"); got != url+" [redacted Location data]" {
				t.Errorf("signed host %q became %q", host, got)
			}
		}
	}
}

func TestRedact_FlatValuesAndEmbeddedDocuments(t *testing.T) {
	t.Parallel()
	r := redact.New()
	for _, input := range []string{
		"DB_PASSWORD=prefix[1]sensitive-value\nregion=west",
		"API_TOKEN={\"public\":\"sensitive-value\"}\nregion=west",
		"app --token=prefix[1]sensitive-value --region west",
		"curl --header 'Authorization: Bearer [1]sensitive-value' https://west.example",
		"X-Trace: west\r\nAuthorization: [1]sensitive-value\r\n\r\n",
		"configuration:\n  service-token: sensitive-value\n  nextPageToken: west\n",
		"- --password\n- sensitive-value\n- --region\n- west\n",
		"['--password', 'sensitive-value', '--region', 'west']",
		`{"https://example.test/?sig=sensitive-value":"west"}`,
		`{"url":"https://example.test/o?private_token[1]=sensitive-value&region=west"}`,
		`{"message":"password=prefix[1]sensitive-value\nregion=west"}`,
	} {
		if out := r.Redact(input); strings.Contains(out, "sensitive-value") || !strings.Contains(out, "west") {
			t.Errorf("Redact(%q) = %q", input, out)
		}
	}
}

func TestRedact_UnicodeSignedURLs(t *testing.T) {
	t.Parallel()

	const hidden = " [redacted Location data]"
	const path = "https://codeload．github.com/o"
	for _, tc := range []struct{ input, want string }{
		{
			`{"url":"https://codeload\uff0egithub.com/o?one=codeload.github.com/o\u005d\u0020?zzq=fixture"}`,
			`{"url":"` + path + hidden + `"}`,
		},
		{
			`{"url":"https://codeload.github.com/o\u0020https://codeload．github.com/o?zzq=a\nsecretTAIL"}`,
			`{"url":"https://codeload.github.com/o ` + path + hidden + `"}`,
		},
		{
			`{"""codeload.github.com?\""codeload．github.com%3F\"codeload.github.com\\u003fQZ6X0Q`,
			`{"""codeload.github.com/` + hidden + `\""codeload．github.com/` + hidden + `\"codeload.github.com/` + hidden,
		},
		{hidden + "?zzq=fixture", hidden},
		{"https://ⓒodeload.github.com/o?zzq=fixture", "https://ⓒodeload.github.com/o" + hidden},
		{"½ｃodeload.github.com/o?zzq=fixture", "½ｃodeload.github.com/o" + hidden},
		{"℀ｃodeload.github.com/o#fixture", "℀ｃodeload.github.com/o" + hidden},
		{"https://ｃodeload.github.com.example/o?cursor=keep", "https://ｃodeload.github.com.example/o?cursor=keep"},
		{"https://other.example/codeload.github.com/o?cursor=keep", "https://other.example/codeload.github.com/o?cursor=keep"},
		{"https://other.example//codeload.github.com/o?cursor=keep", "https://other.example//codeload.github.com/o?cursor=keep"},
		{"//other.example/repos/codeload.github.com?cursor=keep", "//other.example/repos/codeload.github.com?cursor=keep"},
		{"https://other.example/" + path + "?zzq=fixture", "https://other.example/" + path + hidden},
		{"a=https://other.example/;b=//codeload.github.com/o?zzq=fixture", "a=https://other.example/;b=//codeload.github.com/o" + hidden},
		{
			`{"url":"https://codeload.github.com/o?x=1\nfixture","page":2}`,
			`{"url":"https://codeload.github.com/o` + hidden + `","page":2}`,
		},
	} {
		for _, filter := range []func(string) string{
			redact.NewMCP(auth.IsSignedRedirectHost).Redact,
			redact.NewSignedText(auth.IsSignedRedirectHost).Redact,
		} {
			if got := filter(tc.input); got != tc.want || filter(got) != got {
				t.Errorf("filter(%q) = %q, want %q and stable", tc.input, got, tc.want)
			}
		}
	}
}

func TestRedactBody_DocumentStreams(t *testing.T) {
	t.Parallel()

	r := redact.New()
	const stream = "{\"value\": \"private-1\", \"name\": \"DB_PASSWORD\"}\n{\"nextPageToken\": \"west\"}\n"
	want := strings.ReplaceAll(stream, "private-1", "[REDACTED:credential-field]")
	for _, media := range []string{"application/x-ndjson", "application/ndjson"} {
		if got := r.RedactBody(stream, media, false); !got.Structured || got.Withheld || got.Text != want {
			t.Errorf("%s = %+v", media, got)
		}
	}
	const manifest = "DB_PASSWORD=private-1\n---\nregion: west\n---\npassword: private-2\n"
	got := r.RedactBody(manifest, "application/yaml", false)
	if strings.Contains(got.Text, "private-") || !strings.Contains(got.Text, "region: west") ||
		strings.Count(got.Text, "---") != 2 {
		t.Errorf("YAML stream = %s", got.Text)
	}
}

func TestRedactBody_WorkflowMetadata(t *testing.T) {
	t.Parallel()

	const workflow = `name: Build
permissions:
  contents: read
  id-token: write
jobs:
  build:
    runs-on: ubuntu-latest
    env:
      GITHUB_TOKEN: ${{ secrets.REPO_TOKEN }}
      SESSION_TOKEN: ${{ steps.build-app.outputs.token }}
      DB_PASSWORD: private-1
      OTHER_TOKEN: ${{ secrets.TEST || 'private-3' }}
      id-token: private-4
    steps:
      - run: |
          if [ "$BUILD_LABEL" = "release" ]; then
            echo "${{ github.ref }}"
          fi
          deploy --region west --token private-2
`
	for _, r := range []*redact.Redactor{redact.New(), redact.NewMCP(auth.IsSignedRedirectHost)} {
		got := r.RedactBody(workflow, "application/vnd.github.raw+json", false)
		var doc struct {
			Permissions map[string]string
		}
		if err := yaml.Unmarshal([]byte(got.Text), &doc); err != nil || doc.Permissions["id-token"] != "write" ||
			strings.Contains(got.Text, "private-") || !strings.Contains(got.Text, "${{ secrets.REPO_TOKEN }}") ||
			!strings.Contains(got.Text, "${{ github.ref }}") || !strings.Contains(got.Text, "$BUILD_LABEL") ||
			!strings.Contains(
				got.Text,
				"steps.build-app.outputs.token",
			) || !strings.Contains(got.Text, "--region west") {
			t.Errorf("workflow = %s (%v)", got.Text, err)
		}
	}
}

// A parser can keep a label outside the ordinary string leaves. A raw token
// in that label still has to be hidden, even if changing it would break the document.
func TestRedactBody_TokenInDocumentMetadata(t *testing.T) {
	t.Parallel()
	r := redact.New()
	const pat = "ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	for _, test := range []struct{ media, body string }{
		{"application/xml", "<List><" + pat + ">note</" + pat + "></List>"},
		{"application/yaml", "region: &" + pat + " west\n"},
		{"application/yaml", "region: !" + pat + " west\n"},
	} {
		if got := r.RedactBody(test.body, test.media, false); !got.Withheld || got.Text != withheldUnit {
			t.Errorf("unexpected result for %s, withheld=%v", test.media, got.Withheld)
		}
	}
}

// These are prose fragments, so a JSON or YAML parser cannot supply the
// value's closing quote. Keep the following field in the original spelling.
func TestRedact_QuotedFieldInProse(t *testing.T) {
	t.Parallel()

	const mask = "[REDACTED:credential-field]"
	for _, tc := range []struct{ prefix, value, suffix string }{
		{`detail "password":"`, `private\"tail`, `", "region":"west"`},
		{`details "password":"`, "private\\\"\ntail", `", "region":"west"`},
		{`detail 'password':'`, `private\'tail`, `', 'region':'west'`},
		{`report "api_key":"`, `private'tail`, `" done`},
		{`report 'api_key':'`, `private"tail`, `' done`},
		{`detail \"password\":\"`, `private\\\"tail`, `\", \"region\":\"west\"`},
		{`detail \'token\':\'`, `private\\\'tail`, `\', \'region\':\'west\'`},
		{`note "token":"`, `private\\`, `" C:\Users\Public`},
		{`note \"token\":\"`, `private\\\\`, `\" C:\Users\Public`},
	} {
		input := tc.prefix + tc.value + tc.suffix
		if got := redact.New().Redact(input); got != tc.prefix+mask+tc.suffix {
			t.Errorf("Redact(%q) = %q", input, got)
		}
	}
}

func TestRedact_QuotedFieldInLogParsedAsYAML(t *testing.T) {
	t.Parallel()
	for _, suffix := range []string{"", "\nregion: west"} {
		const input = `log "password": "private\"tail"`
		const expected = `log "password": '[REDACTED:credential-field]'`
		if got := redact.New().Redact(input + suffix); got != expected+suffix {
			t.Errorf("Redact(%q) = %q", input+suffix, got)
		}
	}
}

// A single joined option in a configuration value is one argument. Its
// punctuation is data, even when it would end a word in a shell command.
func TestRedactBody_JoinedOption(t *testing.T) {
	t.Parallel()

	const input = `{"options":"--password=private-1\u0026tail","auth":"--api-key=private-2;tail",` +
		`"more":"--client-secret=private-3\u0020tail","args":["--no-token=private-4","west"],` +
		`"region":"west","nextPageToken":"--page-token=cursor","option":"--no-password"}`
	const want = `{"options":"--password=[REDACTED:credential-field]","auth":"--api-key=[REDACTED:credential-field]",` +
		`"more":"--client-secret=[REDACTED:credential-field]","args":["--no-token=[REDACTED:credential-field]","west"],` +
		`"region":"west","nextPageToken":"--page-token=cursor","option":"--no-password"}`
	for _, r := range []*redact.Redactor{redact.New(), redact.NewMCP(auth.IsSignedRedirectHost)} {
		if got := r.RedactBody(input, "application/json", false); got.Text != want || got.Withheld {
			t.Errorf("joined option = %s", got.Text)
		}
	}
}

// A response can pass through the audit and model redactors after the
// formatter has added the HTTP status line and headers.
func TestRedact_HTTPDumpKeepsWorkflow(t *testing.T) {
	t.Parallel()

	const headers = "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.github.raw+json\r\n"
	const workflow = "permissions:\n  id-token: write\nenv:\n  API_TOKEN: ${{ secrets.CI }}\n"
	const data = "  DB_PASSWORD: private-value\n"
	for _, r := range []*redact.Redactor{redact.New(), redact.NewMCP(auth.IsSignedRedirectHost)} {
		got := r.Redact(headers + "Set-Cookie: private-cookie\r\n\r\n" + workflow + data)
		want := headers + "Set-Cookie: [REDACTED:header]\r\n\r\n" + workflow + "  DB_PASSWORD: '[REDACTED:credential-field]'\n"
		if got != want || r.Redact(got) != got {
			t.Errorf("dump = %q, want %q", got, want)
		}
	}
}

func TestRedact_MarkdownKeepsGuide(t *testing.T) {
	t.Parallel()

	const doc = "# Getting started\n\n```bash\nexport X_API_KEY=private-1\n```\n\n" +
		"Use `Bearer <token>` in the example.\n\n## YAML\n\n```yaml\nconfig:\n  api_key: private-2\n  region: west\n" +
		"env:\n  - value: private-3\n    name: DB_PASSWORD\n```\n\nRead <https://example.com>.\n"
	for _, prefix := range []string{"", "<p>Guide</p>\n\n"} {
		r := redact.New()
		got := r.Redact(prefix + doc)
		if !strings.HasPrefix(got, prefix+"# Getting started") || !strings.Contains(got, "region: west") ||
			!strings.Contains(got, "`Bearer <token>`") ||
			strings.Contains(got, "private-") ||
			!strings.HasSuffix(got, "Read <https://example.com>.\n") ||
			r.Redact(got) != got {
			t.Errorf("guide = %q", got)
		}
	}
}

func TestRedact_AssignmentBeginningWithEquals(t *testing.T) {
	t.Parallel()

	const input = "DB_PASSWORD==private\nAPI_TOKEN===private\nexport DB_PASSWORD==private\npassword == public"
	const want = "DB_PASSWORD=[REDACTED:credential-field]\nAPI_TOKEN=[REDACTED:credential-field]\n" +
		"export DB_PASSWORD=[REDACTED:credential-field]\npassword == public"
	if got := redact.New().Redact(input); got != want {
		t.Errorf("assignments = %q, want %q", got, want)
	}
}

func TestRedact_CommandContainers(t *testing.T) {
	t.Parallel()

	for _, input := range []string{
		`["bash","-c","declare -a args=(--password private-value); declare -p args","west"]`,
		`["bash","-c","args=(--token private-value)","west"]`,
		`note <password>{"a":"private-value"}</password> west`,
		`run --password {"a":"private-value"} --region west`,
		`run --password '{"a":"private-value"}' --region west`,
		`docker run -e DB_PASSWORD='{"a":"private-value"}' --region west`,
		`run --password={"field":"private-value","token":"private-token"} --region west`,
		`note <secret>["private-value","public-name"]</secret> west`,
		`{"message":"run --token {\"x\":\"private-value\"} --region west"}`,
	} {
		r := redact.New()
		got := r.Redact(input)
		if strings.Contains(got, "private-") || !strings.Contains(got, "west") || r.Redact(got) != got {
			t.Errorf("Redact(%q) = %q", input, got)
		}
	}
}

func TestRedact_XMLMetadata(t *testing.T) {
	t.Parallel()

	const doc = "\ufeff" + `<r xmlns:token="urn:list"><token:Name>west</token:Name><Password>private-value</Password></r>`
	for _, media := range []string{"application/xml", ""} {
		got := redact.New().RedactBody(doc, media, false)
		var names struct {
			Name string `xml:"urn:list Name"`
		}
		if err := xml.Unmarshal([]byte(got.Text), &names); err != nil || names.Name != "west" ||
			strings.Contains(got.Text, "private-value") || !got.Structured {
			t.Errorf("%q returned %q, err %v", media, got.Text, err)
		}
	}
	for _, doc := range []string{
		`<root xmlns="https://u:p@example.com"><Name>west</Name></root>`,
		`<r xmlns:t="https://e.test/?sig=private-value"><t:Name>west</t:Name></r>`,
		"outside<root/>",
	} {
		if got := redact.New().RedactBody(doc, "application/xml", false); !got.Withheld {
			t.Errorf("unsafe namespace or exterior data = %q", got.Text)
		}
	}
}

func TestRedact_YAMLRewrittenKeys(t *testing.T) {
	t.Parallel()

	const first = "'--password=private-first': west\n"
	const second = "'--password=private-second': east\n"
	const distinct = "'--token=private-second': east\n"
	r := redact.New()
	if got := r.RedactBody(first+second, "application/yaml", false); !got.Withheld {
		t.Fatalf("colliding YAML keys = %q", got.Text)
	}
	got := r.RedactBody(first+distinct, "application/yaml", false)
	var values map[string]string
	if err := yaml.Unmarshal(
		[]byte(got.Text),
		&values,
	); err != nil || len(values) != 2 ||
		strings.Contains(got.Text, "private-") {
		t.Errorf("rewritten mapping = %q (%v)", got.Text, err)
	}
}

func TestRedact_MarkdownCredentialBlock(t *testing.T) {
	t.Parallel()

	const example = "```text\nprivate-value\n```\n"
	const independent = "## Region\n```yaml\nregion: west\n```\n"
	for _, label := range []string{
		"password:\n", "  'API_KEY': \n\n", "- name: DB_PASSWORD\n  value:\n", "Authorization:\n", "API_TOKEN=\n",
	} {
		for _, r := range []*redact.Redactor{redact.New(), redact.NewMCP(auth.IsSignedRedirectHost)} {
			if got := r.Redact(label + example); strings.Contains(got, "private-value") {
				t.Errorf("unmasked fenced value in %q", got)
			}
			got := r.Redact(label + example + independent)
			if strings.Contains(got, "private-value") || !strings.Contains(got, independent) || r.Redact(got) != got {
				t.Errorf("label %q returned %q", label, got)
			}
		}
	}
}

func TestRedact_MarkdownWrappedCredentials(t *testing.T) {
	t.Parallel()

	const example = "\n```text\nplanted-value\n```\n"
	const public = "\n\n## Region\n```yaml\nregion: west\n```\n"
	for _, wrapped := range []string{
		"note <password>" + example + "</password>",
		"note <password>\n```json\n{\"x\":\"planted-value\"}\n```\n</password>",
		"note \"password\": \"" + example + "\"",
		"note <password>planted-first" + example + "planted-last</password>",
		"note <token>" + example + example + "</token>",
		"-----BEGIN PRIVATE KEY-----" + example + "-----END PRIVATE KEY-----",
	} {
		for _, r := range []*redact.Redactor{redact.New(), redact.NewMCP(auth.IsSignedRedirectHost)} {
			got := r.Redact(wrapped + public)
			if strings.Contains(got, "planted-") || !strings.HasSuffix(got, public) || r.Redact(got) != got {
				t.Errorf("wrapped credential = %q", got)
			}
		}
	}
}

func TestRedact_MarkdownKeepsTypedSiblings(t *testing.T) {
	t.Parallel()

	const workflow = "```yaml\npermissions:\n  \"id-token\": \"write\"\n" +
		"env:\n  \"DB_PASSWORD\": \"${{ secrets.DATABASE }}\"\n```\n"
	const guide = "note <password>\n```text\nplanted-value\n```\n</password>\n\n"
	for _, r := range []*redact.Redactor{redact.New(), redact.NewMCP(auth.IsSignedRedirectHost)} {
		got := r.Redact(guide + workflow)
		if strings.Contains(got, "planted-") || !strings.HasSuffix(got, workflow) {
			t.Errorf("guide = %q", got)
		}
	}
}
