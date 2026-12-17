package redact_test

import (
	"strconv"
	"strings"
	"testing"

	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/redact"
)

func TestWrappedUserinfo(t *testing.T) {
	t.Parallel()
	const start = "https%3A%2F%2F"
	const clean = start + "redacted-userinfo@host%2Fx"
	for _, r := range []*redact.Redactor{redact.New(), redact.NewSignedText(auth.IsSignedRedirectHost), redact.NewMCP(auth.IsSignedRedirectHost)} {
		for _, delim := range []string{"%252F", "%253F", "%2523", "%2520", "%255C", "%2522"} {
			in := start + "u%3Aab" + delim + "cd%40host%2Fx"
			assertRedaction(t, r.Redact, "x="+in, "x="+clean)
			assertRedaction(t, r.Redact, `{"url":"`+in+`"}`, `{"url":"`+clean+`"}`)
		}
		for _, tt := range []struct{ in, want string }{
			{"https%3A//u%3Apass%40host/x", "https%3A//redacted-userinfo@host/x"},
			{`{"url":"https%3A\/\/u%3Apass%40host"}`, `{"url":"https%3A//redacted-userinfo@host"}`},
			{"https:/u:p@h%2F%2Fa%40b", "https:/redacted-userinfo@h%2F%2Fa%40b"},
			{"q=a%2F%2Fjohn%40example.com", "q=a%2F%2Fjohn%40example.com"},
			{"//u:p@h.test/x", "//redacted-userinfo@h.test/x"},
			{"https://other.example//codeload.github.com/r?cursor=keep", "https://other.example//codeload.github.com/r?cursor=keep"},
			{start + "h.test%3A443%2Fa%40b.test", withheldUnit},
			{start + "u%3Apass@host%2Fx", clean},
			{"https%253A%252F%252Fu%253Apass%2540host%252Fx", withheldUnit},
			{"https://h.test/path//a@b.test", "https://h.test/path//a@b.test"},
		} {
			assertRedaction(t, r.Redact, tt.in, tt.want)
		}
	}
}

func TestSignedLinkBoundaries(t *testing.T) {
	t.Parallel()
	const hidden = " [redacted Location data]"
	const path = "https://codeload.github.com/r"
	const wrapped = "https%3A%2F%2Fcodeload.github.com%2Fo"
	for _, filter := range []func(string) string{redact.NewSignedText(auth.IsSignedRedirectHost).Redact, redact.NewMCP(auth.IsSignedRedirectHost).Redact} {
		for _, tt := range []struct{ in, want string }{
			{`stray " {"url":"https:\/\/code\u006coad.github.com\/r\u003fzzq=CANARY","page":2}`, `stray " {"url":"` + path + hidden + `","page":2}`},
			{`"{"url":"https://codeload\u002egithub.com/r?zzq=CANARY"}`, `"{"url":"` + path + hidden + `"}`},
			{wrapped + "%3Fzzq%3Dabc%27CANARY", wrapped + hidden},
			{wrapped + "?zzq%3Dabc%09CANARY", wrapped + hidden},
			{wrapped + "#zzq%3Dabc%09CANARY", wrapped + hidden},
			{wrapped + "%2523data%252Frelease%3Fzzq%3DCANARY", wrapped + "%2523data%252Frelease" + hidden},
			{"next=" + wrapped + "%3Fzzq%3DCANARY keep", "next=" + wrapped + hidden + " keep"},
			{path + "%3Fzzq%3Dabc%20CANARY", path + hidden},
			{path + "?", path + hidden},
			{"https://codeload．github．com?zzq=CANARY", "https://codeload．github．com/" + hidden},
			{path + "?zzq=CANARY\u2028archive", path + hidden},
			{"https://example.com/items?page=codeload.github.com", "https://example.com/items?page=codeload.github.com"},
		} {
			assertRedaction(t, filter, tt.in, tt.want)
		}
		for _, gap := range []string{"\t", "\r", "\n", "\r\n"} {
			for _, val := range []string{"pre" + gap + "CANARY", "pre" + gap + `\CANARY`} {
				assertRedaction(t, filter, "?sig="+val, "?sig=[REDACTED:signed-url-signature]")
			}
			assertRedaction(t, filter, "?si"+gap+"g=CANARY", "?sig=[REDACTED:signed-url-signature]")
			host := strings.Replace(path, "codeload", "code"+gap+"load", 1)
			assertRedaction(t, filter, host+"?zzq=CANARY", host+hidden)
			assertRedaction(t, filter, path+gap+"?zzq=CANARY", path+gap+hidden)
			assertRedaction(t, filter, path+"?zzq=a"+gap+"CANARY", path+hidden)
		}
	}
}

func TestJSONEscapesStayWhole(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		`{"x":"\ud83d\ude0eyJfoo.eyJbar","p":1}`: `{"x":"[REDACTED:unparsed]","p":1}`,
		`{"x":"\\u0eyJfoo.eyJbar","p":1}`:        `{"x":"\\u0[REDACTED:jwt]","p":1}`,
		`{"password":"[REDACTED:jwt]tail"}`:      `{"password":"[REDACTED:credential-field]"}`,
	} {
		assertRedaction(t, redact.New().Redact, in, want)
	}
}

func TestQuotedCurlOptions(t *testing.T) {
	t.Parallel()
	const keep = " -H 'Accept: application/json' --region west"
	for _, r := range []*redact.Redactor{redact.New(), redact.NewMCP(auth.IsSignedRedirectHost)} {
		for _, tt := range []struct{ in, want string }{
			{`'-HAuthorization: Basic private-canary'`, `-H[REDACTED:header]`},
			{`"-HAuthorization: Basic private canary"tail`, `-H[REDACTED:header]`},
			{`'--header=X-Test: Bearer pre'"tail"`, `--header=[REDACTED:header]`},
			{`"--header=Cookie: private canary"`, `--header=[REDACTED:header]`},
			{`'-H' 'Authorization: Basic private'`, `'-H' [REDACTED:header]`},
			{`"--header" "Cookie: private"tail`, `"--header" [REDACTED:header]`},
			{`'-HAccept: text/plain'`, `'-HAccept: text/plain'`},
		} {
			input, want := "curl "+tt.in+keep, "curl "+tt.want+keep
			assertRedaction(t, r.Redact, input, want)
			assertRedaction(t, r.Redact, jsonString(input), jsonString(want))
		}
	}
}

func TestCurlHeaderWords(t *testing.T) {
	t.Parallel()
	r := redact.New()
	for _, field := range []string{`api-host: west`, `example: "curl -H 'Accept: text/plain'"`} {
		in := field + `, password: example`
		for _, doc := range []string{"{" + in + "}", "cfg: {" + in + "}"} {
			assertRedaction(
				t,
				r.Redact,
				doc,
				strings.Replace(doc, "password: example", "password: '[REDACTED:credential-field]'", 1),
			)
		}
	}
	const keep = " -H 'Accept: application/json' --region west"
	for _, flag := range []string{"-H ", "-H", "--header ", "--header="} {
		for _, arg := range []string{
			`"Authorization: Bearer pre"CANARY`, `'X-Test: Token pre'"CANARY"`,
			`Private-Token:preCANARY`, `Authorization: Bearer preCANARY`,
			`'X-Test: Bot pre'CANARY`, `"Cookie: [REDACTED:header]"CANARY`,
			`"X-Other: Basic pre"CANARY`, `X-Test: Bearer preCANARY`,
		} {
			input := "curl " + flag + arg + keep
			want := "curl " + flag + "[REDACTED:header]" + keep
			assertRedaction(t, r.Redact, input, want)
			assertRedaction(t, r.Redact, jsonString(input), jsonString(want))
		}
	}
	assertRedaction(t, r.Redact, `["curl","-H","X-Token: Bot CANARY","--header","Accept: text/plain"]`,
		`["curl","-H","[REDACTED:header]","--header","Accept: text/plain"]`)
}

func TestYAMLHeaderLikeKeys(t *testing.T) {
	t.Parallel()
	for _, r := range []*redact.Redactor{redact.New(), redact.NewMCP(auth.IsSignedRedirectHost)} {
		assertRedaction(t, r.Redact, `curl '-HAuthorization: Basic private-canary' --region west`,
			`curl -H[REDACTED:header] --region west`)
		assertRedaction(t, r.Redact, `curl -H 'X.Example: Basic private' --region west`,
			`curl -H [REDACTED:header] --region west`)
		assertRedaction(t, r.Redact, `{ "-HAccept: x": 1, password: sibling-canary }`,
			`{"-HAccept: x": 1, password: '[REDACTED:credential-field]'}`)
		assertRedaction(t, r.Redact, `"-HAccept: x": {password: sibling-canary}`,
			`"-HAccept: x": {password: '[REDACTED:credential-field]'}`)
	}
}

func TestYAMLFieldBoundaries(t *testing.T) {
	t.Parallel()
	const mask = "'[REDACTED:credential-field]'"
	for _, r := range []*redact.Redactor{redact.New(), redact.NewMCP(auth.IsSignedRedirectHost)} {
		declared := func(text string) string { return r.RedactBody(text, "application/yaml", false).Text }
		for _, tc := range []struct{ in, want string }{
			{"{ -HAuthorization: private-canary }", "{-HAuthorization: " + mask + "}"},
			{
				"{--header=Cookie: private, -HAccept: text/plain, password: sibling}",
				"{--header=Cookie: " + mask + ", -HAccept: text/plain, password: " + mask + "}",
			},
			{"args: {-H X-Test: Basic private, region: west}", "args: {-H X-Test: " + mask + ", region: west}"},
			{"args: {-H X.Example: Bot private, region: west}", "args: {-H X.Example: " + mask + ", region: west}"},
			{"example: |\n  [\"unfinished\nx: {password: private}\n", "example: |\n  [\"unfinished\nx: {password: " + mask + "}\n"},
			{"x: '\n  {public: \"\n'\ny: {password: private}\nz: '\"}'\n", "x: ' {public: \" '\ny: {password: " + mask + "}\nz: '\"}'\n"},
			{"name: |\n  \"password\": private\n", "name: |\n  \"password\": " + mask + "\n"},
			{"value: |\n  \"password\": private\n", "value: |\n  \"password\": " + mask + "\n"},
			{
				"value: |\n  - name: DB_PASSWORD\n    value: |\n      private\n",
				"value: |\n  - name: DB_PASSWORD\n    value: " + mask + "\n",
			},
		} {
			assertRedaction(t, r.Redact, tc.in, tc.want)
			assertRedaction(t, declared, tc.in, tc.want)
		}
	}
}

func TestPEMBoundaries(t *testing.T) {
	t.Parallel()
	const begin = "-----BEGIN RSA PRIVATE KEY-----"
	const end = "-----END RSA PRIVATE KEY-----"
	const mark = "[REDACTED:pem-private-key]"
	const b64 = "LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0tCgABAgMEBQYHCAkKCwwNDg8QERIT"
	const hidden = "[REDACTED:base64-pem]"
	r := redact.New()
	for _, tc := range []struct{ in, want string }{
		{begin + "\nComment: \"" + end + "\", b\n\nQ0FOQVJZ\n" + end, mark},
		{begin + "\nQ0FOQVJZ", mark},
		{"AKIA0123456789ABCDEF" + begin + "Q0FOQVJZ" + end, "[REDACTED:aws-access-key-id]" + mark},
		{b64 + "\n" + b64[:32] + "\nQ0FOQVJZ\nCg==", hidden},
		{b64 + `\n` + b64[:28] + `\t\nQ0FOQVJZCg==`, hidden},
		{b64 + "Cg==\nOK\nname: value\n", hidden + "\nOK\nname: value\n"},
	} {
		assertRedaction(t, r.Redact, tc.in, tc.want)
		doc := func(value string) string {
			return `{"k":` + jsonString(value) + `,"n":1}`
		}
		assertRedaction(t, r.Redact, doc(tc.in), doc(tc.want))
	}
	assertRedaction(t, r.Redact, `{"k":"-----BEGIN PRIVATE KEY-----"Q0FOQVJZ-----END PRIVATE KEY-----`, withheldUnit)
}

func BenchmarkQuotedPEM(b *testing.B) {
	for _, n := range []int{100, 1000, 10000} {
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			s := strings.Repeat(`"-----BEGIN PRIVATE KEY-----" `, n)
			r := redact.New()
			b.SetBytes(int64(len(s)))
			b.ReportAllocs()
			for b.Loop() {
				r.Redact(s)
			}
		})
	}
}

func TestSignedHostInPath(t *testing.T) {
	t.Parallel()
	const host = "https://other.example/"
	const suffix = "codeload.github.com/r"
	const hidden = " [redacted Location data]"
	for _, r := range []*redact.Redactor{redact.NewSignedText(auth.IsSignedRedirectHost), redact.NewMCP(auth.IsSignedRedirectHost)} {
		for _, segment := range []string{
			"repo;", "repo+", "repo~", "repo!", "repo%3B", "repo@", "repo%3F", "repo%23", "repo%20", "repo%28",
		} {
			for _, gap := range []string{"", "/", "//", "/nested;", "%2F/", "/%2F"} {
				link := host + segment + gap + suffix + "?cursor=keep"
				assertRedaction(t, r.Redact, link, link)
			}
		}
		for _, prefix := range []string{host + "repo:/", `http:\\other.example//`, "//other.example/nested%3B"} {
			link := prefix + suffix + "?cursor=keep"
			assertRedaction(t, r.Redact, link, link)
		}
		assertRedaction(t, r.Redact, `http:\\`+suffix+"?ticket=demo", `http:\\`+suffix+hidden)
		for _, scheme := range []string{"https%3A%2F%2F", "https%3A//", "https:%2F/", "https:/%2F"} {
			encoded := scheme + "other.example%2Frepo%3Fnext%3Dcodeload.github.com%2Fr"
			assertRedaction(t, r.Redact, encoded+"%3Fticket%3Ddemo", encoded+hidden)
		}
		for _, prefix := range []string{
			"repo;https://", "repo;/https:/", "repo;/https://", "repo;/https%3A%2F%2F", ";url=//", "?next=//",
			"repo%3Fhttps://", "repo%23next=//", "repo%3F?next=", "repo%23#next=",
			"repo%20https%3A/%2F", "repo%20next%3D%2F%2F", "repo](//",
		} {
			link := host + prefix + suffix
			assertRedaction(t, r.Redact, link+"?ticket=demo", link+hidden)
		}
	}
}
