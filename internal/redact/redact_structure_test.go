package redact_test

import (
	"strconv"
	"strings"
	"testing"

	"github.com/cynative/cynative/internal/redact"
)

// TestRedact_StructuredCredentialShapes pins the exact output for the shapes the
// line and key regexes alone missed (#401): a YAML pair with a comment or another
// field between its members, a multi-line YAML value, a JSON name spelled with
// escapes or repeated, a credential flag inside a shell command string, and a
// flag value that itself starts with "--". Each case also checks that a second
// pass changes nothing.
func TestRedact_StructuredCredentialShapes(t *testing.T) {
	t.Parallel()

	const field = "[REDACTED:credential-field]"

	pat := "ghp_" + strings.Repeat("a", 36)
	// deep is a command six shells deep with no credential flag in it; it should stay readable.
	deep := "x --"
	for range 6 {
		deep = "sh -c '" + strings.ReplaceAll(deep, "'", `'\''`) + "'"
	}
	checkRedactions(t, redact.New().Redact, []redactionCase{
		{
			name: "yaml pair with a comment on the name line",
			in:   "- name: DB_PASSWORD # db password\n  value: hunter2\n",
			want: "- name: DB_PASSWORD\n  value: '[REDACTED:credential-field]'\n",
		},
		{
			name: "yaml value name pair with a comment on the name line",
			in:   "- value: hunter2\n  name: 'DB_PASSWORD' # db\r\n",
			want: "- value: '[REDACTED:credential-field]'\r\n  name: 'DB_PASSWORD'\r\n",
		},
		{
			name: "yaml pair with a comment line and a field between",
			in:   "env:\n  - name: DB_PASSWORD\n    # from vault\n    type: PLAINTEXT\n    value: hunter2\n  - name: DB_HOST\n    value: db\n",
			want: "env:\n" +
				"  - name: DB_PASSWORD\n" +
				"    type: PLAINTEXT\n" +
				"    value: '[REDACTED:credential-field]'\n" +
				"  - name: DB_HOST\n" +
				"    value: db\n",
		},
		{
			name: "yaml pair in a mapping that is not a sequence item",
			in:   "secretEnv:\n  name: API_KEY\n  value: k3y\nother: x\n",
			want: "secretEnv:\n  name: API_KEY\n  value: '[REDACTED:credential-field]'\nother: x\n",
		},
		{
			name: "yaml pair with a block scalar value",
			in:   "- name: DB_PASSWORD\n  value: |\n    hunter2\n    more\n- name: DB_HOST\n  value: db\n",
			want: "- name: DB_PASSWORD\n  value: '[REDACTED:credential-field]'\n- name: DB_HOST\n  value: db\n",
		},
		{
			name: "yaml value name pair with a block scalar value",
			in:   "- value: >-\n    hunter2\n  name: DB_PASSWORD\n",
			want: "- value: '[REDACTED:credential-field]'\n  name: DB_PASSWORD\n",
		},
		{
			name: "yaml pair with a quoted value continued at a lower indent",
			in:   "- value: \"first\nTAIL\"\n  name: DB_PASSWORD\n",
			want: "- value: '[REDACTED:credential-field]'\n  name: DB_PASSWORD\n",
		},
		{
			name: "yaml block scalar with trailing blank line",
			in:   "  token: >-\n    a\n\n    b\n\n  public: x\n",
			want: "token: '[REDACTED:credential-field]'\npublic: x\n",
		},
		{
			name: "yaml block scalar crlf",
			in:   "password: |\r\n  a\r\n  b\r\nx: y\r\n",
			want: "password: '[REDACTED:credential-field]'\r\nx: y\r\n",
		},
		{
			name: "yaml double quoted value continued at the root",
			in:   "password: \"first\\\" \nTAIL\"\nnext: keep\n",
			want: "password: '[REDACTED:credential-field]'\nnext: keep\n",
		},
		{
			name: "yaml single quoted value continued",
			in:   "  db_password: 'it''s\n    more' # c\n  x: y\n",
			want: "db_password: '[REDACTED:credential-field]'\nx: y\n",
		},
		{
			name: "yaml unclosed quote runs to the end of content",
			in:   "x: y\npassword: \"first\n  second\nnext: keep\n",
			want: withheldUnit,
		},
		{
			name: "yaml quoted value with lines after the closing quote",
			in:   "password: \"\"\n 00\nx: y\n",
			want: withheldUnit,
		},
		{
			name: "yaml plain value continued",
			in:   "- password: abc\n    def\n  x: y\n",
			want: "- password: '[REDACTED:credential-field]'\n  x: y\n",
		},
		{
			name: "yaml value on the next line",
			in:   "password:\n  hunter2\nx: y\n",
			want: "password: '[REDACTED:credential-field]'\nx: y\n",
		},
		{
			name: "yaml continued value after a token label",
			in:   "password: " + pat + "\n  tail\n",
			want: "password: '[REDACTED:credential-field]'\n",
		},
		{
			name: "yaml block scalar swallows a credential key inside it",
			in:   "password: |\n  first\n  api_key: |\n    tail\npublic: keep\n",
			want: "password: '[REDACTED:credential-field]'\npublic: keep\n",
		},
		{
			name: "yaml value on the next line after a blank line",
			in:   "password: # c\n\n  hunter2\nx: y\n",
			want: "password: '[REDACTED:credential-field]'\nx: y\n",
		},
		{
			name: "yaml pair with a nested mapping before the value",
			in:   "- name: DB_PASSWORD\n  meta:\n    a: b\n  value: x\n",
			want: "- name: DB_PASSWORD\n  meta:\n    a: b\n  value: '[REDACTED:credential-field]'\n",
		},
		{
			name: "yaml value name pair with a nested mapping between",
			in:   "- value: x\n  meta:\n    a: b\n  name: DB_PASSWORD\n",
			want: "- value: '[REDACTED:credential-field]'\n  meta:\n    a: b\n  name: DB_PASSWORD\n",
		},
		{
			name: "ambiguous multiline YAML quoting",
			in:   "0: \"\ntoken:\n 0ApikeY:\"",
			want: "0: '[REDACTED:unparsed]'",
		},
		{
			name: "yaml pair inside a block scalar",
			in:   "data:\n  config.yaml: |\n    - name: DB_PASSWORD\n      value: synthetic-secret\n",
			want: "data:\n" +
				"  config.yaml: |\n" +
				"    - name: DB_PASSWORD\n" +
				"      value: '[REDACTED:credential-field]'\n",
		},
		{
			name: "yaml pair with an indented comment line between",
			in:   "- name: DB_PASSWORD\n    # comment\n  value: synthetic-secret\n",
			want: "- name: DB_PASSWORD\n  value: '[REDACTED:credential-field]'\n",
		},
		{
			name: "yaml value on the next line after a comment line",
			in:   "password:\n# comment\n  synthetic-secret\nnext: public\n",
			want: "password: '[REDACTED:credential-field]'\nnext: public\n",
		},
		{
			name: "yaml quoted value starting on the next line",
			in:   "password:\n  \"first\nsynthetic-tail\"\nnext: public\n",
			want: "password: '[REDACTED:credential-field]'\nnext: public\n",
		},
		{
			name: "yaml block scalar with a line starting with a hash",
			in:   "password: |\n  a\n  # b\nx: y\n",
			want: "password: '[REDACTED:credential-field]'\nx: y\n",
		},
		{
			name: "yaml continued value after a placeholder",
			in:   "password: [REDACTED:jwt]\n  tail\n",
			want: withheldUnit,
		},
		{
			name: "yaml block scalar after an anchor",
			in:   "password: &pw |\n  # synthetic-secret\nnext: public\n",
			want: "password: &pw '[REDACTED:credential-field]'\nnext: public\n",
		},
		{
			name: "yaml quoted value after a tag",
			in:   "password: !!str \"first\nsynthetic-tail\"\nnext: public\n",
			want: "password: '[REDACTED:credential-field]'\nnext: public\n",
		},
		{
			name: "yaml pair value with an anchor",
			in:   "- name: DB_PASSWORD\n  value: &pw |\n    # s\n",
			want: "- name: DB_PASSWORD\n  value: &pw '[REDACTED:credential-field]'\n",
		},
		{
			name: "yaml pair with the name on the next line",
			in:   "- name:\n    DB_PASSWORD # c\n  value: synthetic-secret\n",
			want: "- name: DB_PASSWORD\n  value: '[REDACTED:credential-field]'\n",
		},
		{
			name: "yaml quoted value on the next line holding a colon",
			in:   "password:\n  \"synthetic: secret\"\n- name:\n    DB_PASSWORD\n  value:\n    'a: b'\n",
			want: withheldUnit,
		},
		{
			name: "yaml quoted value with properties on the next line",
			in:   "password:\n  &pw \"synthetic: secret\"\n- name: DB_PASSWORD\n  value:\n    !!str 'first\ntail: x'\ntoken:\n  &a\n  plain\n",
			want: withheldUnit,
		},
		{
			name: "yaml quoted keys",
			in:   "\"password\": |\n  a\n- \"name\": DB_PASSWORD\n  \"value\": b\n- 'name': 'API_KEY'\n  'value': 'c'\n",
			want: withheldUnit,
		},
		{
			name: "pretty printed json pair keeps its quotes",
			in:   "{\n  \"name\": \"DB_PASSWORD\",\n  \"value\": \"x\",\n  \"n\": 1\n}",
			want: "{\n  \"name\": \"DB_PASSWORD\",\n  \"value\": \"" + field + "\",\n  \"n\": 1\n}",
		},
		{
			name: "json escaped key",
			in:   `{"DB_PASSW\u004fRD":"hunter2","public":"x"}`,
			want: `{"DB_PASSW\u004fRD":"` + field + `","public":"x"}`,
		},
		{
			name: "json escaped key truncated",
			in:   `{"DB_PASSW\u004fRD":"hunter2`,
			want: withheldUnit,
		},
		{
			name: "json escaped pair name and member",
			in:   `[{"n\u0061me":"DB_PASSW\u004fRD","v\u0061lue":"hunter2"}]`,
			want: `[{"n\u0061me":"DB_PASSW\u004fRD","v\u0061lue":"` + field + `"}]`,
		},
		{
			name: "json duplicate value after the name",
			in:   `{"name":"DB_PASSWORD","value":"a","value":"b"}`,
			want: `{"name":"DB_PASSWORD","value":"` + field + `","value":"` + field + `"}`,
		},
		{
			name: "json duplicate value before the name",
			in:   `{"value":"a", "value" : "b","name":"DB_PASSWORD"}`,
			want: `{"value":"` + field + `", "value" : "` + field + `","name":"DB_PASSWORD"}`,
		},
		{
			name: "json duplicate name",
			in:   `{"name":"DB_PASSWORD","value":"a","name":"DB_HOST","value":"b"}`,
			want: `{"name":"DB_PASSWORD","value":"` + field + `","name":"DB_HOST","value":"` + field + `"}`,
		},
		{
			name: "json pair with a nested object and number between",
			in:   `{"items":[{"name":"DB_PASSWORD","meta":{"a":[1,2e999]},"value":"x"}]}`,
			want: `{"items":[{"name":"DB_PASSWORD","meta":{"a":[1,2e999]},"value":"` + field + `"}]}`,
		},
		{
			name: "json escaped key after NaN",
			in:   `{"x":NaN,"DB_PASSW\u004fRD":"hunter2"}`,
			want: withheldUnit,
		},
		{
			name: "json pair after Infinity and -Infinity",
			in:   `{"a":[Infinity,-Infinity],"n\u0061me":"DB_PASSWORD","value":"hunter2"}`,
			want: withheldUnit,
		},
		{
			name: "json escaped key after NaN in an encoded string",
			in:   `{"b":"{\"x\":NaN,\"DB_PASSW\\u004fRD\":\"hunter2\"}"}`,
			want: `{"b":"[REDACTED:unparsed]"}`,
		},
		{
			name: "json NaN after strings that end in escapes",
			in:   `{"a":"\\","b":"\"","x":NaN,"DB_PASSW\u004fRD":"hunter2"}`,
			want: withheldUnit,
		},
		{
			name: "json object after NaN inside a string a read past NaN takes",
			in:   `[NaN,"a {"DB_PASSW\u004fRD":"v"}`,
			want: `[NaN,"a {"DB_PASSW\u004fRD":"` + field + `"}`,
		},
		{
			name: "json object after top-level 1NaN inside a string",
			in:   `{}1NaN"a {"DB_PASSW\u004fRD":"v"}`,
			want: `{}1NaN"a {"DB_PASSW\u004fRD":"` + field + `"}`,
		},
		{
			name: "json key that spells NaN",
			in:   `{"xNaN_s\u0065cret":"hunter2"}`,
			want: `{"xNaN_s\u0065cret":"` + field + `"}`,
		},
		{
			name: "json pair truncated after its name",
			in:   `{"name":"DB_PASSWORD","meta":{},"value":"hunt`,
			want: withheldUnit,
		},
		{
			name: "shell command flag",
			in:   `{"command":["sh","-c","app --token x --port 80"]}`,
			want: `{"command":["sh","-c","app --token ` + field + ` --port 80"]}`,
		},
		{
			name: "shell command joined flag with a quoted value",
			in:   `["/bin/bash","-ec","app --password='a b' && run"]`,
			want: `["/bin/bash","-ec","app --password=` + field + ` && run"]`,
		},
		{
			name: "shell command escaped double quoted and backslash values",
			in:   `["sh", "-c", "app --db-password \"a \\\" b\" --api-key a\\ b\tnext"]`,
			want: `["sh", "-c", "app --db-password ` + field + ` --api-key ` + field + `\tnext"]`,
		},
		{
			name: "shell command value with a single leading dash",
			in:   `["sh","-c","app --token -abc"]`,
			want: `["sh","-c","app --token ` + field + `"]`,
		},
		{
			name: "shell command truncated",
			in:   `["sh","-c","app --token hunt`,
			want: withheldUnit,
		},
		{
			name: "shell command truncated after a backslash",
			in:   `["sh","-c","app --token hunt\`,
			want: withheldUnit,
		},
		{
			name: "shell command with an unclosed single quote",
			in:   `["sh","-c","app --token 'abc"]`,
			want: opaqueCommand,
		},
		{
			name: "shell command that is itself a joined flag",
			in:   `["sh","-c","--token=x"]`,
			want: `["sh","-c","--token=` + field + `"]`,
		},
		{
			name: "shell command joined flag before a space at the cut",
			in:   `["sh","-c","--pAsswd=x `,
			want: withheldUnit,
		},
		{
			name: "shell names that share a run of options",
			in:   `["sh","--rcfile","sh","-o","bash","-c","app --token x","sh","--rcfile","sh","-x","--token","y"]`,
			want: `["sh","--rcfile","sh","-o","bash","-c","app --token ` + field + `","sh","--rcfile","sh","-x","--token","` + field + `"]`,
		},
		{
			name: "joined password flag in an argument with spaces",
			in:   `["sh","--password","-o","sh","-c","--token=a b"]`,
			want: `["sh","--password","` + field + `","sh","-c","--token=` + field + `"]`,
		},
		{
			name: "flag before a shell command element",
			in:   `["sh","-c","--token","x"]`,
			want: `["sh","-c","--token","` + field + `"]`,
		},
		{
			name: "shell command flag spelled with quotes and a backslash",
			in:   `["sh","-c","app \"--password\" a; app --pass\"word\" b; app --pass\\word c"]`,
			want: `["sh","-c","app \"--password\" ` + field + `; app --pass\"word\" ` + field + `; app --pass\\word ` + field + `"]`,
		},
		{
			name: "shell command with a quoted second hyphen",
			in:   `["sh","-c","app -'-'password review-canary","--"]`,
			want: `["sh","-c","app -'-'password ` + field + `","--"]`,
		},
		{
			name: "shell command with an escaped second hyphen",
			in:   `["bash","-ec","app -\\-token=review-canary -\"-\"page-token next"]`,
			want: `["bash","-ec","app --token=` + field + ` -\"-\"page-token next"]`,
		},
		{
			name: "shell command value with a carriage return",
			in:   `["sh","-c","app --password first\rsynthetic-tail"]`,
			want: opaqueCommand,
		},
		{
			name: "shell command keeps operators outside the value",
			in:   `["sh","-c","app --password x; echo \u0067o"]`,
			want: `["sh","-c","app --password [REDACTED:credential-field]; echo go"]`,
		},
		{
			name: "shell command with a token spelled with an escape",
			in:   `["sh","-c","app --password x; echo \u0067hp_` + strings.Repeat("a", 36) + `"]`,
			want: `["sh","-c","app --password ` + field + `; echo [REDACTED:github-token]"]`,
		},
		{
			name: "shell command joined flag with an escaped quoted value",
			in:   `["sh","-c","app --password=\"a b\"z\u0020next"]`,
			want: `["sh","-c","app --password=[REDACTED:credential-field] next"]`,
		},
		{
			name: "shell command read up to an invalid escape",
			in:   `["sh","-c","app --token x \q --password y"]`,
			want: withheldUnit,
		},
		{
			name: "shell command read up to an escape cut at the cap",
			in:   `["sh","-c","app --token x\u00`,
			want: withheldUnit,
		},
		{
			name: "shell command joined flag inside quotes",
			in:   `["sh","-c","app \"--password=a b\" next '--token=c d' e"]`,
			want: `["sh","-c","app --password=[REDACTED:credential-field] next --token=[REDACTED:credential-field] e"]`,
		},
		{
			name: "shell command joined flag with a quoted empty value at the cut",
			in:   `,"sh","-c","--pAsswd\"=\" `,
			want: `,"sh","-c","--pAsswd\"=[REDACTED:credential-field] `,
		},
		{
			name: "flag adjacent to an unterminated assignment",
			in:   "pAsswd=,\"\r,\"--pAsswd=x",
			want: "pAsswd=" + field + "\r,\"--pAsswd=" + field,
		},
		{
			name: "shell command flag joined across a backslash newline",
			in:   `["sh","-c","app --pass\\\nword a; app \"--pass\\\nword\" b; app --token \\\n c"]`,
			want: opaqueCommand,
		},
		{
			name: "flag spelled with json escapes",
			in:   `["--passw\u006frd","a","--passw\u006frd=b\u0020c"]`,
			want: `["--passw\u006frd","[REDACTED:credential-field]","--password=[REDACTED:credential-field]"]`,
		},
		{
			name: "shell spelled with json escapes",
			in:   `["/bin\/sh","-c","app --password a"],["\u0073h","-\u0063","app --password b"]`,
			want: `["/bin\/sh","-c","app --password ` + field + `"],["\u0073h","-\u0063","app --password ` + field + `"]`,
		},
		{
			name: "shell command with an empty quoted value",
			in:   `["sh","-c","app --password \"\""]`,
			want: `["sh","-c","app --password ` + field + `"]`,
		},
		{
			name: "flag value cut at a bad escape after a placeholder",
			in:   `["--password","[REDACTED:credential-field]\qsecret","--token=[REDACTED:jwt]\u+041"]`,
			want: withheldUnit,
		},
		{
			name: "shell value cut at a bad escape after a placeholder",
			in:   `["sh","-c","app --token [REDACTED:jwt]\qsecret"]`,
			want: withheldUnit,
		},
		{
			name: "shell command whose shell name is a flag value",
			in:   `["--pAsswd","sh","-c","--token= "],["--password","sh","-c","app --token secret"]`,
			want: `["--pAsswd","` + field + `","-c","--token=` + field + `"],` +
				`["--password","` + field + `","-c","app --token ` + field + `"]`,
		},
		{
			// A command that may expand a flag value is opaque (#404).
			name: "shell command value with a command substitution",
			in: `["sh","-c","app --password=$(printf '%s' \"a)\" | (cat)) b; x --token ` + "`cat f`" +
				` y; z --token $(z"]`,
			want: opaqueCommand,
		},
		{
			name: "shell command substitution edge 1",
			in:   "[\"sh\", \"-c\", \"a --token `x\\\\`y` b; c --token $(e \\\\) \\\"q\\\\\\\"r) \\\" s) d; e --token $(f \\\"open\"]",
			want: `["sh", "-c", "[REDACTED:opaque-shell-command]"]`,
		},
		{
			name: "shell command started inside a shell command",
			in:   `["sh","-c","bash -c 'app --password hunter2' && echo ok"]`,
			want: opaqueCommand,
		},
		{
			name: "shell command started three shells deep",
			in:   `["sh","-c","sh -c \"bash -ec 'app --token=x' --\"; echo ok"]`,
			want: opaqueCommand,
		},
		{
			name: "nested shell without credential flags",
			in:   `["sh","-c",` + strconv.Quote(deep) + `]`,
			want: `["sh","-c",` + strconv.Quote(deep) + `]`,
		},
		{
			name: "shell command flag inside a command substitution",
			in:   `["sh","-c","echo $(app --password hunter2) done"]`,
			want: opaqueCommand,
		},
		{
			name: "shell command flag inside a backquoted substitution",
			in:   "[\"sh\",\"-c\",\"echo `app --token hunter2` done\"]",
			want: opaqueCommand,
		},
		{
			name: "shell command value in a process substitution",
			in:   `["sh","-c","app --password <(printf hunter2) next"]`,
			want: opaqueCommand,
		},
		{
			name: "shell command value after a redirection",
			in:   `["sh","-c","app --password  < /run/secret next"]`,
			want: opaqueCommand,
		},
		{
			name: "shell command value with a parameter expansion",
			in:   `["sh","-c","app --password=${X:-hunter 2} next"]`,
			want: opaqueCommand,
		},
		{
			name: "shell command value with ANSI-C quoting",
			in:   `["sh","-c","app --password=$'hunter\\' 2' next"]`,
			want: opaqueCommand,
		},
		{
			name: "shell command expanded value inside double quotes",
			in:   `["sh","-c","app \"--token=$T x\" next"]`,
			want: opaqueCommand,
		},
		{
			name: "yaml double-quoted key",
			in:   "\"password\": hunter2 # c\n",
			want: "\"password\": '[REDACTED:credential-field]'\n",
		},
		{
			name: "yaml double-quoted key spelled with escapes",
			in:   "\"pass\\x77or\\u0064\": hunter2\n'api_key': 'it''s'\n",
			want: "\"password\": '[REDACTED:credential-field]'\n'api_key': '[REDACTED:credential-field]'\n",
		},
		{
			name: "yaml pair whose name is spelled with escapes",
			in:   "- name: \"DB_PASS\\x57ORD\"\n  value: hunter2\n",
			want: "- name: \"DB_PASSWORD\"\n  value: '[REDACTED:credential-field]'\n",
		},
		{
			name: "yaml explicit key",
			in:   "? password\n: hunter2\n- ? \"api\\x5fkey\"\n  # c\n  :\n    hunter2\n    more\nnext: x\n",
			want: withheldUnit,
		},
		{
			name: "yaml key with a tag or an anchor",
			in: "!!str \"password\": a\n&c password: b\n- &d !<tag:yaml.org,2002:str> api_key: c\n" +
				"  &e token: d # c\nnext: x\n",
			want: withheldUnit,
		},
		{
			name: "yaml explicit key with a tag or an anchor",
			in:   "? !!str password\n: a\n? &k !t\n  \"api_key\"\n: b\n?\n  !<tag:a,b>\n  # c\n  token\n: c\n",
			want: "!!str password: '[REDACTED:credential-field]'\n" +
				"&k !t \"api_key\": '[REDACTED:credential-field]'\n" +
				"!<tag:a,b> token: '[REDACTED:credential-field]'\n",
		},
		{
			name: "yaml compact mapping as an explicit key",
			in:   "? password : a\n- ? api_key: b\n  : v\n? x\n: y\n",
			want: withheldUnit,
		},
		{
			name: "yaml tagged value under a JSON key, and an anchor that changes no type",
			in:   "!!str \"password\": !!str 1234\n\"api_key\": &a 5\nx: {\"token\": !!str 6}\n\"secret\":\n  !!str 7\n",
			want: "!!str \"password\": '[REDACTED:credential-field]'\n" +
				"\"api_key\": &a '[REDACTED:credential-field]'\n" +
				"x: {\"token\": '[REDACTED:credential-field]'}\n" +
				"\"secret\": '[REDACTED:credential-field]'\n",
		},
		{
			name: "yaml properties before a key that opens a flow collection",
			in:   "!!str x: {password: a}\n- &b y: [token: b]\n",
			want: withheldUnit,
		},
		{
			name: "yaml key after two sequence markers",
			in:   "- - password: a\n",
			want: "- - password: '[REDACTED:credential-field]'\n",
		},
		{
			name: "malformed YAML around block properties",
			in: "&a value: |\n  \"password\": h1\n&b value: |\n  - name: DB_PASSWORD\n    value: h2\n" +
				"- value: |\n    h3\n    password: \"\n  name: DB_PASSWORD\n? &c\n  value\n: |\n  \"token\": h4\n" +
				"- - name: DB_PASSWORD\n    value: h5\n",
			want: withheldUnit,
		},
		{
			name: "yaml flow explicit key with a comment between its properties",
			in:   "{ ? !!str # c\n &a token\n : hunter2 }\n",
			want: "{&a !!str token: '[REDACTED:credential-field]'}\n",
		},
		{
			name: "YAML folds credentials in multiline quoted keys and values",
			in: "? &k '\n  \"password\": s1\n  '\n: x\n!!str x: {public: '\n  {password: s2}\n  !!str y: {token: s3}\n'}\n" +
				"!!str \"nextPageToken\": \"\n  - name: DB_PASSWORD\n    value: s4\n  \"\n",
			want: "&k '\"password\": ''[REDACTED:credential-field]''': x\n" +
				"!!str x: {public: '[REDACTED:unparsed]'}\n" +
				"!!str \"nextPageToken\": '[REDACTED:unparsed]'\n",
		},
		{
			name: "yaml name or value key with properties pairs, and a key inside a value left in place",
			in: "- name: DB_PASSWORD\n  &v value: s1\n- &n name: API_KEY\n  value: s2\n" +
				"!!str \"nextPageToken\": \"\n  &a password: s3\n  \"\n!!str \"pageToken\":\n  \"\n  &b token: s4\n  \"\n" +
				"&c value: |\n  &d secret: s5\n&e value: |\n  - &n name: DB_PASSWORD\n    &v value: s6\n    other: |\n      x\n",
			want: withheldUnit,
		},
		{
			name: "mixed YAML flow collections without document separators",
			in: "{\n &k password: s1 }\n[\n &j token: s2, x]\n\"nextPageToken\": &c 123\nx: {\"pageToken\": &d 4}\n" +
				"!!str y: [\n  {a: b},\n  &k secret: s3, z]\nexample: |\n  [\"unfinished\n&a password: s4\n" +
				"!!str x: {public: '\n  &b token: s5\n'}\n",
			want: withheldUnit,
		},
		{
			name: "yaml pair with properties nested in a value with properties at the end of content",
			in:   "&a value: |\n  - &n name: API_KEY\n    &v value: s1",
			want: "&a value: |-\n  - &n name: API_KEY\n    &v value: '[REDACTED:credential-field]'",
		},
		{
			name: "yaml key with properties before a flow collection inside a multi-line explicit key",
			in:   "? &k '\n  &a password: s1\n  [a]\n  '\n: x\n",
			want: "&k '&a password: ''[REDACTED:credential-field]''': x\n",
		},
		{
			name: "yaml flow verbatim tag holding a blank",
			in:   "{ !<a b> token: s1 }\n",
			want: withheldUnit,
		},
		{
			name: "yaml flow mapping pair in a sequence",
			in:   "env:\n- {name: DB_PASSWORD, value: hunter2}\n- {name: DB_HOST, value: db}\n",
			want: "env:\n" +
				"  - {name: DB_PASSWORD, value: '[REDACTED:credential-field]'}\n" +
				"  - {name: DB_HOST, value: db}\n",
		},
		{
			name: "yaml flow mappings over lines",
			in:   "env: [{value: 'hunter2',\n  # c\n  name: DB_PASSWORD}, {password: \"a\n b\", token: [a]}]\n",
			want: "env: [{value: '[REDACTED:credential-field]', name: DB_PASSWORD}, {password: '[REDACTED:credential-field]', token: ['[REDACTED:credential-field]']}]\n",
		},
		{
			name: "yaml flow one-pair mapping, properties and an explicit key",
			in:   "x: [password: &a !t hunter2 # c\n , {? api_key : k}]\n",
			want: "x: [{password: &a '[REDACTED:credential-field]'}, {api_key: '[REDACTED:credential-field]'}]\n",
		},
		{
			name: "yaml flow mapping cut off",
			in:   "x: {name: DB_PASSWORD, secret: \"a, value: hunt",
			want: withheldUnit,
		},
		{
			name: "yaml flow mapping closed by the wrong bracket",
			in:   "x: {name: DB_PASSWORD, value: hunter2]\n",
			want: withheldUnit,
		},
		{
			name: "yaml flow mapping cut off in a comment",
			in:   "x: {name: DB_PASSWORD, value: hunter2 # c",
			want: withheldUnit,
		},
		{
			name: "quoted key with an escape only YAML defines",
			in:   "\"pass\\x77ord\": \"hunter2\"\nx: {\"api\\x5fkey\": \"k\"}\n",
			want: "\"password\": '[REDACTED:credential-field]'\n" +
				"x: {\"api_key\": '[REDACTED:credential-field]'}\n",
		},
		{
			name: "shell options after the command option",
			in:   `["sh","-c","-e","--","app --token x"]`,
			want: `["sh","-c","-e","--","app --token ` + field + `"]`,
		},
		{
			name: "flag that is an option's argument before the command",
			in:   `["sh","-c","-o","--token","x y","+O","--password","z"]`,
			want: `["sh","-c","-o","--token","` + field + `","+O","--password","` + field + `"]`,
		},
		{
			name: "nested shell options after the command option",
			in:   `["sh","-c","bash -c -o pipefail -- 'app --password x'; bash -ce"]`,
			want: opaqueCommand,
		},
		{
			name: "nested shell whose command word overlaps an expanded value",
			in:   `["sh","-c","echo sh -c --password=$(printf hunter2)"]`,
			want: opaqueCommand,
		},
		{
			name: "flow mapping mixing plain and JSON-string keys",
			in:   "x: {name: DB_PASSWORD, \"value\": \"a\"}\ny: {public: b, \"pass\\u0077ord\": \"c\", \"pageToken\": \"d\"}\n",
			want: "x: {name: DB_PASSWORD, \"value\": '[REDACTED:credential-field]'}\n" +
				"y: {public: b, \"password\": '[REDACTED:credential-field]', \"pageToken\": \"d\"}\n",
		},
		{
			name: "yaml block value under an escaped JSON-string key",
			in:   "a: b\n\"pass\\u0077ord\": \"c\",\n\"token\": 12\n",
			want: withheldUnit,
		},
		{
			name: "flow collections after explicit, value and document markers",
			in:   "? env\n: {password: a}\n--- {token: b}\n? [api_key: c]\n",
			want: withheldUnit,
		},
		{
			name: "flow value after a verbatim tag",
			in:   "x: {password: !<tag:yaml.org,2002:str> a}\n",
			want: "x: {password: '[REDACTED:credential-field]'}\n",
		},
		{
			name: "flow name joined over lines with an escaped line break",
			in:   "x: {name: \"DB_PASS\\\n  WORD\", value: a}\ny: {name: \"API_\\\r\n\tKEY\", value: b}\n",
			want: "x: {name: \"DB_PASSWORD\", value: '[REDACTED:credential-field]'}\r\n" +
				"y: {name: \"API_KEY\", value: '[REDACTED:credential-field]'}\r\n",
		},
		{
			name: "shell option run that takes an argument",
			in:   `["bash","-c","-eo","pipefail","app --password a","bash","-ceo","pipefail","app --token b"]`,
			want: `["bash","-c","-eo","pipefail","app --password ` + field + `","bash","-ceo","pipefail","app --token ` + field + `"]`,
		},
		{
			name: "json object at the start of a line with a constant JSON does not define",
			in:   `{"x":-NaN,"DB_PASSW\u004fRD":"v","password":NaN}`,
			want: withheldUnit,
		},
		{
			name: "prefixed token under a JSON-string key with a value that is not a JSON string",
			in:   "{\n  \"authToken\": |\n    a\n}\n\"authToken\": b\nx: {\"authToken\": c, \"pageToken\": \"d\"}\n",
			want: withheldUnit,
		},
		{
			name: "shell option run taking two arguments",
			in:   `["bash","-coO","pipefail","extglob","app --password a"]`,
			want: `["bash","-coO","pipefail","extglob","app --password ` + field + `"]`,
		},
		{
			name: "joined spans followed by an empty one",
			in:   `["sh","-c","echo sh -c '--password=$(printf hunter2)' --token="]`,
			want: opaqueCommand,
		},
		{
			name: "shell value with an operator right after it",
			in:   `["sh","-c","app --password=<(printf a) next; b"]`,
			want: opaqueCommand,
		},
		{
			name: "shell value with an operator right after a separate value",
			in:   `["sh","-c","app --token x>(y) next"]`,
			want: opaqueCommand,
		},
		{
			name: "command substitutions inside double quotes",
			in:   "[\"sh\",\"-c\",\"echo \\\"$X$(app --token a)\\\" and \\\"`app --password b`\\\" done\"]",
			want: opaqueCommand,
		},
		{
			name: "flow comments after a property and after a comma",
			in:   "x: {name: &n # c\n DB_PASSWORD, value: a}\ny: {name: DB_PASSWORD,# c\n value: b}\n",
			want: "x: {name: &n DB_PASSWORD, value: '[REDACTED:credential-field]'}\n" +
				"y: {name: DB_PASSWORD, value: '[REDACTED:credential-field]'}\n",
		},
		{
			name: "flow collection under a plain key holding a slash or a space",
			in:   "config/app.yaml: {password: a}\napp config: [token: b]\n",
			want: "config/app.yaml: {password: '[REDACTED:credential-field]'}\n" +
				"app config: [{token: '[REDACTED:credential-field]'}]\n",
		},
		{
			name: "explicit quoted key over several lines",
			in:   "? \"pass\\\n  word\" # c\n: a\n? 'api_key'\n: b\n",
			want: "\"password\": '[REDACTED:credential-field]'\n'api_key': '[REDACTED:credential-field]'\n",
		},
		{
			name: "explicit key on the line after a bare indicator",
			in:   "?\n  password\n: a\n- ? # c\n\n    'api_key'\n  : b\n?\ntoken\n: c\n",
			want: withheldUnit,
		},
		{
			name: "flow value spelled with a leading hash right after the colon",
			in:   "{\"password\":#a}\nx: {\"token\":#b, c: d}\n",
			want: withheldUnit,
		},
		{
			name: "flow comment right after a key or a collection",
			in:   "x: {\"password\"#c\n: a}\ny: {k: [b]#c\n password: c}\n",
			want: withheldUnit,
		},
		{
			name: "flow hash that opens no comment hides nothing after it",
			in:   "x: {a: \"b\"#, password: c}\ny: {d: e,#f, token: g}\n",
			want: withheldUnit,
		},
		{
			name: "command substitution whose quotes nest inside the word's",
			in:   `["sh","-c","echo \"$(app --password \"sword fish\")\" done"]`,
			want: opaqueCommand,
		},
		{
			name: "command substitution with a quoted argument before the flag",
			in:   `["sh","-c","echo \"$(app \"a b\" --password c)\" done"]`,
			want: opaqueCommand,
		},
		{
			name: "flow collection under a plain key holding a hash",
			in:   "config/app#v1.yaml: {password: a}\n",
			want: "config/app#v1.yaml: {password: '[REDACTED:credential-field]'}\n",
		},
		{
			name: "json pair with an unquoted value",
			in:   `{"name":"DB_PASSWORD","value":hunter2}`,
			want: withheldUnit,
		},
		{
			name: "shell command substitution edge 2",
			in:   "[\"sh\", \"-c\", \"g --token `zz\"]",
			want: `["sh", "-c", "[REDACTED:opaque-shell-command]"]`,
		},
		{
			name: "shell command substitution edge 3",
			in:   "[\"sh\", \"-c\", \"h --token $(i 'open\"]",
			want: `["sh", "-c", "[REDACTED:opaque-shell-command]"]`,
		},
		{
			name: "flag value starting with two dashes before a positional argument",
			in:   `["app","--password","--hunter2","input.txt"],["sh","-c","app --password --hunter2 input.txt"]`,
			want: `["app","--password","` + field + `","input.txt"],["sh","-c","app --password ` + field + ` input.txt"]`,
		},
		{
			name: "shell command after other shell options",
			in:   `["sh","-x","-c","app --password a"],["bash","--noprofile","-o","pipefail","-ec","app --token b"]`,
			want: `["sh","-x","-c","app --password ` + field + `"],` +
				`["bash","--noprofile","-o","pipefail","-ec","app --token ` + field + `"]`,
		},
		{
			name: "flag hyphens spelled with json escapes",
			in:   `["\u002d\u002Dpassword","a"],["sh","-c","app \u002d\u002dtoken b"]`,
			want: `["\u002d\u002Dpassword","[REDACTED:credential-field]"],["sh",` +
				`"-c","app --token [REDACTED:credential-field]"]`,
		},
		{
			name: "flag value starting with two dashes",
			in:   `["--password","--x"]`,
			want: `["--password","` + field + `"]`,
		},
		{
			name: "flag value spelled like a credential flag",
			in:   `["--password","--token"]`,
			want: `["--password","` + field + `"]`,
		},
		{
			name: "flag value that is a joined flag with an empty value",
			in:   `["--token","--pAsswd="]`,
			want: `["--token","` + field + `"]`,
		},
		{
			name: "flag value starting with two dashes before another flag",
			in:   `["--generate-secret","--password","--x"]`,
			want: `["--generate-secret","` + field + `","` + field + `"]`,
		},
	})
}

// TestRedact_StructuredShapeNegatives pins references, disjoint mappings,
// escaped cursors, public names, and commands without credential flags.
func TestRedact_StructuredShapeNegatives(t *testing.T) {
	t.Parallel()

	r := redact.New()
	negatives := []string{
		"volumes:\n- name: db\n  secret:\n    secretName: db-creds\n",
		"password:\n\n",
		"password:\nnext: x\n",
		"items:\n  - name: DB_PASSWORD # c\nvalue: public\n",
		"- name: DB_PASSWORD\n- value: public\n",
		"- name: DB_HOST # c\n  value: db.internal\n",
		`{"n\u0065xtPageToken":"CgwI","items":[]}`,
		`{"name":"DB_HOST","value":"a","value":"b"}`,
		`{"name":"DB_PASSWORD","valueFrom":{"value":"x"}}`,
		`{"value":1,"name":"DB_PASSWORD","nested":{"value":"x"}}`,
		`{"DB_PASSW\u004fRD" "x`,
		"{\n  \"nextPageToken\": \"a\",\n  \"n\\u0065xtToken\": \"b\"\n}\nx: {\"pageToken\": \"c\"}\n",
		"secret:\n  # comment\n  secretName: public-reference\n",
		"secret:\n  \"secretName\": public-reference\n",
		`["sh","-c","echo ok # --token public"]`,
		`["sh","-c","app --password"]`,
		"secret:\n  café: public\n",
		"password:\n  foo/bar: public\n",
		"- name: &n\n  value: public\n",
		"name:\n  DB_PASSWORD\n  more\nvalue: public\n",
		"{\n  \"name\": \"DB_PASSWORD\",\n  \"value\": 123\n}",
		`["sh","-o"]`,
		`["sh",""]`,
		`["sh","-c","app --token-file /t --verbose"]`,
		`["sh","-c","app --password"]`,
		`["sh","-c",1]`,
		`["--password"]`,
		`["--password",1]`,
		`["--token","[REDACTED:github-token]"]`,
		`["--no-generate-secret","--client-name","example"]`,
		"x: [name: DB_PASSWORD, value: public]\n",
		"x: {name: DB_PASSWORD, nested: {value: public}}\n",
		"\"pass\\qword\": public\n",
		"x: [REDACTED:jwt]\n",
		"? \n: x\n",
		"? 'pass: x\n  # c\n",
		"? \"password\" x\n: public\n",
		"Note: see {\"a\": 1} and [b: c]\n",
		"a #b: {password: public}\n",
		`["sh","-c","echo '$(cat x)' $(date) ` + "`date`" + ` --page x"]`,
		"x: {password: &a}\n",
		"? password # a: b\n# c\n",
		"\"pass\\2word\": public\n\"\\x4\": a\n\"\\xZZ\": b\n\"\\UFFFFFFFF\": c\n\"\\N\\_\\L\\P\": d\n",
	}
	for _, in := range negatives {
		if got := r.Redact(in); got != in {
			t.Errorf("false positive: %q became %q", in, got)
		}
	}
}

// Credential arrays and free-text flags are now in scope. Broken inputs
// with a possible credential pair are withheld even when only a prefix fits.
func TestRedact_ArraysFlagsAndMalformedValues(t *testing.T) {
	t.Parallel()
	r := redact.New()
	for in, want := range map[string]string{
		"token:\n  - a\n":                                                                   "token:\n  - '[REDACTED:credential-field]'\n",
		"name: DB_PASSWORD\n  value: nested\n":                                              withheldUnit,
		`{"a":"\q","DB_PASSWORD":1}`:                                                        withheldUnit,
		`got {"x":-NaN,"DB_PASSW\u004fRD":"v"}`:                                             "got [REDACTED:unparsed]",
		`got {"x":1NaN,"DB_PASSW\u004fRD":"v"}`:                                             "got [REDACTED:unparsed]",
		`got {"x":NaN1,"DB_PASSW\u004fRD":"v"}`:                                             "got [REDACTED:unparsed]",
		`got {"x":nan,"DB_PASSW\u004fRD":"v"}`:                                              "got [REDACTED:unparsed]",
		"token:\n  [public-reference]\n":                                                    "token: ['[REDACTED:credential-field]']\n",
		"token: [\n  public-reference\n]\nnext: public\n":                                   "token: ['[REDACTED:credential-field]']\nnext: public\n",
		`["sh","-c","app --token \u00zz"]`:                                                  withheldUnit,
		`["sh","-x","app --token x"]`:                                                       `["sh","-x","app --token [REDACTED:credential-field]"]`,
		`["echo","app --token x"]`:                                                          `["echo","app --token [REDACTED:credential-field]"]`,
		`[1,"-c","app --token x"]`:                                                          `[1,"-c","app --token [REDACTED:credential-field]"]`,
		`{"sh":"-c","x":"app --token x"}`:                                                   `{"sh":"-c","x":"app --token [REDACTED:credential-field]"}`,
		"x: {name: DB_HOST, value: public, token: [a, b], secret: {k: v}}\n":                "x: {name: DB_HOST, value: public, token: ['[REDACTED:credential-field]', '[REDACTED:credential-field]'], secret: {k: v}}\n",
		"x: {password: [REDACTED:jwt], api_key: \"[REDACTED:jwt]\", key: a:b}\n":            "x: {password: ['[REDACTED:credential-field]'], api_key: \"[REDACTED:jwt]\", key: 'a:b'}\n",
		"? public\n: value\n? password\n  : nested\n":                                       withheldUnit,
		"- name: \"DB_PASSWORD\\\"\n  value: public\n":                                      withheldUnit,
		`["sh","-c","app --password=[REDACTED:jwt] && sh -c 'app --token [REDACTED:jwt]'"]`: `["sh","-c","[REDACTED:opaque-shell-command]"]`,
	} {
		if got := r.Redact(in); got != want {
			t.Errorf("Redact(%q) = %q, want %q", in, got, want)
		}
	}
}
