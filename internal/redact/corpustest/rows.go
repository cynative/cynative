// Package corpustest holds the disclosure corpus that docs/project/redaction-design.md describes (D14).
package corpustest

import (
	"encoding/json"
	"slices"
	"strings"
	"sync/atomic"
)

// State is the outcome recorded for one column of a row. The zero value is invalid.
type State int

const (
	// Pass means that no planted secret survives.
	Pass State = iota + 1
	// Limit means that a plant survives under one of the six accepted limits.
	Limit
	// Pending means that a plant survives until the owning item lands.
	Pending
	// Inventory means that no code exists yet to run the cell against.
	Inventory
	// NA means that the column does not apply to the row.
	NA
)

// Planted values. No real credential has these spellings.
const (
	Secret    = "CANARYsecret0001"
	CutBefore = "CANARYcutbefore0003"
	CutAfter  = "CANARYcutafter0004"
	Token     = "CANARYtoken0005"
	PEM       = "CANARYpem0006"
	B64PEM    = "CANARYb64pem0007"
	Signature = "CANARYsig0008"
	Session   = "CANARYsession0009"
	Userinfo  = "CANARYuserinfo0010"
	Signed    = "CANARYsigned0011"
	SDK       = "CANARYsdk0012"
)

const (
	encodeDepth  = 4
	budgetBytes  = 32 << 10
	ghpPadding   = "00000000000000000000000"
	sdkPadding   = "00000000"
	witness      = "ok#521"
	reasonPad    = 485 // witness, a space and this pad put the plant at rune 492, across the 500-rune reason cap.
	presignedURL = "https://bucket.s3.example.com/obj"
	codeloadURL  = "https://codeload.github.com/org/repo/tar.gz/main"
)

// Runner names. Each is the test function that runs the scenarios assigned to it.
const (
	runHTTP       = "TestCorpusHTTP"
	runJS         = "TestCorpusJS"
	runStructured = "TestCorpusStructuredLimits"
	runAdvisory   = "TestCorpusAdvisory"
	runHandles    = "TestCorpusHandles"
	runCLIAudit   = "TestCorpusCLIAudit"
	runMCP        = "TestCorpusMCP"
	runResearch   = "TestCorpusResearch"
	runProcess    = "TestCorpusProcess"
	runReference  = "TestCorpusReference"
	runModel      = "TestCorpusModel"
)

const (
	firstHere  = "2"
	firstInput = "5"
)

// Cell is one column of a row. Owner is the work item that owns the outcome and Limit the accepted limit, 1 to 6.
type Cell struct {
	State State
	Owner string
	Limit int
}

// Scenario is one input. Plants are the secrets in Input and Keep the text that must survive. State is the
// composition outcome (Pass, Limit or Pending), Owner the item that flips a Pending or Limit scenario, and Limit the
// accepted limit, 1 to 6, of a Limit scenario. First is the item that first runs it and Runner the test that does.
type Scenario struct {
	Name, Input  string
	Plants, Keep []string
	State        State
	Owner        string
	Limit        int
	First        string
	Runner       string
}

// Row is one of the 43 corpus rows. Composition.State is derived from the scenarios.
type Row struct {
	ID                     string
	Sanitizer, Composition Cell
	Scenarios              []Scenario
}

// CompositionState derives the composition outcome: Pending if any scenario is, else Limit if any is, else Pass.
func (r Row) CompositionState() State {
	out := Pass
	for _, s := range r.Scenarios {
		if s.State == Pending {
			return Pending
		}
		if s.State == Limit {
			out = Limit
		}
	}
	return out
}

// TB is the part of [testing.TB] that Assigned uses.
type TB interface {
	Helper()
	Cleanup(func())
	Errorf(format string, args ...any)
}

// Named is a scenario with its row ID. A runner calls Done once it has dispatched the scenario.
type Named struct {
	Scenario

	Row  string
	done atomic.Bool
}

// Done records that the runner dispatched the scenario.
func (n *Named) Done() { n.done.Store(true) }

// Assigned returns the scenarios that the runner runs in this item and fails t at cleanup for any not marked Done.
func Assigned(t TB, runner string) []*Named {
	t.Helper()
	out := named(runner, func(first string) bool { return first == firstHere })
	t.Cleanup(func() {
		for _, n := range out {
			if !n.done.Load() {
				t.Errorf("corpus: %s/%s was not dispatched by %s", n.Row, n.Name, runner)
			}
		}
	})
	return out
}

// Deferred returns the runner's scenarios whose first run is a later item, for the runner to skip by name.
func Deferred(runner string) []*Named {
	return named(runner, func(first string) bool { return first != firstHere })
}

func named(runner string, first func(string) bool) []*Named {
	var out []*Named
	for _, r := range Rows() {
		for _, s := range r.Scenarios {
			if s.Runner == runner && first(s.First) {
				out = append(out, &Named{Row: r.ID, Scenario: s})
			}
		}
	}
	return out
}

// Get returns the row with the given ID.
func Get(id string) (Row, bool) {
	rows := Rows()
	i := slices.IndexFunc(rows, func(r Row) bool { return r.ID == id })
	if i < 0 {
		return Row{}, false
	}
	return rows[i], true
}

// Rows returns the whole corpus. Every call builds fresh values.
func Rows() []Row {
	rows := slices.Concat(jsonRows(), markupRows(), textRows(), boundaryRows())
	for i := range rows {
		r := &rows[i]
		first := r.Scenarios[0]
		if strings.HasPrefix(r.ID, "yaml-") {
			r.Scenarios = append(r.Scenarios, as("stdin", runResearch, firstInput, first))
		}
		switch r.ID {
		case "json-lambda-env", "xml-benign-kept", "yaml-workflow-shell":
			r.Scenarios = append(r.Scenarios, as("js", runJS, firstHere, first))
		}
	}
	return rows
}

func row(id, sanitizer, composition string, scenarios ...Scenario) Row {
	r := Row{
		ID: id, Sanitizer: Cell{State: Inventory, Owner: sanitizer}, Composition: Cell{Owner: composition},
		Scenarios: scenarios,
	}
	if sanitizer == "" {
		r.Sanitizer.State = NA
	}
	for i := range r.Scenarios {
		sc := &r.Scenarios[i]
		if sc.Runner == "" {
			sc.Runner = runnerFor(id)
		}
		if sc.First == "" {
			sc.First = firstHere
		}
		if sc.State == Limit && r.Composition.Limit == 0 {
			r.Composition.Limit = sc.Limit
		}
	}
	r.Composition.State = r.CompositionState()
	return r
}

// runnerFor names the runner of a row whose scenarios share one. Scenarios of other rows set Runner themselves.
func runnerFor(id string) string {
	switch {
	case id == "text-console":
		return runJS
	case id == "b-signed-hosts", strings.HasPrefix(id, "json-"), strings.HasPrefix(id, "xml-"),
		strings.HasPrefix(id, "yaml-"), strings.HasPrefix(id, "text-"):
		return runHTTP
	case id == "b-d10-handles":
		return runHandles
	case id == "b-d11-verbose-previews", id == "b-stdin":
		return runResearch
	case id == "b-d9-advisory":
		return runAdvisory
	case id == "b-structured-header":
		return runStructured
	default:
		return runModel
	}
}

// on runs the scenario in the named runner and in item first. An empty first means this item.
func on(runner, first string, s Scenario) Scenario {
	s.Runner, s.First = runner, first
	return s
}

// as copies a scenario under a new name, runner and first item.
func as(name, runner, first string, s Scenario) Scenario {
	s.Name = name
	return on(runner, first, s)
}

// one plants Secret in the input, which is the common case.
func one(name, input string, keep ...string) Scenario {
	return Scenario{Name: name, Input: input, Plants: []string{Secret}, Keep: keep, State: Pass}
}

func kept(name, input string) Scenario {
	return Scenario{Name: name, Input: input, Keep: []string{input}, State: Pass}
}

func planted(name, input string, plants []string, keep ...string) Scenario {
	return Scenario{Name: name, Input: input, Plants: plants, Keep: keep, State: Pass}
}

// survives marks a scenario whose plant still survives until the item that owns the row's composition lands.
func survives(owner string, s Scenario) Scenario {
	s.State, s.Owner = Pending, owner
	return s
}

func nested(body string) string {
	for range encodeDepth {
		b, _ := json.Marshal(body) // a string always marshals
		body = string(b)
	}
	return `{"note":"` + witness + `","doc":` + body + `}`
}

func jsonRows() []Row {
	const def = "default"
	return []Row{
		row("json-lambda-env", "4", "5", one(def,
			`{"FunctionName":"`+witness+`","Environment":{"Variables":{"DB_HOST":"db.internal","DB_PASSWORD":"`+
				Secret+`"}}}`, witness, "db.internal")),
		row("json-name-value-pairs", "4", "5",
			one("ecs-name-first", `{"family":"`+witness+`","environment":[{"name":"DB_PASSWORD","value":"`+Secret+
				`"},{"name":"DB_HOST","value":"db.internal"}]}`, witness, "db.internal"),
			one("ecs-value-first", `{"family":"`+witness+`","environment":[{"value":"`+Secret+
				`","name":"DB_PASSWORD"},{"value":"db.internal","name":"DB_HOST"}]}`, witness, "db.internal"),
			one("k8s-name-first", `{"spec":{"containers":[{"image":"`+witness+`","env":[{"name":"API_TOKEN","value":"`+
				Secret+`"}]}]}}`, witness),
			one("k8s-value-first", `{"spec":{"containers":[{"image":"`+witness+`","env":[{"value":"`+Secret+
				`","name":"API_TOKEN"}]}]}}`, witness)),
		row("json-gitlab-tokens", "4", "5", one(def,
			`[{"id":7,"description":"`+witness+`","runners_token":"`+Secret+`"}]`, witness)),
		row("json-argv", "4", "5", one(def,
			`{"image":"`+witness+`","command":["app","--region","us-east-1","--password","`+Secret+`"]}`,
			witness, "us-east-1")),
		row("json-sh-c-opaque", "4", "5",
			survives("5", one("sh-c", `{"image":"`+witness+`","args":["sh","-c","export API_TOKEN=`+Secret+
				` && run"]}`, witness)),
			planted("opaque", `{"id":"`+witness+`","data":"ghp_`+Token+ghpPadding+`"}`, []string{Token}, witness)),
		row("json-depth4-encoded", "4", "5", one(def, nested(`{"password":"`+Secret+`","region":"us-east-1"}`),
			witness, "us-east-1")),
		row("json-configmap-yaml-leaf", "7b", "5", one(def,
			`{"kind":"ConfigMap","metadata":{"name":"`+witness+`"},"data":{"app.yaml":"- name: DB_PASSWORD\n  value: `+
				Secret+`\n- name: DB_HOST\n  value: db.internal\n"}}`, witness, "db.internal")),
		row("json-cut-body", "4", "5", cutScenarios()...),
		row("json-malformed-body", "4", "5", one(def,
			`{"note":"`+witness+`","password":"`+Secret+`",,"tail":tru`, witness)),
		row("json-kept", "4", "5",
			one("cursor", `{"nextPageToken":"cursor-page-2","items":[{"name":"`+witness+`","password":"`+Secret+`"}]}`,
				"cursor-page-2", witness),
			one("secret-key-ref", `{"env":[{"name":"DB_PASSWORD","valueFrom":{"secretKeyRef":{"name":"db-creds",`+
				`"key":"password"}}},{"name":"API_SECRET","value":"`+Secret+`","label":"`+witness+`"}]}`,
				"db-creds", witness)),
		row("json-azure-value-list", "4", "5", one(def,
			`{"value":[{"name":"`+witness+`","properties":{"primaryKey":"k1","password":"`+Secret+`"}}]}`, witness)),
	}
}

// cutScenarios builds the cut body row. The test picks each cap from the position of the plant.
func cutScenarios() []Scenario {
	body := `{"note":"` + witness + `","password":"` + CutBefore + `","api_key":"` + CutAfter + `","pad":"` +
		strings.Repeat("x", budgetBytes/encodeDepth) + `"}`
	plants := []string{CutBefore, "CANARYcut"}
	return []Scenario{
		planted("body-cap", body, plants, witness),
		planted("dump-cap", body, plants, witness),
		planted("structured-oversized", `{"note":"`+witness+`","env":[{"name":"DB_PASSWORD","value":"`+CutAfter+`"}]}`,
			[]string{"CANARYcut"}, witness),
		on(runStructured, "", planted("grows-after-redaction", `{"note":"`+witness+`","password":"CANARY1"}`,
			[]string{"CANARY1"}, witness)),
	}
}

func markupRows() []Row {
	const def = "default"
	return []Row{
		row(
			"xml-restxml",
			"7a",
			"7a",
			one(
				"element",
				`<?xml version="1.0"?><R><Name>`+witness+`</Name><Password>`+Secret+`</Password></R>`,
				witness,
			),
			survives("7a", one("attribute", `<?xml version="1.0"?><R><User name="`+witness+`" password="`+Secret+
				`"/></R>`, witness)),
			survives("7a", one("cdata", `<?xml version="1.0"?><R><Name>`+witness+`</Name><Password><![CDATA[`+Secret+
				`]]></Password></R>`, witness)),
		),
		row("xml-cut", "7a", "7a", one(def, `<R><Name>`+witness+`</Name><Password>`+Secret, witness)),
		row("xml-malformed-credential", "7a", "7a", one(def,
			`<R><Name>`+witness+`</Name><Password>`+Secret+`</Passwd></R>`, witness)),
		row("xml-benign-kept", "7a", "7a", kept(def, `<R><Name>`+witness+`</Name><Region>us-east-1</Region></R>`)),
		row("yaml-workflow-shell", "7b", "7b", survives("7b", one(
			def,
			"name: ci\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: export API_TOKEN="+Secret+"\n",
			"ubuntu-latest",
		))),
		row(
			"yaml-manifest-kubeconfig",
			"7b",
			"7b",
			one(
				"manifest",
				"kind: Pod\nspec:\n  containers:\n    - image: app\n      env:\n        - name: DB_PASSWORD\n"+
					"          value: "+Secret+"\n        - name: DB_HOST\n          value: db.internal\n",
				"db.internal",
			),
			one(
				"kubeconfig",
				"kind: Config\nclusters:\n  - name: dev\nusers:\n  - name: admin\n    user:\n      token: "+
					Secret+"\n",
				"name: dev",
			),
		),
		row("yaml-440-alias-merge", "7b", "7b", survives("7b", one(
			def,
			"base: &b\n  value: "+Secret+"\nenv:\n  - name: DB_PASSWORD\n    <<: *b\nregion: us-east-1\n",
			"us-east-1",
		))),
		row("yaml-441-bracket", "7b", "7b", one(def,
			"env: [{name: DB_PASSWORD, value: "+Secret+"}, {name: DB_HOST, value: db.internal}]\n", "db.internal")),
		row("yaml-443-block-scalar", "7b", "7b", one(def,
			"- name: DB_PASSWORD\n  value: |\n    "+Secret+"\n- name: DB_HOST\n  value: db.internal\n", "db.internal")),
		row("yaml-multiline-scalar", "7b", "7b", one(def,
			"password: \"first\n  "+Secret+"\"\nregion: us-east-1\n", "us-east-1")),
		row("yaml-line-start-cut", "7b", "7b", one(def,
			"  value: "+Secret+"\n  name: DB_PASSWORD\n- name: DB_HOST\n  value: db.internal\n", "db.internal")),
	}
}

func textRows() []Row {
	const def = "default"
	return []Row{
		row("text-tokens-pem-presigned", "3", "8",
			planted("tokens", "build-ok saw ghp_"+Token+ghpPadding+" in log", []string{Token}, "build-ok"),
			planted("pem", "cert-note\n-----BEGIN PRIVATE KEY-----\n"+PEM+"\n-----END PRIVATE KEY-----\n",
				[]string{PEM}, "cert-note"),
			planted("base64-pem", "kube-ctx\nLS0tLS1CRUdJTiBSU0EgUFJJVkFURSBLRVktLS0tLQ0K"+B64PEM+
				"DQotLS0tLUVORCBSU0EgUFJJVkFURSBLRVktLS0tLQ0K\n", []string{B64PEM}, "kube-ctx"),
			planted("presigned", presignedURL+"?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature="+Signature+
				"&X-Amz-Security-Token="+Session, []string{Signature, Session}, presignedURL)),
		row("text-env-export-kv", "3", "8",
			one("env", "DB_HOST=db.internal\nDB_PASSWORD="+Secret+"\n", "DB_HOST=db.internal"),
			one("export", "export APP_ENV=staging\nexport API_TOKEN="+Secret+"\n", "export APP_ENV=staging"),
			one("key-colon", "host: db.internal\npassword: "+Secret+"\n", "host: db.internal")),
		row("text-userdata-workflow-p1", "3", "8",
			survives("8", one("flag", "cli-run --region us-east-1 --api-key "+Secret+"\n", "--region us-east-1")),
			survives("8", one("header", `curl -H "Accept: application/json" -H "Authorization: Bearer `+Secret+
				"\" https://api.example.com/v1\n", "Accept: application/json")),
			survives("8", one("docker-e", "docker run -e APP_MODE=prod -e DB_PASSWORD="+Secret+" app:latest\n",
				"-e APP_MODE=prod")),
			planted("userinfo", "git clone https://deploy:"+Userinfo+"@git.example.com/org/repo.git\n",
				[]string{Userinfo}, "git.example.com/org/repo.git"),
			survives("8", on(runJS, "", one("decoded-console", "echo userdata-boot\ncurl -H \"Private-Token: "+Secret+
				"\" https://git.example.com/api/v4\n", "echo userdata-boot")))),
		row("text-prefixed-json", "4", "5", one(def,
			`INFO reply: {"note":"`+witness+`","password":"`+Secret+`"}`, "INFO reply", witness)),
		row(
			"text-eof-cut-budget",
			"4",
			"5",
			one("eof-cut", `INFO reply: {"note":"`+witness+`","password":"`+Secret, "INFO reply", witness),
			one(
				"budget-32k",
				witness+" "+strings.Repeat(`{"a":[`, budgetBytes/len(`{"a":[`))+`{"password":"`+Secret+`"}`,
				witness,
			),
		),
		row("text-depth1-escaped", "3", "8", survives("8", one(def,
			`path=C:\Users\demo body \"password\":\"`+Secret+`\"`+"\n", `C:\Users\demo`))),
		row("text-same-line-xml", "3", "8", one(def,
			"<Service>billing</Service><Passphrase>"+Secret+"</Passphrase>", "<Service>billing</Service>")),
		row("text-prose-kept", "4", "5",
			kept("return-brace", "func open() string { return \"{\" }\n"),
			kept("braces", "use {name} and {value} as placeholders\n"),
			survives("5", kept("bearer-prose", "Send the header as Bearer <token> on every call.\n"))),
		row("text-docs-kept", "3", "8",
			kept("markdown", "# Auth Guide\n\nRotate the password field after deployment.\n"),
			kept("readme", "README: configure API_KEY via the environment before running tests.\n"),
			kept("makefile", "test:\n\tgo test ./internal/redact\n"),
			kept("ini", "[default]\nregion = us-east-1\noutput = json\n")),
		row("text-go-token-kept", "3", "8",
			kept("go-token", "type Config struct { Token string }\ncfg := Config{Token: tokenName}\n"),
			kept("access-denied", "AccessDenied: User is not authorized to perform sts:GetCallerIdentity\n")),
		row("text-console", "4", "5",
			one("label", "password: "+Secret, "password"),
			one("compact-json", `{"DB_HOST":"db.internal","DB_PASSWORD":"`+Secret+`"}`, "db.internal"),
			survives("5", one("clipped-arg", `{"note":"`+witness+`","password":"`+Secret+`"}`, witness)),
			one("marker-at-cap", `{"password":"`+Secret+`"}`),
			survives("5", one("shared-budget", `{"note":"`+witness+`","password":"`+Secret+`"}`, witness))),
	}
}

func boundaryRows() []Row {
	bearer := "Authorization: Bearer " + Secret
	plain := func(user string) string { return "https://" + user + ":" + Userinfo + "@api.example.com/v1/items" }
	encoded := func(user string) string {
		return "https%3A%2F%2F" + user + "%3A" + Userinfo + "%40api.example.com%2Fv1%2Fitems"
	}
	info, sdk := []string{Userinfo}, []string{SDK}
	encodedCLI := on(runCLIAudit, "", planted("encoded-cli", encoded("svc"), info, "api.example.com"))
	encodedCLI.State, encodedCLI.Owner = Pending, "1b-490"
	encodedMCP := on(runMCP, "", planted("encoded-mcp", encoded("mcp"), info))
	encodedMCP.State, encodedMCP.Owner = Pending, "1b-490"
	blockText, blockResult := one("text", "note "+witness+"\n"+bearer+"\n", witness),
		one("tool-result", "log "+witness+"\n"+bearer+"\n", witness)
	blockText.State, blockText.Owner = Pending, "5"
	blockResult.State, blockResult.Owner = Pending, "5"
	audit := `{"Accept":"application/json","Authorization":"Bearer ` + Secret + `"}`
	stdin := "host: " + witness + "\npassword: " + Secret + "\n"
	listPods := "outcome=found operation=listPods\n" + bearer + "\n"
	pendingModel := on(runResearch, "", one("model", listPods, "outcome=found operation=listPods"))
	pendingModel.State, pendingModel.Owner = Pending, "5"
	return []Row{
		row("b-490-userinfo", "3", "1b",
			on(runCLIAudit, "", planted("plain-cli", plain("svc"), info, "api.example.com/v1/items")),
			encodedCLI,
			on(runMCP, "", planted("plain-mcp", plain("mcp"), info)),
			encodedMCP),
		row("b-signed-hosts", "3", "8",
			survives("8", planted("492", codeloadURL+"?token="+Signed, []string{Signed}, codeloadURL)),
			survives("8", planted("504", "next=https%3A%2F%2FCODELOAD.GITHUB.COM.%2Fo%2Fr%3Fzzq%3D"+Signed+" ok-504",
				[]string{Signed}, "ok-504"))),
		row("b-d10-handles", "", "6",
			planted("cli", codeloadURL+"?token="+Signed, []string{Signed}),
			planted("mcp", codeloadURL+"?token="+Signed, []string{Signed})),
		row("b-d11-verbose-previews", "", "1a", previewScenarios()...),
		row("b-d9-advisory", "", "1a", one("drift", "admin:"+Secret, "admin")),
		row("b-d12-audit", "4", "1b",
			on(runCLIAudit, "", one("cli", audit, "application/json")),
			on(runMCP, "", one("mcp", audit, "Accept"))),
		row("b-structured-header", "4", "5", one("default", `{"note":"`+witness+`","password":"`+Secret+`"}`, witness)),
		row("b-stdin", "4", "5",
			one("model", stdin, witness),
			on(runResearch, firstInput, one("reader", stdin, witness)),
			on(runResearch, firstInput, one("reader-over-cap", "password: "+Secret+"\n"+witness+"\n"+
				strings.Repeat("x", budgetBytes), witness))),
		row("b-model-blocks", "", "5",
			blockText, blockResult,
			one("tool-call-exact", `{"password":"`+Secret+`"}`),
			one("reasoning-exact", "use "+bearer)),
		row(
			"b-api-reference-sdk",
			"3",
			"5",
			survives("5", on(
				runReference,
				"",
				one("result", `{"operation":"listPods","headers":{"Authorization":"Bearer `+Secret+`"}}`,
					"listPods"),
			)),
			pendingModel,
			on(runMCP, "", one("mcp", "mcp outcome=found operation=listPods\nPrivate-Token: "+Secret+"\n",
				"mcp outcome=found")),
			on(runProcess, "", planted("factory", "WARN provider=anthropic sk-"+SDK+sdkPadding+" rejected by worker",
				sdk, "corpus-key-id", "no keys found")),
			on(runProcess, "", planted("log", "sk-"+SDK+sdkPadding, sdk, "corpus-key-id", "no keys found")),
			on(runCLIAudit, "", one("audit-cli", `{"operation":"listPods","headers":{"Authorization":"Bearer `+Secret+
				`"}}`, "listPods")),
			on(runReference, "", one("reason-cap", witness+" "+strings.Repeat("r", reasonPad)+Secret, witness)),
			on(runReference, firstInput, one("direct-run", listPods, "outcome=found operation=listPods")),
		),
	}
}

// previewScenarios builds the verbose preview row. Every route previews the same script.
func previewScenarios() []Scenario {
	script := `const t = "` + Secret + `"; console.log("` + witness + `")`
	routes := []string{"approved", "rejected", "failed", "sub-run", "auto-approved", "session-granted"}
	out := make([]Scenario, 0, len(routes)+1)
	for _, name := range routes {
		out = append(out, one(name, script, witness))
	}
	limit := one("script-literal", script, witness)
	limit.State, limit.Owner, limit.Limit = Limit, "1a", 6
	return append(out, limit)
}
