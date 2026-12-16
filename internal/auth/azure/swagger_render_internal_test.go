package azure

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/cynative/cynative/internal/apiref"
)

const renderCommon = `{"parameters":{
	"ApiVersionParameter":{"name":"api-version","in":"query","required":true,"type":"string"},
	"SubscriptionIdParameter":{"name":"subscriptionId","in":"path","required":true,"type":"string"}}}`

// commonRef is the ref from testOpFile to the common-types parameters.
const commonRef = "../../../../../../common-types/resource-management/v5/types.json#/parameters/"

// renderOne renders the operation at method and key of a fixture file whose paths, x-ms-paths, parameters and
// definitions are the given JSON members.
func renderOne(t *testing.T, version, members, method, key string, xms bool) *apiref.Reference {
	t.Helper()
	ref, err := renderFixture(t, version, members, method, key, xms, NewBudget(1<<20))
	if err != nil {
		t.Fatalf("renderOperation: %v", err)
	}

	return ref
}

func renderFixture(
	t *testing.T, version, members, method, key string, xms bool, b *Budget,
) (*apiref.Reference, error) {
	t.Helper()
	body := `{"info":{"version":"` + version + `"},` + members + `}`
	doc, err := decodeSwagger([]byte(body))
	if err != nil {
		t.Fatalf("decode fixture: %v", err)
	}
	files := newSpecFakeFiles(map[string]string{commonFile: renderCommon})
	r := newRefResolver(files, refIndex(testOpFile, commonFile), b)

	return renderOperation(context.Background(), renderInput{
		Doc: doc, File: IndexFile{Path: testOpFile, Blob: fmt.Sprintf("%040x", 1)},
		Dir: IndexDir{Kind: kindStable, Name: "2024-01-01"}, Group: "test/Test",
		Op: OpSummary{ID: "Op_Id", Method: method, Path: key, XMs: xms}, Commit: specTestSHA,
		Endpoint: "https://management.azure.com", Service: "Microsoft.Test", SHA256: "feed",
		Selector: "test/Test@stable/2024-01-01", Resolver: r,
	})
}

// op builds one operation member: {"<key>":{"<method>":{"operationId":"Op_Id",<extra>,"parameters":[<params>]}}}.
func op(key, method, extra string, params ...string) string {
	if extra != "" {
		extra += ","
	}

	return fmt.Sprintf(`{%q:{%q:{"operationId":"Op_Id",%s"parameters":[%s]}}}`, key, method, extra,
		strings.Join(params, ","))
}

const (
	pSub      = `{"$ref":"` + commonRef + `SubscriptionIdParameter"}`
	pVersion  = `{"$ref":"` + commonRef + `ApiVersionParameter"}`
	thingsKey = "/subscriptions/{subscriptionId}/providers/Microsoft.Test/things"
)

func fixed(ref *apiref.Reference) string { return fmt.Sprint(ref.FixedQuery) }

func hasLimitation(ref *apiref.Reference, part string) bool {
	return slices.ContainsFunc(ref.Limitations, func(l string) bool { return strings.Contains(l, part) })
}

func hasGap(ref *apiref.Reference, part string) bool {
	return slices.ContainsFunc(ref.Gaps, func(g string) bool { return strings.Contains(g, part) })
}

func TestRenderOperation_Basics(t *testing.T) {
	t.Parallel()
	ref := renderOne(t, "2024-01-01", `"paths":`+op(thingsKey, "get",
		`"summary":"<b>List</b> things","x-ms-pageable":{"nextLinkName":"nextLink"}`, pSub, pVersion), "GET",
		thingsKey, false)
	want := apiref.Reference{
		Connector: "azure", Service: "Microsoft.Test", Model: "test/Test@stable/2024-01-01", Operation: "Op_Id",
		Protocol: "rest-json", Method: "GET", PathTemplate: thingsKey, APIVersion: "2024-01-01",
		Summary: "List things", Endpoint: "https://management.azure.com", BodyEncoding: apiref.BodyNone,
	}
	if ref.Connector != want.Connector || ref.Service != want.Service || ref.Model != want.Model ||
		ref.Operation != want.Operation || ref.Protocol != want.Protocol || ref.Method != want.Method ||
		ref.PathTemplate != want.PathTemplate || ref.APIVersion != want.APIVersion || ref.Summary != want.Summary ||
		ref.Endpoint != want.Endpoint || ref.BodyEncoding != want.BodyEncoding {
		t.Fatalf("reference = %+v", ref)
	}
	if fixed(ref) != "[{api-version 2024-01-01}]" || ref.AuthField != "azure_auth" ||
		ref.AuthArgs["service"] != "Microsoft.Test" {
		t.Errorf("fixed %s, auth %s %v", fixed(ref), ref.AuthField, ref.AuthArgs)
	}
	if ref.Source != (apiref.Source{
		Name:     "Azure/azure-rest-api-specs",
		Document: testOpFile + " (info.version 2024-01-01)", Version: specTestSHA, SHA256: "feed",
	}) {
		t.Errorf("source = %+v", ref.Source)
	}
	if ref.Pagination != (apiref.Pagination{Style: "next-link", OutputToken: "nextLink", Items: "value"}) ||
		!hasLimitation(ref, "nextLink URL") || !hasLimitation(ref, "published in Azure/azure-rest-api-specs") {
		t.Errorf("pagination %+v, limitations %q", ref.Pagination, ref.Limitations)
	}
	if len(ref.Inputs) != 1 || ref.Inputs[0].Name != "subscriptionId" || !ref.Inputs[0].Required ||
		ref.Inputs[0].Location != apiref.LocationPath || len(ref.Gaps) != 0 {
		t.Errorf("inputs %+v, gaps %q", ref.Inputs, ref.Gaps)
	}
	if ref.Response != (apiref.Response{Encoding: "json", Parse: "JSON.parse(response.body)"}) {
		t.Errorf("response = %+v", ref.Response)
	}
}

func TestRenderOperation_APIVersion(t *testing.T) {
	t.Parallel()
	enum1 := `{"name":"api-version","in":"query","required":true,"type":"string","enum":["2015-11-01"]}`
	inline := `{"name":"api-version","in":"query","required":true,"type":"string","description":"The API version."}`
	multiHit := `{"name":"api-version","in":"query","required":true,"type":"string","enum":["2023-01-01","2024-01-01"]}`
	multiMiss := `{"name":"api-version","in":"query","required":true,"type":"string","enum":["2020-01-01","2021-01-01"]}`
	cases := []struct {
		name, version, param, fixed, apiVersion, limitation string
		input                                               bool
	}{
		{"shared uses info.version", "2024-01-01", pVersion, "[{api-version 2024-01-01}]", "2024-01-01", "", false},
		{"shared falls back to the dir", "1.0", pVersion, "[{api-version 2024-01-01}]", "2024-01-01", "", false},
		{"single enum sends its value", "2026-05-15", enum1, "[{api-version 2015-11-01}]", "2015-11-01", "", false},
		{
			"multi enum with the doc version",
			"2024-01-01",
			multiHit,
			"[{api-version 2024-01-01}]",
			"2024-01-01",
			"",
			false,
		},
		{"multi enum without it", "2024-01-01", multiMiss, "[]", "", "lists 2020-01-01, 2021-01-01", true},
		{"inline without enum", "2024-01-01", inline, "[]", "", "generic operation", true},
		{
			"no parameter",
			"2024-01-01",
			"",
			"[{api-version 2024-01-01}]",
			"2024-01-01",
			"declares no api-version",
			false,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			params := []string{pSub}
			if c.param != "" {
				params = append(params, c.param)
			}
			ref := renderOne(t, c.version, `"paths":`+op(thingsKey, "get", "", params...), "GET", thingsKey, false)
			gotInput := slices.ContainsFunc(ref.Inputs, func(in apiref.Input) bool { return in.Name == "api-version" })
			if fixed(ref) != c.fixed || ref.APIVersion != c.apiVersion || gotInput != c.input ||
				(c.limitation != "" && !hasLimitation(ref, c.limitation)) {
				t.Fatalf("fixed %s, api_version %q, input %v, limitations %q", fixed(ref), ref.APIVersion, gotInput,
					ref.Limitations)
			}
			// The file's own version survives in the provenance even when the template sends another.
			if !strings.HasSuffix(ref.Source.Document, "(info.version "+c.version+")") {
				t.Fatalf("source document %q lost info.version %s", ref.Source.Document, c.version)
			}
		})
	}
}

// TestEnumValue pins both wire forms of an enum value: a JSON string's text, and any other JSON value as written.
func TestEnumValue(t *testing.T) {
	t.Parallel()
	for raw, want := range map[string]string{`"on"`: "on", `1`: "1", `true`: "true"} {
		if got := enumValue(json.RawMessage(raw)); got != want {
			t.Errorf("enumValue(%s) = %q, want %q", raw, got, want)
		}
	}
}

// TestSourceDocument pins the provenance with and without a declared version.
func TestSourceDocument(t *testing.T) {
	t.Parallel()
	in := renderInput{Doc: &swaggerDoc{}, File: IndexFile{Path: "p.json"}}
	if got := sourceDocument(in); got != "p.json" {
		t.Errorf("no info.version = %q", got)
	}
	in.Doc.Info.Version = "2026-05-15"
	if got := sourceDocument(in); got != "p.json (info.version 2026-05-15)" {
		t.Errorf("with info.version = %q", got)
	}
}

func TestRenderOperation_PathRules(t *testing.T) {
	t.Parallel()
	roleKey := "/{roleId}?disambiguation_dummy"
	roleID := `{"name":"roleId","in":"path","required":true,"type":"string","x-ms-skip-url-encoding":true}`
	ref := renderOne(t, "2024-01-01", `"x-ms-paths":`+op(roleKey, "get", "", roleID, pVersion), "GET", roleKey, true)
	if ref.PathTemplate != "/{roleId+}" || fixed(ref) != "[{api-version 2024-01-01}]" ||
		ref.AuthArgs["service"] != "<Namespace>" || ref.Service != "Microsoft.Test" ||
		!hasLimitation(ref, "after the last /providers/") || !hasLimitation(ref, "drop its leading '/'") {
		t.Fatalf("role: path %q fixed %s auth %v Service %q limitations %q", ref.PathTemplate, fixed(ref),
			ref.AuthArgs, ref.Service, ref.Limitations)
	}

	kustoKey := "/subscriptions/{subscriptionId}/providers/Microsoft.Test/ops?operationResultResponseType=Location&$expand=x&bare"
	expand := `{"name":"$expand","in":"query","required":true,"type":"string","enum":["Properties"]}`
	ref = renderOne(t, "2024-01-01", `"x-ms-paths":`+op(kustoKey, "get", "", pSub, pVersion, expand), "GET",
		kustoKey, true)
	if fixed(ref) != "[{operationResultResponseType Location} {api-version 2024-01-01} {$expand Properties}]" {
		t.Errorf("kusto fixed = %s", fixed(ref))
	}

	genericKey := "/subscriptions/{subscriptionId}/resourcegroups/{rg}/providers/{resourceProviderNamespace}/" +
		"{parentResourcePath}/{resourceType}/{name}"
	parent := `{"name":"parentResourcePath","in":"path","required":true,"type":"string","x-ms-skip-url-encoding":true}`
	fixedType := `{"name":"resourceType","in":"path","required":true,"type":"string","enum":["vaults"]}`
	ref = renderOne(t, "2024-01-01", `"paths":`+op(genericKey, "get", "", pSub, parent, fixedType, pVersion), "GET",
		genericKey, false)
	if ref.PathTemplate != "/subscriptions/{subscriptionId}/resourcegroups/{rg}/providers/"+
		"{resourceProviderNamespace}/{parentResourcePath+}/vaults/{name}" {
		t.Fatalf("generic path = %q", ref.PathTemplate)
	}
	names := make([]string, 0, len(ref.Inputs))
	for _, in := range ref.Inputs {
		names = append(names, in.Name+":"+in.Description)
	}
	if fmt.Sprint(names) != "[subscriptionId: parentResourcePath:"+asReturnedDesc+" rg:a path segment "+
		"resourceProviderNamespace:a path segment name:a path segment]" {
		t.Errorf("inputs = %v", names)
	}
	if ref.AuthArgs["service"] != "<Namespace>" || ref.Service != "Microsoft.Test" ||
		!hasLimitation(ref, "leave no empty segment (//) when parentResourcePath is empty") {
		t.Errorf("generic auth %v Service %q limitations %q", ref.AuthArgs, ref.Service, ref.Limitations)
	}
}

// asReturnedDesc is the description of a greedy x-ms-skip-url-encoding input that declares none.
const asReturnedDesc = "already URL-encoded: send the value as returned (for example a resource ID), without " +
	"percent-encoding it again"

// TestRenderOperation_SkipEncodingSentAsReturned pins that a greedy x-ms-skip-url-encoding input is described as
// already URL-encoded, ahead of its own text and within the description bound, with one limitation naming every such
// input, and that an ordinary path label and a skip-encoding parameter the path does not use get neither.
func TestRenderOperation_SkipEncodingSentAsReturned(t *testing.T) {
	t.Parallel()
	key := "/{scope}/providers/Microsoft.Test/things/{name}/{unused}"
	scope := `{"name":"scope","in":"path","required":true,"type":"string","x-ms-skip-url-encoding":true,` +
		`"description":"The scope."}`
	long := `{"name":"name","in":"path","required":true,"type":"string","x-ms-skip-url-encoding":true,` +
		`"description":"` + strings.Repeat("d", 400) + `"}`
	ref := renderOne(t, "2024-01-01", `"paths":`+op(key, "get", "", scope, long, pVersion), "GET", key, false)
	desc := map[string]string{}
	for _, in := range ref.Inputs {
		desc[in.Name] = in.Description
	}
	if want := strings.TrimSuffix(refAsReturnedDesc, "; ") + "; The scope."; desc["scope"] != want {
		t.Errorf("scope description = %q, want %q", desc["scope"], want)
	}
	if got := desc["name"]; !strings.HasPrefix(got, refAsReturnedDesc) ||
		len([]rune(got)) > apiref.MaxInputDescription {
		t.Errorf("name description = %q (%d runes), want the prefix within %d", got, len([]rune(got)),
			apiref.MaxInputDescription)
	}
	if desc["unused"] != refPathSegment {
		t.Errorf("undeclared label description = %q", desc["unused"])
	}
	n := 0
	for _, lim := range ref.Limitations {
		if strings.Contains(lim, "takes a value as returned") {
			n++
			if !strings.HasPrefix(lim, "scope, name takes") {
				t.Errorf("limitation = %q, want it to name scope and name", lim)
			}
		}
	}
	if n != 1 {
		t.Errorf("%d as-returned limitations, want 1: %q", n, ref.Limitations)
	}

	plain := "/subscriptions/{subscriptionId}/providers/Microsoft.Test/things/{name}"
	named := `{"name":"name","in":"path","required":true,"type":"string","description":"The name."}`
	notInPath := `{"name":"other","in":"query","type":"string","x-ms-skip-url-encoding":true}`
	ref = renderOne(
		t,
		"2024-01-01",
		`"paths":`+op(plain, "get", "", pSub, named, notInPath, pVersion),
		"GET",
		plain,
		false,
	)
	for _, in := range ref.Inputs {
		if strings.Contains(in.Description, "already URL-encoded") {
			t.Errorf("input %s description = %q, want no as-returned prefix", in.Name, in.Description)
		}
	}
	if hasLimitation(ref, "takes a value as returned") {
		t.Errorf("ordinary path got the as-returned limitation: %q", ref.Limitations)
	}
}

func TestRenderOperation_Service(t *testing.T) {
	t.Parallel()
	for key, want := range map[string]string{
		"/subscriptions/{subscriptionId}/resourcegroups":                       "Microsoft.Resources",
		"/subscriptions/{subscriptionId}/providers/Microsoft.Test":             "Microsoft.Resources",
		"/{scope+}/providers/Microsoft.Authorization/roleAssignments":          "Microsoft.Authorization",
		"/subscriptions/{subscriptionId}/providers/Microsoft.Other/things/{x}": "Microsoft.Other",
		"/subscriptions/{s}/providers/{ns}/things":                             "",
		"/subscriptions/{s}/providers/Microsoft.Test/things/{rest+}":           "",
		"/{id+}": "",
	} {
		got, ok := derivedService(key)
		if (want == "") == ok || got != want {
			t.Errorf("derivedService(%q) = %q, %v, want %q", key, got, ok, want)
		}
	}
	key := "/subscriptions/{subscriptionId}/providers/Microsoft.Other/things"
	ref := renderOne(t, "2024-01-01", `"paths":`+op(key, "get", "", pSub, pVersion), "GET", key, false)
	if ref.AuthArgs["service"] != "Microsoft.Other" || ref.Service != "Microsoft.Other" ||
		!hasLimitation(ref, "azure_auth.service must be Microsoft.Other") {
		t.Errorf("other: %v %q %q", ref.AuthArgs, ref.Service, ref.Limitations)
	}
}

// TestQueryEscape pins the one escaping a fixed query pair gets: '&', '#', '=', '+', '%' and a space never survive
// raw, '$' does, and the result parses back to the original through net/url, as the server reads it.
func TestQueryEscape(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"a&b c#d": "a%26b%20c%23d",
		"$filter": "$filter",
		"x=y+z%":  "x%3Dy%2Bz%25",
		"resourceType eq 'Microsoft.KeyVault/vaults'": "resourceType%20eq%20%27Microsoft.KeyVault%2Fvaults%27",
	} {
		got := queryEscape(in)
		if got != want {
			t.Errorf("queryEscape(%q) = %q, want %q", in, got, want)
		}
		if back, err := url.QueryUnescape(got); err != nil || back != in {
			t.Errorf("QueryUnescape(%q) = %q, %v; want %q", got, back, err, in)
		}
	}
}

func TestRenderOperation_Inputs(t *testing.T) {
	t.Parallel()
	params := []string{
		pSub, pVersion,
		`{"name":"$filter","in":"query","required":true,"type":"string","enum":["resourceType eq 'x'"]}`,
		`{"name":"x-ms-fixed","in":"header","required":true,"type":"string","enum":["on"]}`,
		`{"name":"tags","in":"query","required":true,"type":"array","collectionFormat":"csv","description":"tag list"}`,
		`{"name":"ids","in":"query","required":true,"type":"array","collectionFormat":"multi"}`,
		`{"name":"opt","in":"query","type":"array","collectionFormat":"pipes"}`,
		`{"name":"x-ms-client-request-id","in":"header","type":"string"}`,
		`{"name":"weird","in":"cookie","required":true,"type":"string"}`,
		`{"name":"quiet","in":"cookie","type":"string"}`,
		`{"$ref":"#/parameters/Missing"}`,
	}
	ref := renderOne(t, "2024-01-01", `"paths":`+op(thingsKey, "get", "", params...), "GET", thingsKey, false)
	if !strings.Contains(fixed(ref), "{$filter resourceType%20eq%20%27x%27}") ||
		fmt.Sprint(ref.FixedHeaders) != "[{x-ms-fixed on}]" {
		t.Fatalf("fixed %s headers %v", fixed(ref), ref.FixedHeaders)
	}
	// The URL the tool emits, through the builder it uses, carries the value escaped exactly once.
	if u := apiref.TemplateURL(ref); !strings.Contains(u, "&$filter=resourceType%20eq%20%27x%27") &&
		!strings.Contains(u, "?$filter=resourceType%20eq%20%27x%27") {
		t.Fatalf("template URL = %s", u)
	}
	byName := map[string]apiref.Input{}
	for _, in := range ref.Inputs {
		byName[in.Name] = in
	}
	if in := byName["tags"]; !in.Renderable || in.Description != "(comma-separated) tag list" {
		t.Errorf("tags = %+v", in)
	}
	if in := byName["ids"]; in.Renderable || in.Type != "array, collectionFormat multi" {
		t.Errorf("ids = %+v", in)
	}
	if _, listed := byName["opt"]; listed || !hasLimitation(ref, "optional input opt (collectionFormat pipes)") {
		t.Errorf("opt listed %v, limitations %q", listed, ref.Limitations)
	}
	if in := byName["x-ms-client-request-id"]; in.Required || in.Location != apiref.LocationHeader {
		t.Errorf("request id = %+v", in)
	}
	if !hasGap(ref, "required input ids (array, collectionFormat multi in query) cannot be rendered") ||
		!hasGap(ref, "required input weird (in cookie) cannot be rendered") ||
		!hasGap(ref, "a parameter could not be resolved") {
		t.Errorf("gaps = %q", ref.Gaps)
	}
	if _, listed := byName["quiet"]; listed {
		t.Errorf("an optional input in an unknown location is listed")
	}
	if !ref.Inputs[0].Required || ref.Inputs[len(ref.Inputs)-1].Required {
		t.Errorf("required inputs do not come first: %+v", ref.Inputs)
	}
}

func TestRenderOperation_Body(t *testing.T) {
	t.Parallel()
	defs := `"definitions":{
		"VM":{"allOf":[{"$ref":"#/definitions/Tracked"}],"required":["properties","id","count"],
			"properties":{"properties":{"type":"object"},"id":{"type":"string","readOnly":true},
			"count":{"type":"integer","description":"how many"}}},
		"Tracked":{"required":["location"],"properties":{"location":{"type":"string"}}},
		"Str":{"type":"string"}}`
	key := thingsKey + "/{name}"
	name := `{"name":"name","in":"path","required":true,"type":"string"}`
	body := func(schema string, required bool) string {
		return fmt.Sprintf(`{"name":"p","in":"body","required":%v,"schema":%s}`, required, schema)
	}
	ref := renderOne(t, "2024-01-01", `"paths":`+op(key, "put", "", pSub, name, pVersion,
		body(`{"$ref":"#/definitions/VM"}`, true))+","+defs, "PUT", key, false)
	if ref.BodyEncoding != apiref.BodyJSON || fmt.Sprint(ref.FixedHeaders) != "[{Content-Type application/json}]" {
		t.Fatalf("encoding %s headers %v", ref.BodyEncoding, ref.FixedHeaders)
	}
	var bodyInputs []string
	for _, in := range ref.Inputs {
		if in.Location == apiref.LocationBody {
			bodyInputs = append(bodyInputs, fmt.Sprintf("%s:%s:%v", in.Name, in.Type, in.Renderable))
		}
	}
	if fmt.Sprint(bodyInputs) != "[count:integer:true location:string:true properties:object:false]" ||
		!hasGap(ref, "required input properties (object in body) cannot be rendered") {
		t.Errorf("body inputs %v gaps %q", bodyInputs, ref.Gaps)
	}

	for _, c := range []struct {
		name, param, gap, limitation string
	}{
		{"optional", body(`{"$ref":"#/definitions/VM"}`, false), "", "optional request body is not rendered"},
		{"not an object", body(`{"$ref":"#/definitions/Str"}`, true), "request body is not a JSON object", ""},
		{"unresolvable", body(`{"$ref":"#/definitions/None"}`, true), "request body is not a JSON object", ""},
		{
			"form data", `{"name":"f","in":"formData","required":true,"type":"file"}`,
			"request body is not a JSON object", "",
		},
	} {
		r := renderOne(t, "2024-01-01", `"paths":`+op(key, "put", "", pSub, name, pVersion, c.param)+","+defs,
			"PUT", key, false)
		if (c.gap != "" && !hasGap(r, c.gap)) || (c.limitation != "" && !hasLimitation(r, c.limitation)) {
			t.Errorf("%s: gaps %q limitations %q", c.name, r.Gaps, r.Limitations)
		}
	}
}

func TestRenderOperation_ResponseExtensions(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		extra, style, token, items, limitation string
	}{
		{`"x-ms-pageable":{}`, "next-link", "nextLink", "value", "nextLink URL"},
		{
			`"x-ms-pageable":{"nextLinkName":"@odata.nextLink","itemName":"items"}`, "next-link", "@odata.nextLink",
			"items", "nextLink URL",
		},
		{`"x-ms-pageable":{"nextLinkName":null}`, "unspecified", "", "", ""},
		{`"x-ms-pageable":{"nextLinkName":7}`, "unspecified", "", "", "x-ms-pageable extension is malformed"},
		{`"x-ms-pageable":[]`, "unspecified", "", "", "x-ms-pageable extension is malformed"},
		{
			`"x-ms-long-running-operation":true`, "unspecified", "", "",
			"Azure-AsyncOperation if present. Otherwise, use Location if supplied.",
		},
	} {
		ref := renderOne(t, "2024-01-01", `"paths":`+op(thingsKey, "get", c.extra, pSub, pVersion), "GET",
			thingsKey, false)
		want := apiref.Pagination{Style: c.style, OutputToken: c.token, Items: c.items}
		if ref.Pagination != want || (c.limitation != "" && !hasLimitation(ref, c.limitation)) {
			t.Errorf("%s: pagination %+v limitations %q", c.extra, ref.Pagination, ref.Limitations)
		}
	}
}

func TestRenderOperation_Errors(t *testing.T) {
	t.Parallel()
	if _, err := renderFixture(t, "2024-01-01", `"paths":`+op(thingsKey, "get", "", pSub, pVersion), "PUT",
		thingsKey, false, NewBudget(1<<20)); !errors.Is(err, ErrSpecsRejected) {
		t.Errorf("missing operation error = %v, want ErrSpecsRejected", err)
	}
	if _, err := renderFixture(t, "2024-01-01", `"paths":`+op(thingsKey, "get", "", pSub, pVersion), "GET",
		thingsKey, false, NewBudget(8)); !errors.Is(err, ErrBudgetExceeded) {
		t.Errorf("budget error = %v, want ErrBudgetExceeded", err)
	}
	full := newRefResolver(newSpecFakeFiles(nil), refIndex(testOpFile), NewBudget(1<<20))
	for i := range maxRefFiles {
		if err := full.add(fmt.Sprintf("specification/x/f%02d.json", i), &swaggerDoc{}); err != nil {
			t.Fatalf("add %d: %v", i, err)
		}
	}
	doc, _ := decodeSwagger([]byte(`{"info":{"version":"2024-01-01"},"paths":` + op(thingsKey, "get", "", pSub,
		pVersion) + `}`))
	if _, err := renderOperation(context.Background(), renderInput{
		Doc: doc, File: IndexFile{Path: testOpFile, Blob: fmt.Sprintf("%040x", 1)},
		Dir: IndexDir{Kind: kindStable, Name: "2024-01-01"}, Group: "test/Test",
		Op: OpSummary{ID: "Op_Id", Method: "GET", Path: thingsKey}, Commit: specTestSHA,
		Endpoint: "https://management.azure.com", Service: "Microsoft.Test", Resolver: full,
	}); !errors.Is(err, errRefLimit) {
		t.Errorf("an operation file past the per-lookup file bound: err = %v, want errRefLimit", err)
	}
	key := thingsKey + "/{name}"
	body := `{"name":"p","in":"body","required":true,"schema":{"$ref":"` + commonRef[:len(commonRef)-len("parameters/")] +
		`definitions/X"}}`
	if _, err := renderFixture(t, "2024-01-01", `"paths":`+op(key, "put", "", body), "PUT", key, false,
		NewBudget(8)); !errors.Is(err, ErrBudgetExceeded) {
		t.Errorf("body budget error = %v, want ErrBudgetExceeded", err)
	}
}

// TestRenderOperation_ParameterReplacement verifies that an operation parameter replaces a path item parameter.
func TestRenderOperation_ParameterReplacement(t *testing.T) {
	t.Parallel()
	// Path item has subscriptionId with no description, operation overrides it with a description.
	pathSub := `{"$ref":"` + commonRef + `SubscriptionIdParameter"}`
	opSub := `{"name":"subscriptionId","in":"path","required":true,"type":"string","description":"the subscription"}`
	pathItem := `{"parameters":[` + pathSub + `],"get":{"operationId":"Op_Id","parameters":[` + opSub + `,` + pVersion + `]}}`
	body := `{"info":{"version":"2024-01-01"},"paths":{` + fmt.Sprintf("%q", thingsKey) + `:` + pathItem + `}}`
	doc, err := decodeSwagger([]byte(body))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	files := newSpecFakeFiles(map[string]string{commonFile: renderCommon})
	r := newRefResolver(files, refIndex(testOpFile, commonFile), NewBudget(1<<20))
	ref, err := renderOperation(context.Background(), renderInput{
		Doc: doc, File: IndexFile{Path: testOpFile, Blob: fmt.Sprintf("%040x", 1)},
		Dir: IndexDir{Kind: kindStable, Name: "2024-01-01"}, Group: "test/Test",
		Op: OpSummary{ID: "Op_Id", Method: "GET", Path: thingsKey}, Commit: specTestSHA,
		Endpoint: "https://management.azure.com", Service: "Microsoft.Test", SHA256: "feed",
		Selector: "test/Test@stable/2024-01-01", Resolver: r,
	})
	if err != nil {
		t.Fatalf("renderOperation: %v", err)
	}
	// Should have exactly one subscriptionId input with the operation's description.
	count := 0
	var desc string
	for _, in := range ref.Inputs {
		if in.Name == "subscriptionId" {
			count++
			desc = in.Description
		}
	}
	if count != 1 || desc != "the subscription" {
		t.Errorf("subscriptionId: count=%d desc=%q, want count=1 desc=\"the subscription\"", count, desc)
	}
}

// TestRenderOperation_UnknownBodyProperty covers the case where a required field is not in properties.
func TestRenderOperation_UnknownBodyProperty(t *testing.T) {
	t.Parallel()
	// A required field "missing" is not in properties (malformed but possible).
	defs := `"definitions":{"Thing":{"type":"object","required":["missing","present"],"properties":{"present":{"type":"string"}}}}`
	key := thingsKey + "/{name}"
	name := `{"name":"name","in":"path","required":true,"type":"string"}`
	body := `{"name":"p","in":"body","required":true,"schema":{"$ref":"#/definitions/Thing"}}`
	ref := renderOne(
		t,
		"2024-01-01",
		`"paths":`+op(key, "put", "", pSub, name, pVersion, body)+","+defs,
		"PUT",
		key,
		false,
	)
	// Should have present as a body input.
	hasPresent := slices.ContainsFunc(ref.Inputs, func(in apiref.Input) bool {
		return in.Name == "present" && in.Location == apiref.LocationBody
	})
	// Should have missing as an unrenderable body input (type "unknown").
	hasMissing := slices.ContainsFunc(ref.Inputs, func(in apiref.Input) bool {
		return in.Name == "missing" && in.Location == apiref.LocationBody && in.Type == "unknown"
	})
	if !hasPresent || !hasMissing {
		t.Errorf("body inputs: hasPresent=%v hasMissing=%v; inputs=%+v", hasPresent, hasMissing, ref.Inputs)
	}
}

// TestRenderOperation_RequiredFirst verifies required inputs come before optional ones.
func TestRenderOperation_RequiredFirst(t *testing.T) {
	t.Parallel()
	defs := `"definitions":{"Thing":{"required":["count"],"properties":{"count":{"type":"integer"}}}}`
	key := thingsKey + "/{name}"
	name := `{"name":"name","in":"path","required":true,"type":"string"}`
	opt := `{"name":"opt","in":"query","type":"string"}`
	body := `{"name":"p","in":"body","required":true,"schema":{"$ref":"#/definitions/Thing"}}`
	ref := renderOne(t, "2024-01-01", `"paths":`+op(key, "put", "", pSub, name, pVersion, opt, body)+","+defs,
		"PUT", key, false)
	// Required inputs must come first.
	firstOptional := -1
	for i, in := range ref.Inputs {
		if !in.Required {
			firstOptional = i
			break
		}
	}
	if firstOptional == -1 {
		t.Fatalf("no optional input found")
	}
	for i := firstOptional + 1; i < len(ref.Inputs); i++ {
		if ref.Inputs[i].Required {
			t.Errorf("required input %s at position %d after optional input at %d", ref.Inputs[i].Name, i,
				firstOptional)
		}
	}
}

// TestRenderOperation_OptionalSingleValueEnum verifies an optional single-value enum remains an input.
func TestRenderOperation_OptionalSingleValueEnum(t *testing.T) {
	t.Parallel()
	opt := `{"name":"mode","in":"query","type":"string","enum":["fast"]}`
	ref := renderOne(t, "2024-01-01", `"paths":`+op(thingsKey, "get", "", pSub, pVersion, opt), "GET", thingsKey,
		false)
	// Should have mode as an input, not in FixedQuery.
	hasInput := slices.ContainsFunc(ref.Inputs, func(in apiref.Input) bool { return in.Name == "mode" })
	hasFixed := slices.ContainsFunc(ref.FixedQuery, func(p apiref.Param) bool { return p.Key == "mode" })
	if !hasInput || hasFixed {
		t.Errorf("mode: input=%v fixed=%v, want input=true fixed=false", hasInput, hasFixed)
	}
}

// TestRenderOperation_ServicePlaceholder verifies ref.Service equals the lookup's service in placeholder cases.
func TestRenderOperation_ServicePlaceholder(t *testing.T) {
	t.Parallel()
	roleKey := "/{roleId}?disambiguation_dummy"
	roleID := `{"name":"roleId","in":"path","required":true,"type":"string","x-ms-skip-url-encoding":true}`
	ref := renderOne(t, "2024-01-01", `"x-ms-paths":`+op(roleKey, "get", "", roleID, pVersion), "GET", roleKey, true)
	if ref.Service != "Microsoft.Test" || ref.AuthArgs["service"] != "<Namespace>" {
		t.Errorf("role: Service=%q AuthArgs[service]=%q, want Microsoft.Test and <Namespace>", ref.Service,
			ref.AuthArgs["service"])
	}

	genericKey := "/subscriptions/{subscriptionId}/resourcegroups/{rg}/providers/{resourceProviderNamespace}/" +
		"{parentResourcePath}/{resourceType}/{name}"
	parent := `{"name":"parentResourcePath","in":"path","required":true,"type":"string","x-ms-skip-url-encoding":true}`
	fixedType := `{"name":"resourceType","in":"path","required":true,"type":"string","enum":["vaults"]}`
	ref = renderOne(t, "2024-01-01", `"paths":`+op(genericKey, "get", "", pSub, parent, fixedType, pVersion), "GET",
		genericKey, false)
	if ref.Service != "Microsoft.Test" || ref.AuthArgs["service"] != "<Namespace>" {
		t.Errorf("generic: Service=%q AuthArgs[service]=%q, want Microsoft.Test and <Namespace>", ref.Service,
			ref.AuthArgs["service"])
	}
}

// TestRenderOperation_XMsPathsEscaping verifies fixed query values from x-ms-paths are escaped.
func TestRenderOperation_XMsPathsEscaping(t *testing.T) {
	t.Parallel()
	key := "/subscriptions/{subscriptionId}/providers/Microsoft.Test/ops?mode=quick%20start&filter=type%20eq%20'x'"
	ref := renderOne(t, "2024-01-01", `"x-ms-paths":`+op(key, "get", "", pSub, pVersion), "GET", key, true)
	// The unescaped values "quick start" and "type eq 'x'" should be escaped in FixedQuery.
	hasMode := slices.ContainsFunc(ref.FixedQuery, func(p apiref.Param) bool {
		return p.Key == "mode" && p.Value == "quick%20start"
	})
	hasFilter := slices.ContainsFunc(ref.FixedQuery, func(p apiref.Param) bool {
		return p.Key == "filter" && p.Value == "type%20eq%20%27x%27"
	})
	if !hasMode || !hasFilter {
		t.Errorf("fixed query: mode=%v filter=%v; query=%v", hasMode, hasFilter, ref.FixedQuery)
	}
}

// TestRenderOperation_CaseVariantNamespace verifies case-insensitive namespace comparison.
func TestRenderOperation_CaseVariantNamespace(t *testing.T) {
	t.Parallel()
	key := "/subscriptions/{subscriptionId}/providers/Microsoft.Other/things"
	ref := renderOne(t, "2024-01-01", `"paths":`+op(key, "get", "", pSub, pVersion), "GET", key, false)
	// Lookup service is "Microsoft.Test", derived is "Microsoft.Other": should have the "namespace is X, not Y" limitation.
	if !hasLimitation(ref, "namespace is Microsoft.Other") {
		t.Errorf("expected namespace mismatch limitation, got %q", ref.Limitations)
	}

	// Now with case-variant lookup service (lowercase), should NOT add the limitation.
	files := newSpecFakeFiles(map[string]string{commonFile: renderCommon})
	r := newRefResolver(files, refIndex(testOpFile, commonFile), NewBudget(1<<20))
	body := `{"info":{"version":"2024-01-01"},"paths":` + op(key, "get", "", pSub, pVersion) + `}`
	doc, _ := decodeSwagger([]byte(body))
	ref2, err := renderOperation(context.Background(), renderInput{
		Doc: doc, File: IndexFile{Path: testOpFile, Blob: fmt.Sprintf("%040x", 1)},
		Dir: IndexDir{Kind: kindStable, Name: "2024-01-01"}, Group: "test/Test",
		Op: OpSummary{ID: "Op_Id", Method: "GET", Path: key}, Commit: specTestSHA,
		Endpoint: "https://management.azure.com", Service: "microsoft.other", SHA256: "feed",
		Selector: "test/Test@stable/2024-01-01", Resolver: r,
	})
	if err != nil {
		t.Fatalf("renderOperation: %v", err)
	}
	// Same namespace, different case: should NOT have the mismatch limitation.
	if hasLimitation(ref2, "namespace is") {
		t.Errorf("case-variant should not add mismatch limitation, got %q", ref2.Limitations)
	}
}

// TestRenderOperation_TrailingGreedyLabel verifies no empty-segment limitation for trailing greedy.
func TestRenderOperation_TrailingGreedyLabel(t *testing.T) {
	t.Parallel()
	key := "/subscriptions/{subscriptionId}/providers/Microsoft.Test/{rest+}"
	rest := `{"name":"rest","in":"path","required":true,"type":"string","x-ms-skip-url-encoding":true}`
	ref := renderOne(t, "2024-01-01", `"paths":`+op(key, "get", "", pSub, pVersion, rest), "GET", key, false)
	// Should NOT have the "leave no empty segment" limitation for a trailing greedy label.
	for _, lim := range ref.Limitations {
		if strings.Contains(lim, "leave no empty segment") && strings.Contains(lim, "rest") {
			t.Errorf("trailing greedy should not have empty-segment limitation, got %q", lim)
		}
	}
}

// TestRenderOperation_InputsTruncated verifies optional inputs are truncated beyond the limit.
func TestRenderOperation_InputsTruncated(t *testing.T) {
	t.Parallel()
	many := []string{pSub, pVersion}
	for i := range apiref.MaxOptionalInputs + 1 {
		many = append(many, fmt.Sprintf(`{"name":"o%02d","in":"query","type":"string"}`, i))
	}
	ref := renderOne(t, "2024-01-01", `"paths":`+op(thingsKey, "get", "", many...), "GET", thingsKey, false)
	if !ref.InputsTruncated || len(ref.Inputs) != apiref.MaxOptionalInputs+1 {
		t.Errorf("truncated %v with %d inputs", ref.InputsTruncated, len(ref.Inputs))
	}
}

// TestRenderOperation_MultiValueEnumLimitation verifies the limitation text for multi-value api-version.
func TestRenderOperation_MultiValueEnumLimitation(t *testing.T) {
	t.Parallel()
	// Multi-value enum without the doc version.
	multiMiss := `{"name":"api-version","in":"query","required":true,"type":"string","enum":["2020-01-01","2021-01-01","2022-01-01"]}`
	ref := renderOne(t, "2024-01-01", `"paths":`+op(thingsKey, "get", "", pSub, multiMiss), "GET", thingsKey, false)
	// Should have the enum-listing limitation, not the generic one.
	if !hasLimitation(ref, "lists 2020-01-01, 2021-01-01, 2022-01-01") {
		t.Errorf("expected enum-listing limitation, got %q", ref.Limitations)
	}

	// Multi-value enum with more than 5 values (none matching doc version).
	many := `{"name":"api-version","in":"query","required":true,"type":"string","enum":["2020-01-01","2021-01-01","2022-01-01","2023-01-01","2025-01-01","2026-01-01","2027-01-01"]}`
	ref = renderOne(t, "2024-01-01", `"paths":`+op(thingsKey, "get", "", pSub, many), "GET", thingsKey, false)
	// Should show first 5, then "and 2 more".
	if !hasLimitation(ref, "lists 2020-01-01, 2021-01-01, 2022-01-01, 2023-01-01, 2025-01-01, and 2 more") {
		t.Errorf("expected enum-listing with overflow, got %q", ref.Limitations)
	}
}

// TestRenderOperation_EmptyGreedyOnlyForParentPaths pins that the empty-segment limitation goes to a mid-path
// greedy label holding a parent path, never to another mid-path greedy label.
func TestRenderOperation_EmptyGreedyOnlyForParentPaths(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]bool{"parentResourcePath": true, "resourceType": false} {
		key := "/subscriptions/{subscriptionId}/providers/Microsoft.Test/{" + name + "}/things"
		p := `{"name":"` + name + `","in":"path","required":true,"type":"string","x-ms-skip-url-encoding":true}`
		ref := renderOne(t, "2024-01-01", `"paths":`+op(key, "get", "", pSub, pVersion, p), "GET", key, false)
		if !strings.Contains(ref.PathTemplate, "{"+name+"+}") {
			t.Fatalf("%s: path = %q, want a greedy label", name, ref.PathTemplate)
		}
		if got := hasLimitation(ref, "leave no empty segment (//) when "+name+" is empty"); got != want {
			t.Errorf("%s mid-path: empty-segment limitation = %v, want %v (%q)", name, got, want, ref.Limitations)
		}
	}
}
