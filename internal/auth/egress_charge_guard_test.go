package auth_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The guard is a syntactic inventory of the places that build or reach an HTTP
// client or transport. It does not prove a site is charged: removing a
// ChargeHTTP call leaves the inventory unchanged, and each reason below is a
// reviewer's record. What it catches is a new site, or a new shape in a listed
// function, so a reviewer decides whether that site is charged.
//
// It does not see a method value such as f := e.Transport called later, a copy
// of a client through a pointer (c := *base in azure NewSpecsHTTPClient), a
// named zero-value result, a local type alias, an elided literal inside a
// composite of clients, or a client built by a helper outside internal/. It
// flags every zero-argument Transport() call by name, HTTP or not. Closing
// those gaps needs type information from go/types.
const (
	netHTTPPath = "net/http"
	oauth2Path  = "golang.org/x/oauth2"
	awsHTTPPath = "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	fileScope   = "<file scope>"
)

// uncharged lists each site the detector finds in file, as "<function>: <shape>"
// in source order. It fails on a method whose receiver declName cannot name.
func uncharged(file *ast.File) ([]string, error) {
	imports := importNames(file)
	var hits []string
	for _, decl := range file.Decls {
		owner, err := declName(decl)
		if err != nil {
			return nil, err
		}
		ast.Inspect(decl, func(node ast.Node) bool {
			if shape := clientShape(node, imports); shape != "" {
				hits = append(hits, owner+": "+shape)
			}

			return true
		})
	}

	return hits, nil
}

// unchargedAt runs the detector on the file at path.
func unchargedAt(path string) ([]string, error) {
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	hits, err := uncharged(file)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}

	return hits, nil
}

func importNames(file *ast.File) map[string]string {
	names := make(map[string]string, len(file.Imports))
	for _, spec := range file.Imports {
		path, _ := strconv.Unquote(spec.Path.Value) // The parser accepted the literal.
		name := path[strings.LastIndex(path, "/")+1:]
		if spec.Name != nil {
			name = spec.Name.Name
		}
		names[name] = path
	}

	return names
}

// declName names decl as Func, Type.Method or fileScope. The parser accepts
// receivers the compiler rejects, such as () and (r []int), so a receiver
// without a type name is an error.
func declName(decl ast.Decl) (string, error) {
	fn, ok := decl.(*ast.FuncDecl)
	if !ok {
		return fileScope, nil
	}
	if fn.Recv == nil {
		return fn.Name.Name, nil
	}
	if len(fn.Recv.List) == 0 {
		return "", fmt.Errorf("method %s has an empty receiver list", fn.Name.Name)
	}
	recv := fn.Recv.List[0].Type
	for {
		switch expr := recv.(type) {
		case *ast.ParenExpr:
			recv = expr.X
		case *ast.StarExpr:
			recv = expr.X
		case *ast.IndexExpr:
			recv = expr.X
		case *ast.IndexListExpr:
			recv = expr.X
		case *ast.Ident:
			return expr.Name + "." + fn.Name.Name, nil
		default:
			return "", fmt.Errorf("method %s has a receiver with no type name (%T)", fn.Name.Name, expr)
		}
	}
}

// qualified returns the selector name when expr is pkg.Name for the package at path.
func qualified(expr ast.Expr, imports map[string]string, path string) string {
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	pkg, ok := sel.X.(*ast.Ident)
	if !ok || imports[pkg.Name] != path {
		return ""
	}

	return sel.Sel.Name
}

func isClientType(expr ast.Expr, imports map[string]string) string {
	if name := qualified(expr, imports, netHTTPPath); name == "Client" || name == "Transport" {
		return "http." + name
	}

	return ""
}

func clientShape(node ast.Node, imports map[string]string) string {
	switch n := node.(type) {
	case *ast.CompositeLit:
		if typ := isClientType(n.Type, imports); typ != "" {
			return typ + " literal"
		}
	case *ast.ValueSpec:
		if typ := isClientType(n.Type, imports); typ != "" && len(n.Values) == 0 {
			return "zero " + typ + " var"
		}
	case *ast.SelectorExpr:
		if name := qualified(n, imports, netHTTPPath); name == "DefaultClient" || name == "DefaultTransport" {
			return "http." + name
		}
	case *ast.CallExpr:
		return callShape(n, imports)
	}

	return ""
}

func callShape(call *ast.CallExpr, imports map[string]string) string {
	if ident, ok := call.Fun.(*ast.Ident); ok && ident.Name == "new" && len(call.Args) == 1 {
		if typ := isClientType(call.Args[0], imports); typ != "" {
			return "new(" + typ + ")"
		}
	}
	switch name := qualified(call.Fun, imports, netHTTPPath); name {
	case "Get", "Head", "Post", "PostForm":
		return "http." + name + " call"
	}
	if qualified(call.Fun, imports, oauth2Path) == "NewClient" {
		return "oauth2.NewClient call"
	}
	if qualified(call.Fun, imports, awsHTTPPath) == "NewBuildableClient" {
		return "awshttp.NewBuildableClient call"
	}
	if sel, ok := call.Fun.(*ast.SelectorExpr); ok && len(call.Args) == 0 &&
		(sel.Sel.Name == "Transport" || sel.Sel.Name == "GetTransport") {
		return sel.Sel.Name + "() call"
	}

	return ""
}

func TestUnchargedDetector(t *testing.T) {
	t.Parallel()

	const header = "package p\n\nimport (\n\t\"net/http\"\n\tawshttp \"" + awsHTTPPath + "\"\n\t\"" +
		oauth2Path + "\"\n)\n\n"
	cases := map[string]struct {
		src  string
		want []string
	}{
		"client literal": {header + "func f() any { return &http.Client{} }", []string{"f: http.Client literal"}},
		"transport literal": {
			header + "func f() any { return http.Transport{} }",
			[]string{"f: http.Transport literal"},
		},
		"new client": {header + "func f() any { return new(http.Client) }", []string{"f: new(http.Client)"}},
		"new transport": {
			header + "func f() any { return new(http.Transport) }",
			[]string{"f: new(http.Transport)"},
		},
		"zero client var": {
			header + "func f() any { var c http.Client; return &c }", []string{"f: zero http.Client var"},
		},
		"file scope var": {header + "var t http.Transport", []string{fileScope + ": zero http.Transport var"}},
		"default client": {header + "func f() any { return http.DefaultClient }", []string{"f: http.DefaultClient"}},
		"default transport": {
			header + "var t = http.DefaultTransport",
			[]string{fileScope + ": http.DefaultTransport"},
		},
		"package send": {
			header + "func f() { http.Get(\"\"); http.Head(\"\"); http.Post(\"\", \"\", nil); http.PostForm(\"\", nil) }",
			[]string{"f: http.Get call", "f: http.Head call", "f: http.Post call", "f: http.PostForm call"},
		},
		"oauth2 client": {
			header + "func f() any { return oauth2.NewClient(nil, nil) }",
			[]string{"f: oauth2.NewClient call"},
		},
		"aws client": {
			header + "func f() any { return awshttp.NewBuildableClient() }",
			[]string{"f: awshttp.NewBuildableClient call"},
		},
		"transport methods": {
			header + "type E[T any] struct{}\n\nfunc (e *E[T]) f(b any) { e.Transport(); b.GetTransport() }",
			[]string{"E.f: Transport() call", "E.f: GetTransport() call"},
		},
		"aliased import": {
			"package p\n\nimport nethttp \"net/http\"\n\nfunc f() any { return &nethttp.Client{} }",
			[]string{"f: http.Client literal"},
		},
		"charged only": {
			header + "func f(e, c any) any { e.Transport(c); return e.ChargeHTTP(c) }", nil,
		},
		"other package": {
			"package p\n\nimport http \"example.com/http\"\n\nfunc f() any { return &http.Client{} }", nil,
		},
		"two type parameters": {
			header + "type C[K, V any] struct{}\n\nfunc (c *C[K, V]) f() any { return http.DefaultClient }",
			[]string{"C.f: http.DefaultClient"},
		},
		"parenthesized receiver": {
			header + "type C[K, V any] struct{}\n\n" +
				"func (c *(C[K, V])) f() any { return http.DefaultClient }\n" +
				"func (c (*C[K, V])) g() any { return http.DefaultClient }",
			[]string{"C.f: http.DefaultClient", "C.g: http.DefaultClient"},
		},
		"value receiver": {
			header + "type T struct{}\n\nfunc (T) f() any { return http.Client{} }",
			[]string{"T.f: http.Client literal"},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			file, err := parser.ParseFile(token.NewFileSet(), "p.go", tc.src, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			got, err := uncharged(file)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("uncharged = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestUnchargedDetector_RejectsUnnamedReceiver(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		src  string
		want string
	}{
		"empty list": {"func () f() {}", "method f has an empty receiver list"},
		"slice":      {"func (r []int) f() {}", "method f has a receiver with no type name (*ast.ArrayType)"},
		"pointer to struct": {
			"func (r *struct{}) f() {}",
			"method f has a receiver with no type name (*ast.StructType)",
		},
		"imported type": {"func (r pkg.T) f() {}", "method f has a receiver with no type name (*ast.SelectorExpr)"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			file, err := parser.ParseFile(
				token.NewFileSet(),
				"p.go",
				"package p\n\n"+tc.src,
				parser.SkipObjectResolution,
			)
			if err != nil {
				t.Fatal(err)
			}
			got, err := uncharged(file)
			if err == nil || err.Error() != tc.want {
				t.Fatalf("uncharged = (%q, %v), want error %q", got, err, tc.want)
			}
		})
	}
}

type chargedSite struct {
	shapes []string
	reason string
}

// chargedClientSites lists each site the detector finds under internal/, with
// the exact shapes it holds and why a reviewer found it charged or exempt. A
// new site, or a new shape in a listed function, fails the guard until it is
// reviewed and listed.
func chargedClientSites() map[string]chargedSite {
	return map[string]chargedSite{
		"auth/egress_route.go:Egress.Transport": {
			[]string{"http.Transport literal"}, "raw routed transport; every caller wraps it in ChargeHTTP",
		},
		"auth/egress_route.go:Egress.HTTPClient": {
			[]string{"Transport() call", "http.Client literal"}, "charged in place",
		},
		"auth/gcp_token.go:Egress.refreshClientWithTimeouts": {
			[]string{"Transport() call", "http.Client literal"}, "charged in place",
		},
		"auth/mcp_adc.go:Egress.withMCPRefreshClient": {
			[]string{"Transport() call", "http.Client literal"}, "charged in place",
		},
		"auth/mcp_adc.go:Egress.newGoogleMetadataClient": {
			[]string{"Transport() call", "http.Client literal"}, "charged in place",
		},
		"auth/mcp_aws.go:Egress.awsChargedClient": {
			[]string{"GetTransport() call", "http.Client literal"},
			"wraps the transport taken from the AWS builder in ChargeHTTP",
		},
		"auth/egress_sdk.go:Egress.awsHTTPClient": {
			[]string{"awshttp.NewBuildableClient call"},
			"raw builder; awsChargedClient charges it, and the CLI's awsLoadOptions never carries a work gate",
		},
		"auth/mcp_aws_send.go:Egress.awsPlaceholderClient": {
			[]string{"awshttp.NewBuildableClient call"},
			"placeholder; its Proxy refuses every request and the shim sends through awsChargedClient",
		},
		"auth/egress_sdk.go:Egress.apiClient": {
			[]string{"oauth2.NewClient call"}, "base client is the charged HTTPClient from withAPIClient",
		},
		"auth/gke.go:defaultGKENewContainerService": {
			[]string{"oauth2.NewClient call"}, "ctx carries the charged HTTPClient from withAPIClient",
		},
		"auth/bootstrap_fetch.go:buildBootstrapFetchClient": {
			[]string{"http.Client literal", "http.Transport literal"}, "bootstrapSpecClient charges the result",
		},
		"auth/github_probe_shell.go:guardedGithubClient": {
			[]string{"http.Client literal", "http.Transport literal"}, "charged in place",
		},
		"auth/k8s_fetch_shell.go:pinnedHTTPClientWithTimeouts": {
			[]string{"http.Client literal", "http.Transport literal"}, "charged in place",
		},
		"auth/azure/catalog.go:applyDefaults": {
			[]string{
				"http.Client literal",
			},
			"fallback when no client is supplied; with a work gate attached the caller supplies a charged one",
		},
		"auth/azure/specs_git.go:cappedClient": {
			[]string{"http.Client literal"}, "wraps the supplied client's transport",
		},
		"auth/gcp/catalog.go:applyDefaults": {
			[]string{
				"http.Client literal",
			},
			"fallback when no client is supplied; with a work gate attached the caller supplies a charged one",
		},
		"auth/gcp/identity_shell.go:NewIdentityProber": {
			[]string{
				"http.Client literal",
			},
			"fallback when no client is supplied; with a work gate attached the caller supplies a charged one",
		},
		"transport/transport.go:noRedirectClient": {
			[]string{
				"http.Client literal",
			},
			"nil Transport; the caller installs the charged one through configureTransport before sending",
		},
		"transport/transport.go:Client.configureTransport": {
			[]string{"http.Transport literal"}, "charged at the end of the same function",
		},
		"cli/mcp_shell.go:connectMCP": {
			[]string{"Transport() call"}, "MCP stdio transport, not HTTP",
		},
	}
}

func TestEgress_HTTPClientSitesAreReviewed(t *testing.T) {
	t.Parallel()

	const root = ".."
	found := make(map[string][]string)
	parsed := make(map[string]bool)
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return walkErr
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			return relErr
		}
		rel = filepath.ToSlash(rel)
		top, _, _ := strings.Cut(rel, "/")
		parsed[top] = true
		hits, detectErr := unchargedAt(path)
		if detectErr != nil {
			return detectErr
		}
		for _, hit := range hits {
			owner, shape, _ := strings.Cut(hit, ": ")
			found[rel+":"+owner] = append(found[rel+":"+owner], shape)
		}

		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !parsed["auth"] || !parsed["transport"] {
		t.Fatalf("walk parsed no files under auth/ or transport/: %v", parsed)
	}
	sites := chargedClientSites()
	for key, shapes := range found {
		slices.Sort(shapes)
		site, ok := sites[key]
		if !ok {
			t.Errorf(
				"%s matched %q: charge it with Egress.ChargeHTTP and list it, or list it as exempt with the reason",
				key,
				shapes,
			)
		} else if !slices.Equal(shapes, site.shapes) {
			t.Errorf(
				"%s holds %q, the reviewed list has %q: review the change, then update the entry",
				key,
				shapes,
				site.shapes,
			)
		}
	}
	for key := range sites {
		if _, ok := found[key]; !ok {
			t.Errorf(
				"%s is listed but the detector finds no client shape there: check that the function does not "+
					"build a client in a form the detector misses, then drop the entry",
				key,
			)
		}
	}
}
