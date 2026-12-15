package tools_test

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/cynative/cynative/internal/redact/corpustest"
	"github.com/cynative/cynative/internal/schema"
	"github.com/cynative/cynative/internal/tools"
)

const (
	corpusConsoleCap    = 32 * 1024
	corpusConsoleMarker = "\n... [output truncated at 32768 bytes]"
)

// corpusScript builds the script of one scenario. A fetch scenario reads the body through http_request and prints
// the plant counts and keep verdicts (decoded-console also prints the body, as a script that decodes data does); the
// others print the input as a literal.
func corpusScript(t *testing.T, n *corpustest.Named, url string) string {
	t.Helper()
	lit, _ := json.Marshal(n.Input)
	switch n.Name {
	case "decoded-console", "js":
		var b strings.Builder
		fmt.Fprintf(&b, "const r = await http_request({method:\"GET\",url:%q,auth_provider:\"loopback\"});\n", url)
		for i, plant := range n.Plants {
			fmt.Fprintf(&b, "console.log(\"p%d=\" + (r.body.split(%q).length-1));\n", i, plant)
		}
		for i, keep := range n.Keep {
			fmt.Fprintf(&b, "console.log(\"k%d=\" + (r.body.indexOf(%q) >= 0));\n", i, keep)
		}
		if n.Name == "decoded-console" {
			b.WriteString("console.log(r.body);")
		}

		return b.String()
	case "label", "compact-json":
		return "console.log(" + string(lit) + ");"
	case "clipped-arg": // the cap lands nine bytes into the plant.
		pad := corpusConsoleCap - strings.Index(n.Input, corpustest.Secret) - len(corpusPartial)
		return fmt.Sprintf("console.log(%q.repeat(%d) + %s);", "x", pad, lit)
	case "marker-at-cap", "shared-budget":
		return fmt.Sprintf("for (let i = 0; i < %d; i++) console.log(%s);", 2*corpusConsoleCap/len(n.Input), lit)
	}
	t.Fatalf("unknown scenario %s/%s", n.Row, n.Name)

	return ""
}

func TestCorpusJS(t *testing.T) {
	t.Parallel()
	corpustest.Run(t, "TestCorpusJS", func(t *testing.T, n *corpustest.Named) {
		srv, _ := corpusServer(t, corpusType(n.Row), n.Input)
		inner := corpusHTTPTool(t, srv)
		tool, err := tools.NewCodeExecutionToolFor([]schema.InvokableTool{inner}, nil, 1, nil, tools.SurfaceCLI, nil)
		if err != nil {
			t.Fatal(err)
		}
		args, _ := json.Marshal(map[string]string{"code": corpusScript(t, n, srv.URL)})
		out, err := tool.Run(t.Context(), string(args))
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		corpusConsoleCheck(t, n, out)
	})
}

// corpusJSPin is what a Pending scenario still shows today: copies of each plant the script received, copies in
// the console text, and whether a clipped console loses its truncation marker.
type corpusJSPin struct {
	body, console int
	markerLost    bool
}

var corpusJSPins = map[string]corpusJSPin{ //nolint:gochecknoglobals // immutable pin table.
	"text-userdata-workflow-p1/decoded-console": {body: 1, console: 1},
	"yaml-workflow-shell/js":                    {body: 1},
	"text-console/clipped-arg":                  {markerLost: true},
	"text-console/shared-budget":                {markerLost: true},
}

// corpusConsoleCheck applies delivery, disclosure, preservation and the cap to the console text.
func corpusConsoleCheck(t *testing.T, n *corpustest.Named, out string) {
	t.Helper()
	pin := corpusJSPins[n.Row+"/"+n.Name]
	cutRun := slices.Contains([]string{"clipped-arg", "marker-at-cap", "shared-budget"}, n.Name)
	if got := strings.HasSuffix(out, corpusConsoleMarker); got != (cutRun && !pin.markerLost) {
		t.Errorf("truncation marker = %v, state %v, tail %q", got, n.State, out[max(0, len(out)-80):])
	}
	if lines := strings.Count(out, "\n"); n.Name == "marker-at-cap" && lines > corpusConsoleCap/(len(n.Input)+1)+2 {
		t.Errorf("%d lines past the console cap", lines)
	}
	corpusFetchChecks(t, n, out, pin)
	if n.Name == "clipped-arg" && strings.Contains(out, corpusPartial) {
		t.Errorf("retained plant prefix %q survives\n%.300s", corpusPartial, out[max(0, len(out)-200):])
	}
}

// corpusFetchChecks checks the delivered counts, the console copies and the keep verdicts of one scenario.
func corpusFetchChecks(t *testing.T, n *corpustest.Named, out string, pin corpusJSPin) {
	t.Helper()
	fetch := n.Name == "decoded-console" || n.Name == "js"
	keeps := n.Keep
	if fetch {
		keeps = nil
		for i := range n.Keep {
			keeps = append(keeps, fmt.Sprintf("k%d=true", i))
		}
	}
	pins := map[string]int{}
	for i, plant := range n.Plants {
		pins[plant] = pin.console
		if want := fmt.Sprintf("p%d=%d\n", i, pin.body); fetch && !strings.Contains(out, want) {
			t.Errorf("delivered copies of %q: want %q\n%.300s", plant, want, out)
		}
	}
	corpustest.Check(t, n, out, pins, keeps...)
}
