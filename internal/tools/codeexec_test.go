package tools_test

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/cynative/cynative/internal/schema"
	"github.com/cynative/cynative/internal/tools"
)

func TestCodeExecution_ToolResultSignedURLRedacted(t *testing.T) {
	t.Parallel()

	const base = "https://codeload.github.com/x?X-Amz-Signature="
	const raw = base + "deadbeefcafe"
	const masked = base + "[REDACTED:signed-url-signature]"
	const handle = "cynative-location:abcd1234:1:codeload.github.com"
	const dumpPrefix = "Location: "
	const dumpSuffix = "\nX-Redirect-Handle: " + handle
	const jsonPrefix = `{"Location":["`
	const jsonSuffix = `","` + handle + `"]}`

	tool, err := tools.NewCodeExecutionTool([]schema.InvokableTool{
		&fakeTool{name: "read_dump", ret: dumpPrefix + raw + dumpSuffix},
		&fakeTool{name: "read_structured", ret: jsonPrefix + raw + jsonSuffix},
	}, nil, 1, nil)
	if err != nil {
		t.Fatalf("NewCodeExecutionTool: %v", err)
	}
	script := fmt.Sprintf(`
		console.log("dump:", (await read_dump({})) === %q);
		console.log("structured:", JSON.stringify(await read_structured({})) === %q);
	`, dumpPrefix+masked+dumpSuffix, jsonPrefix+masked+jsonSuffix)
	args, err := json.Marshal(map[string]string{"code": script})
	if err != nil {
		t.Fatalf("marshal code arguments: %v", err)
	}
	out, err := tool.Run(context.Background(), string(args))
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if want := "dump: true\nstructured: true\n"; out != want {
		t.Fatalf("script output = %q, want %q", out, want)
	}
}
