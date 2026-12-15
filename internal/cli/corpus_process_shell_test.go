package cli //nolint:testpackage // The factory under test is a private composition port.

import (
	"context"
	"io"
	"os"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/cynative/cynative/internal/config"
	"github.com/cynative/cynative/internal/llm"
	"github.com/cynative/cynative/internal/redact"
	"github.com/cynative/cynative/internal/redact/corpustest"
	"github.com/cynative/cynative/internal/schema"
)

// corpusSDKWarning runs one request through newProcessDeps().newChatModel with an offline Azure entry that has no
// azure_key_config. The SDK warns about the key name on stderr and the request fails with "no keys found".
func corpusSDKWarning(t *testing.T, name string) (string, error) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("USERPROFILE", t.TempDir())
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	saved := *os.Stderr
	*os.Stderr = *w // The model reads os.Stderr once, when it is built; the file is swapped in place until cleanup.
	key := schemas.Key{ID: "corpus-key-id", Name: name, Value: schemas.SecretVar{Val: "unused"}, Weight: 1}
	key.Models = schemas.WhiteList{"*"}
	cfg := config.Config{LLM: llm.ProviderEntry{Provider: "azure", Model: "corpus-model", Keys: []schemas.Key{key}}}
	t.Cleanup(func() { *os.Stderr = saved })
	model, err := newProcessDeps().newChatModel(t.Context(), cfg, func(schema.Usage) {})
	if err != nil {
		t.Fatal(err)
	}
	_, genErr := model.Generate(context.Background(), []*schema.Message{schema.UserMessage("go")}, nil)
	model.Shutdown()
	_ = w.Close()
	out, _ := io.ReadAll(r)
	return string(out), genErr
}

func TestCorpusProcess(t *testing.T) {
	for _, n := range corpustest.Assigned(t, "TestCorpusProcess") {
		n.Done()
		t.Run(n.Row+"/"+n.Name, func(t *testing.T) {
			logged, genErr := corpusSDKWarning(t, n.Input)
			if genErr == nil {
				t.Fatal("the request did not fail")
			}
			corpustest.Check(t, n, logged, nil, n.Keep[0])
			corpustest.Check(t, n, genErr.Error(), nil, n.Keep[1])
			corpustest.Fixed(t, logged, redact.New().Redact)
		})
	}
	for _, n := range corpustest.Deferred("TestCorpusProcess") {
		t.Run(n.Row+"/"+n.Name, func(t *testing.T) { t.Skipf("first runs in item %s", n.First) })
	}
}
