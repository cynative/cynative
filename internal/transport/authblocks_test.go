package transport_test

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/cynative/cynative/internal/transport"
)

func TestRawAuthBlocks_MatchRequestArgs(t *testing.T) {
	t.Parallel()

	var keys, fields []string
	for field := range reflect.TypeFor[transport.RequestArgs]().Fields() {
		key, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		if strings.HasSuffix(key, "_auth") {
			keys = append(keys, key)
			fields = append(fields, `"`+key+`":{ "key" : "`+key+`" }`)
		}
	}
	slices.Sort(keys)
	var blocks transport.RawAuthBlocks
	raw := `{"unknown_auth":true,` + strings.Join(fields, ",") + "}"
	if err := json.Unmarshal([]byte(raw), &blocks); err != nil {
		t.Fatal(err)
	}
	if got := blocks.Keys(); !slices.Equal(got, keys) {
		t.Fatalf("audit keys = %q, want %q", got, keys)
	}
	for _, key := range keys {
		if got := blocks.Selected(strings.TrimSuffix(key, "_auth")); string(got) != `{ "key" : "`+key+`" }` {
			t.Errorf("%s lookup received %s", key, got)
		}
	}
}

func TestRawAuthBlocks_Null(t *testing.T) {
	t.Parallel()

	blocks := transport.RawAuthBlocks{AWS: json.RawMessage("null")}
	if blocks.Selected("aws") != nil || blocks.Selected("unknown") != nil ||
		!slices.Equal(blocks.Keys(), []string{"aws_auth"}) {
		t.Fatal("explicit null must be absent for lookup and present for audit")
	}
}
