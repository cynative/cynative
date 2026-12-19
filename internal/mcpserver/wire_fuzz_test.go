package mcpserver_test

import (
	"testing"

	"github.com/cynative/cynative/internal/mcpserver"
)

func FuzzStdioEnvelope(f *testing.F) {
	for _, frame := range []string{
		"",
		" ",
		"\xff" + pingOne,
		"\u00a0" + pingOne,
		"null",
		"{} {}",
		"[]",
		"[",
		"[[]]",
		"[" + pingOne + "," + notice + "," + resultOne + "]",
		pingOne,
		`{"jsonrpc":"2.0","id":"\ud800","method":"ping"}`,
		`{"jsonrpc":"2.0","id":"\udfff","method":"ping"}`,
		`{"jsonrpc":"2.0","id":"\ud83e\udd80","method":"ping"}`,
		cancelled(`"\ud800"`),
		notice,
		resultOne,
		discover,
		cancelled("1"),
		cancelled(`"id"`),
		cancelled("null"),
		`{"jsonrpc":"2.0","method":"notifications/cancelled"}`,
		`{"jsonrpc":"2.0","method":"notifications/cancelled","params":[]}`,
		`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1,"requestId":"1"}}`,
		`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"RequestId":1}}`,
		`{"jsonrpc":"2.0","id":-9223372036854775808,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":9223372036854775808,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":1e0,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":1.5,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":null,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":true,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":[],"method":"ping"}`,
		`{"jsonrpc":"2.0","id":"a","method":"","Params":{}}`,
		`{"jsonrpc":"2.0","method":null}`,
		`{"jsonrpc":"2.0","method":1}`,
		`{"jsonrpc":"2.0","id":1,"\u0069d":2}`,
		`[{"jsonrpc":"2.0","id":1,"\u0069d":2,"method":"ping"}]`,
		`{"jsonrpc":"2.0","method":"ping","method":""}`,
		`{"jsonrpc":"2.0","jsonrpc":"2.0"}`,
		`{"jsonrpc":"2.0","params":{},"params":[]}`,
		`{"jsonrpc":"2.0","result":{},"result":[]}`,
		`{"jsonrpc":"2.0","error":{},"error":{}}`,
		`{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"private"}}`,
		`{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"private","data":{}}}`,
		`{"jsonrpc":"2.0","id":1,"error":{"code":"bad"}}`,
		`{"jsonrpc":"2.0","id":1,"error":{"code":-32022,"data":{"supported":["2026-07-28"]}}}`,
		`{"jsonrpc":"2.0","id":1,"error":{"code":-32022,"data":{"supported":["2026-07-28"],"requested":"2031-01-01"}}}`,
		`{"jsonrpc":"2.0","id":1,"error":{"code":-32022,"data":{"supported":["2026-07-28"],"requested":"2031/01/01"}}}`,
		`{"jsonrpc":"2.0","id":1,"error":{"code":-32022,"data":{"supported":["2026-07-28"],"requested":"2031-01-0x"}}}`,
		`{"jsonrpc":"2.0","id":1,"error":{"code":-32022,"data":{"supported":["2026-07-28"],"requested":20310101}}}`,
		`{"jsonrpc":"2.0","id":1,"error":{"code":-32022,"data":{"supported":null}}}`,
		`{"jsonrpc":"2.0","id":1,"error":{"code":-32022,"data":{"supported":{}}}}`,
		`{"jsonrpc":"2.0","id":1,"error":{"code":-32022}}`,
		`{"jsonrpc":"2.0","id":1,"method":"ping","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":true}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"ping","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2025-06-18"}}}`,
	} {
		f.Add(frame)
	}
	f.Fuzz(func(t *testing.T, frame string) {
		t.Parallel()
		if !mcpserver.CheckWireFrameForTest([]byte(frame)) {
			t.Fatal("accepted envelope rebuilt to invalid JSON")
		}
	})
}
