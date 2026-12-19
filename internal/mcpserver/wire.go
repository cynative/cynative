package mcpserver

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"iter"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	wireVersion       = "2.0"
	wireDecimalBase   = 10
	initializeMethod  = "initialize"
	initializedMethod = "notifications/initialized"
	cancelledMethod   = "notifications/cancelled"
	discoverMethod    = "server/discover"
	callToolMethod    = "tools/call"
	lastBatchVersion  = "2025-03-26"
	firstBatchVersion = "2024-11-05"
	noBatchVersion    = "2025-06-18"
	modernVersion     = "2026-07-28"
)

type wireFrame struct {
	messages []wireMessage
	batch    bool
}

type wireMessage struct {
	wireFields

	id       jsonrpc.ID
	cancelID jsonrpc.ID
	method   string
	revision string
}

type wireFields struct {
	version, idRaw, methodRaw, params, result, rpcError json.RawMessage
}

func parseWireFrame(frame []byte, outbound bool) (wireFrame, error) {
	frame = bytes.Trim(frame, " \t\r\n")
	if !utf8.Valid(frame) || !json.Valid(frame) {
		return wireFrame{}, errInvalidFrame
	}
	if frame[0] != '[' {
		message, err := parseWireMessage(frame, outbound)
		return wireFrame{messages: []wireMessage{message}}, err
	}
	var values []json.RawMessage
	// The JSON is already validated and the outer value is an array.
	_ = json.Unmarshal(frame, &values)
	if len(values) == 0 {
		return wireFrame{}, errInvalidFrame
	}
	messages := make([]wireMessage, 0, len(values))
	for _, value := range values {
		message, err := parseWireMessage(value, outbound)
		if err != nil {
			return wireFrame{}, err
		}
		messages = append(messages, message)
	}
	return wireFrame{messages: messages, batch: true}, nil
}

func parseWireMessage(raw []byte, outbound bool) (wireMessage, error) {
	var m wireMessage
	for key, value := range wireMembers(raw) {
		field := m.field(key)
		if field == nil {
			continue
		}
		if *field != nil {
			return wireMessage{}, errInvalidFrame
		}
		*field = value
	}
	if wireString(m.version) != wireVersion || (m.methodRaw != nil && m.methodRaw[0] != '"') {
		return wireMessage{}, errInvalidFrame
	}
	if m.idRaw != nil && (!outbound || !bytes.Equal(m.idRaw, []byte("null"))) {
		m.id = wireID(m.idRaw)
		if !m.id.IsValid() {
			return wireMessage{}, errInvalidFrame
		}
	}
	m.method = wireString(m.methodRaw)
	if !outbound {
		m.revision = declaredRevision(m.params)
		if m.method == cancelledMethod {
			m.cancelID = wireID(onlyWireMember(m.params, "requestId"))
		}
	}
	return m, nil
}

func (m *wireFields) field(key string) *json.RawMessage {
	switch key {
	case "jsonrpc":
		return &m.version
	case "id":
		return &m.idRaw
	case "method":
		return &m.methodRaw
	case "params":
		return &m.params
	case "result":
		return &m.result
	case "error":
		return &m.rpcError
	default:
		return nil
	}
}

// wireMembers walks an already validated object and returns its exact values.
// Other JSON types have no object members.
func wireMembers(raw []byte) iter.Seq2[string, json.RawMessage] {
	return func(yield func(string, json.RawMessage) bool) {
		if len(raw) == 0 || raw[0] != '{' {
			return
		}
		d := json.NewDecoder(bytes.NewReader(raw))
		_, _ = d.Token() // Opening brace of an already validated object.
		for d.More() {
			key, _ := d.Token() // Object keys are strings.
			var value json.RawMessage
			_ = d.Decode(&value)    // An already validated member has a complete value.
			name, _ := key.(string) // The token follows the object grammar.
			if !yield(name, value) {
				return
			}
		}
	}
}

func onlyWireMember(raw []byte, name string) json.RawMessage {
	var member json.RawMessage
	for key, value := range wireMembers(raw) {
		if key == name {
			if member != nil {
				return nil
			}
			member = value
		}
	}
	return member
}

func wireID(raw []byte) jsonrpc.ID {
	if len(raw) == 0 {
		return jsonrpc.ID{}
	}
	if raw[0] == '"' {
		// encoding/json replaces unpaired surrogates with U+FFFD. Reject those
		// IDs before two distinct requests or cancellations can alias.
		if !jsontext.Value(raw).IsValid() {
			return jsonrpc.ID{}
		}
		id, _ := jsonrpc.MakeID(wireString(raw)) // The SDK accepts all strings.
		return id
	}
	value := json.Number(raw)
	if _, err := value.Int64(); err != nil {
		return jsonrpc.ID{}
	}
	id, _ := jsonrpc.MakeID(value) // The integer literal was validated without the SDK's float fallback.
	return id
}

func wireString(raw []byte) string {
	if len(raw) == 0 || raw[0] != '"' {
		return ""
	}
	var value string
	_ = json.Unmarshal(raw, &value) // The JSON string was already validated.
	return value
}

// Use the newest declaration so a repeated _meta cannot re-enable batches.
func declaredRevision(params []byte) string {
	var revision string
	for name, meta := range wireMembers(params) {
		if name != "_meta" {
			continue
		}
		for key, value := range wireMembers(meta) {
			if key != mcp.MetaKeyProtocolVersion {
				continue
			}
			if version := wireString(value); len(version) == len(time.DateOnly) {
				revision = max(revision, version)
			}
		}
	}
	return revision
}

func forbidsBatch(version string) bool {
	return len(version) == len(noBatchVersion) && version >= noBatchVersion
}

func (m wireMessage) requestBytes() []byte {
	data := []byte(`{"jsonrpc":"2.0"`)
	if m.id.IsValid() {
		// Re-encode the typed ID so the SDK sees the same string or exact int64.
		id, _ := json.Marshal(m.id.Raw())
		data = appendWireField(data, "id", id)
	}
	data = appendWireField(data, "method", m.methodRaw)
	data = appendWireField(data, "params", m.params)
	return append(data, '}')
}

func (m wireMessage) replyBytes(redact func(string) string) ([]byte, error) {
	if m.rpcError == nil {
		return m.responseBytes("result", m.result), nil
	}
	code, err := strconv.ParseInt(string(onlyWireMember(m.rpcError, "code")), wireDecimalBase, 64)
	if err != nil {
		return nil, errInvalidFrame
	}
	var data json.RawMessage
	if code == mcp.CodeUnsupportedProtocolVersion {
		data = wireVersionData(onlyWireMember(m.rpcError, "data"))
	}
	return m.responseBytes("error", fixedErrorBytes(code, data, redact)), nil
}

// Rebuild only the protocol dates. The SDK copies requested from the client.
func wireVersionData(raw []byte) json.RawMessage {
	supported := onlyWireMember(raw, "supported")
	var versions []string
	if json.Unmarshal(supported, &versions) != nil || versions == nil {
		return nil
	}
	for _, version := range versions {
		if _, err := time.Parse(time.DateOnly, version); err != nil {
			return nil
		}
	}
	data := append([]byte(`{"supported":`), supported...)
	requested := onlyWireMember(raw, "requested")
	if _, err := time.Parse(time.DateOnly, wireString(requested)); err == nil {
		data = appendWireField(data, "requested", requested)
	}
	return append(data, '}')
}

func (m wireMessage) responseBytes(name string, payload []byte) []byte {
	data := appendWireField([]byte(`{"jsonrpc":"2.0"`), "id", m.idRaw)
	return append(appendWireField(data, name, payload), '}')
}

func (m wireMessage) refusalBytes(redact func(string) string) []byte {
	if m.method != callToolMethod {
		return m.responseBytes("error", fixedErrorBytes(CodeWireRate, nil, redact))
	}
	// Local refusals bypass the SDK, which normally adds resultType.
	busy := busyResult(redact)
	result := struct {
		Content    []mcp.Content `json:"content"`
		IsError    bool          `json:"isError"`
		ResultType string        `json:"resultType,omitempty"`
	}{Content: busy.Content, IsError: busy.IsError}
	if m.revision >= modernVersion {
		result.ResultType = "complete"
	}
	data, _ := json.Marshal(result) // Built-in text content, a boolean and a string cannot fail to marshal.
	return m.responseBytes("result", data)
}

func fixedErrorBytes(code int64, details []byte, redact func(string) string) []byte {
	data := strconv.AppendInt([]byte(`{"code":`), code, wireDecimalBase)
	message, _ := json.Marshal(redact(fixedRPCMessage(code))) // Marshaling a string cannot fail.
	data = appendWireField(data, "message", message)
	return append(appendWireField(data, "data", details), '}')
}

func appendWireField(dst []byte, name string, value []byte) []byte {
	if value == nil {
		return dst
	}
	dst = append(dst, ',')
	dst = strconv.AppendQuote(dst, name)
	dst = append(dst, ':')
	return append(dst, value...)
}

func wireLine(messages [][]byte, batch bool) []byte {
	if batch {
		data := []byte{'['}
		for i, message := range messages {
			if i > 0 {
				data = append(data, ',')
			}
			data = append(data, message...)
		}
		return append(data, ']', '\n')
	}
	return append(messages[0], '\n')
}
