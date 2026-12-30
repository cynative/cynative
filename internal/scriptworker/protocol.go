// Package scriptworker runs one MCP script per child process. Its private
// protocol carries only source, tool names, arguments and redacted results.
// Parent-owned call IDs, audit state, configuration and credentials stay local.
package scriptworker

import (
	"encoding/binary"
	"errors"
	"io"
	"time"

	"github.com/cynative/cynative/internal/audit"
)

const (
	// Command selects the worker before the normal CLI reads configuration.
	Command = "__cynative_mcp_script"
	// MaxOutput caps each sandbox output section before the final redaction.
	MaxOutput = 32 << 10

	// MaxTimeoutSeconds bounds both the requested timeout and the worker setup.
	MaxTimeoutSeconds = 600

	maxCalls = 64
	// Allow JSON escaping of the one MiB MCP frame during initialization.
	maxSetupBytes = 7 << 20
	// Two console sections, including markers, or one request plus its name.
	maxWorkerBytes = 128 << 10
	// A ten MiB body may expand sixfold when encoded in JSON.
	maxResponseBytes = 64 << 20
)

var errProtocol = errors.New("script worker: protocol error")

// IsCommand recognizes the private re-exec, including the job handle on Windows.
func IsCommand(args []string) bool {
	return len(args) == commandArgs && args[1] == Command
}

type setup struct {
	Code        string        `json:"code"`
	Tools       []string      `json:"tools"`
	Concurrency int           `json:"concurrency"`
	Timeout     time.Duration `json:"timeout"`
}

type kind byte

const (
	start kind = iota + 1
	call
	resolve
	reject
	complete
	failed
	// limited is a script that went over the tool call limit, however it ended.
	limited
)

// frame is one protocol message. id numbers a call and its reply. hints holds
// what the worker observed and is set only on the last frame.
type frame struct {
	kind  kind
	id    uint32
	hints audit.Hints
	text  string
}

// serverHints are conditions only the server can observe. It checks each tool's
// arguments and reads each response before the worker sees a result.
const serverHints = audit.HintCut | audit.HintArguments

// final reports whether f ends the script. A last frame has no call ID and
// holds only hints a worker can observe.
func (f frame) final() bool {
	ends := f.kind == complete || f.kind == failed || f.kind == limited

	return ends && f.id == 0 && f.hints.Valid() && f.hints&serverHints == 0
}

const (
	idOffset     = 1
	hintsOffset  = idOffset + 4
	lengthOffset = hintsOffset + 4
	headerBytes  = lengthOffset + 4
)

// readFrame bounds the allocation before reading the payload. The three
// directions have different caps, especially the worker-to-host direction.
func readFrame(r io.Reader, limit uint32) (frame, error) {
	var header [headerBytes]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return frame{}, errProtocol
	}
	n := binary.BigEndian.Uint32(header[lengthOffset:])
	if n > limit {
		return frame{}, errProtocol
	}
	data := make([]byte, n)
	if _, err := io.ReadFull(r, data); err != nil {
		return frame{}, errProtocol
	}
	return frame{
		kind:  kind(header[0]),
		id:    binary.BigEndian.Uint32(header[idOffset:]),
		hints: audit.Hints(binary.BigEndian.Uint32(header[hintsOffset:])),
		text:  string(data),
	}, nil
}

func (f frame) limit() int {
	switch f.kind {
	case start:
		return maxSetupBytes
	case resolve, reject:
		return maxResponseBytes
	case call, complete, failed, limited:
		return maxWorkerBytes
	}
	return 0
}

func writeFrame(w io.Writer, f frame) error {
	if len(f.text) > f.limit() {
		return errProtocol
	}
	var header [headerBytes]byte
	header[0] = byte(f.kind)
	binary.BigEndian.PutUint32(header[idOffset:], f.id)
	binary.BigEndian.PutUint32(header[hintsOffset:], uint32(f.hints))
	binary.BigEndian.PutUint32(header[lengthOffset:], uint32(len(f.text))) //nolint:gosec // Bounded above.
	if n, err := w.Write(header[:]); err != nil || n != len(header) {
		return errProtocol
	}
	if n, err := io.WriteString(w, f.text); err != nil || n != len(f.text) {
		return errProtocol
	}
	return nil
}
