package mcpserver

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"slices"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/time/rate"
)

const (
	invalidFrameText  = "cynative mcp: invalid stdio frame"
	duplicateIDText   = "cynative mcp: duplicate request ID"
	frameLimitText    = "cynative mcp: stdio frame limit exceeded"
	inboundLimitText  = "cynative mcp: stdio inbound buffer limit exceeded"
	pendingLimitText  = "cynative mcp: stdio pending request limit exceeded"
	outboundLimitText = "cynative mcp: stdio outbound queue limit exceeded"
	stdinFailedText   = "cynative mcp: stdin read failed"
	stdoutFailedText  = "cynative mcp: stdout write failed"
)

var errInvalidFrame = errors.New(invalidFrameText)

// StdioLimits bounds input lines, queued input, pending calls and queued output.
type StdioLimits struct {
	FrameBytes int
	InFrames   int
	InBytes    int
	Pending    int
	OutFrames  int
	OutBytes   int
}

// DefaultStdioLimits returns the wire budgets for one stdio connection.
func DefaultStdioLimits() StdioLimits {
	const (
		mib             = 1 << 20
		queueFrames     = 16
		inboundMiB      = 4
		outboundMiB     = 24
		pendingRequests = 64
	)
	return StdioLimits{
		FrameBytes: mib,
		InFrames:   queueFrames,
		InBytes:    inboundMiB * mib,
		Pending:    pendingRequests,
		OutFrames:  queueFrames,
		OutBytes:   outboundMiB * mib,
	}
}

// StdioConfig supplies wire limits and the connection's rate, stop and redaction ports.
// Nonpositive limits and a nil AllowRequest use the defaults. OnStop runs once
// asynchronously, with nil for a clean close or EOF.
type StdioConfig struct {
	Limits       StdioLimits
	Diagnostics  *Diagnostics
	AllowRequest func() bool
	OnStop       func(error)
	Redact       func(string) string
}

// Stdio connects bounded wire queues to the SDK's IOTransport.
type Stdio struct {
	in  io.Reader
	out io.Writer
	cfg StdioConfig

	mu        sync.Mutex
	ready     *sync.Cond
	start     sync.Once
	writerEnd chan struct{}

	stopped   bool
	stopErr   error
	stdoutErr error

	incoming []*stdioInput
	inBytes  int
	reading  []byte

	outgoing  []*stdioOutput
	outBytes  int
	outFrames int

	pending  map[jsonrpc.ID]*stdioRequest
	reserved map[jsonrpc.ID]struct{}

	initializedNotification bool
	batching                batchSupport
}

// Only a successful legacy handshake enables batching. Observing a newer
// protocol permanently disables it, even after another legacy handshake.
type batchSupport uint8

const (
	batchAllowed batchSupport = iota + 1
	batchForbidden
)

type stdioRequest struct {
	id         jsonrpc.ID
	initialize bool
	input      *stdioInput
	batch      *stdioBatch
	cancel     context.CancelFunc
	cancelled  bool
	local      []byte
}

type stdioBatch struct {
	members   []*stdioRequest
	forwarded int
	localSize int
}

type stdioInput struct {
	messages []stdioInputMessage
	batch    *stdioBatch
	bytes    int
}

type stdioInputMessage struct {
	bytes   []byte
	request *stdioRequest
}

type stdioOutput struct {
	bytes []byte
	ids   []jsonrpc.ID
}

// NewStdio prepares the queues. Start launches the pump and writer.
func NewStdio(in io.Reader, out io.Writer, cfg StdioConfig) *Stdio {
	if cfg.AllowRequest == nil {
		cfg.AllowRequest = rate.NewLimiter(DefaultRequestRate, DefaultRequestBurst).Allow
	}
	if cfg.Redact == nil {
		cfg.Redact = func(text string) string { return text }
	}
	cfg.Limits = completeStdioLimits(cfg.Limits)
	s := &Stdio{
		in: in, out: out, cfg: cfg, writerEnd: make(chan struct{}),
		pending: make(map[jsonrpc.ID]*stdioRequest), reserved: make(map[jsonrpc.ID]struct{}),
	}
	s.ready = sync.NewCond(&s.mu)
	return s
}

func completeStdioLimits(limits StdioLimits) StdioLimits {
	defaults := DefaultStdioLimits()
	pick := func(supplied, fallback int) int {
		if supplied > 0 {
			return supplied
		}
		return fallback
	}
	return StdioLimits{
		FrameBytes: pick(limits.FrameBytes, defaults.FrameBytes),
		InFrames:   pick(limits.InFrames, defaults.InFrames),
		InBytes:    pick(limits.InBytes, defaults.InBytes),
		Pending:    pick(limits.Pending, defaults.Pending),
		OutFrames:  pick(limits.OutFrames, defaults.OutFrames),
		OutBytes:   pick(limits.OutBytes, defaults.OutBytes),
	}
}

// Start launches the two stream owners once, independently of SDK startup.
func (s *Stdio) Start() {
	s.start.Do(func() {
		go s.pump()
		go s.writeOutput()
	})
}

// Transport returns the SDK transport for this connection.
func (s *Stdio) Transport() *mcp.IOTransport {
	// A rebuilt line fits InBytes. Allow for the prior newline in the SDK decoder.
	const margin = 2
	limit := min(max(s.cfg.Limits.InBytes, s.cfg.Limits.FrameBytes), math.MaxInt-margin) + margin
	return &mcp.IOTransport{Reader: s, Writer: s, MaxLineLength: limit}
}

// Read hands the SDK bytes from one admitted frame at a time.
func (s *Stdio) Read(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(p) == 0 {
		return 0, nil
	}
	for !s.stopped && len(s.reading) == 0 && len(s.incoming) == 0 {
		s.ready.Wait()
	}
	if s.stopped {
		return 0, io.EOF
	}
	if len(s.reading) == 0 {
		s.takeInput()
	}

	n := copy(p, s.reading)
	s.reading = s.reading[n:]
	if len(s.reading) == 0 {
		s.reading = nil
	}
	return n, nil
}

// Write filters one SDK frame and enqueues any surviving output.
func (s *Stdio) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped {
		return 0, cmp.Or(s.stopErr, io.ErrClosedPipe)
	}
	if len(p) > s.cfg.Limits.OutBytes {
		s.stopLocked(outboundLimitText)
		return 0, s.stopErr
	}
	frame, err := parseWireFrame(p, true)
	if err != nil || !s.acceptOutput(frame) {
		if !s.stopped {
			s.stopLocked(invalidFrameText)
		}
		return 0, s.stopErr
	}
	return len(p), nil
}

// Close ends admission without closing either underlying stream.
func (s *Stdio) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopLocked("")
	return nil
}

// RequestContext links middleware cancellation to a delivered request.
func (s *Stdio) RequestContext(ctx context.Context, id jsonrpc.ID) (context.Context, func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	request := s.pending[id]
	if request == nil && !s.stopped {
		return ctx, func() {}
	}
	child, cancel := context.WithCancel(ctx)
	if request == nil || request.cancelled {
		cancel()
	} else {
		request.cancel = cancel
	}
	return child, cancel
}

// Drain waits for the writer after Close, giving up and dropping its queue if ctx expires.
func (s *Stdio) Drain(ctx context.Context) error {
	select {
	case <-s.writerEnd:
		return s.stdoutErr
	case <-ctx.Done():
		s.mu.Lock()
		defer s.mu.Unlock()
		s.stopLocked("")
		s.dropOutput()
		return cmp.Or(s.stdoutErr, ctx.Err())
	}
}

func (s *Stdio) pump() {
	reader := bufio.NewReader(s.in)
	for {
		frame, diagnostic := readStdioLine(reader, s.cfg.Limits.FrameBytes)
		s.mu.Lock()
		running := s.acceptInput(frame, diagnostic)
		s.mu.Unlock()
		if !running {
			return
		}
	}
}

func readStdioLine(reader *bufio.Reader, limit int) ([]byte, string) {
	var line []byte
	for {
		// Peek one byte to fill the buffer, then inspect only the available
		// bytes. ReadSlice could wait for its entire buffer after the limit.
		if _, err := reader.Peek(1); err != nil {
			return nil, stdinDiagnostic(err, len(line) != 0)
		}
		chunk, _ := reader.Peek(reader.Buffered())
		newline := bytes.IndexByte(chunk, '\n')
		if newline >= 0 {
			chunk = chunk[:newline+1]
		}
		remaining := limit - len(line)
		if len(chunk) > remaining || (newline < 0 && len(chunk) == remaining) {
			return nil, frameLimitText
		}
		line = append(line, chunk...)
		_, _ = reader.Discard(len(chunk)) // All chunk bytes are already buffered.
		if newline >= 0 {
			return line, ""
		}
	}
}

func stdinDiagnostic(err error, partial bool) string {
	switch {
	case !errors.Is(err, io.EOF):
		return stdinFailedText
	case partial:
		return invalidFrameText
	default:
		return ""
	}
}

func (s *Stdio) acceptInput(line []byte, diagnostic string) bool {
	if s.stopped {
		return false
	}
	if line == nil {
		s.stopLocked(diagnostic)
		return false
	}
	frame, err := parseWireFrame(line, false)
	switch {
	case err != nil || !s.admitsBatch(frame):
		s.stopLocked(invalidFrameText)
	case s.hasDuplicate(frame):
		s.stopLocked(duplicateIDText)
	default:
		s.routeInput(frame)
	}
	return !s.stopped
}

// admitsBatch requires an observed successful 2025-03-26 or 2024-11-05
// initialize reply. A forwarded singleton discovery or newer metadata, or an
// initialize reply selecting a newer revision, permanently disables batching.
// A batch cannot contain initialize or a declaration of a non-batching revision.
func (s *Stdio) admitsBatch(frame wireFrame) bool {
	if !frame.batch {
		return true
	}
	if s.batching != batchAllowed {
		return false
	}
	for _, m := range frame.messages {
		if m.noBatch || m.method == initializeMethod {
			return false
		}
	}
	return true
}

func (s *Stdio) hasDuplicate(frame wireFrame) bool {
	seen := make(map[jsonrpc.ID]struct{})
	for _, m := range frame.messages {
		if m.methodRaw == nil || !m.id.IsValid() || m.method == cancelledMethod {
			continue
		}
		_, repeats := seen[m.id]
		_, queued := s.reserved[m.id]
		if repeats || queued || s.pending[m.id] != nil {
			return true
		}
		seen[m.id] = struct{}{}
	}
	return false
}

func (s *Stdio) routeInput(frame wireFrame) {
	input := new(stdioInput)
	if frame.batch {
		input.batch = new(stdioBatch)
	}
	for _, m := range frame.messages {
		switch {
		case m.methodRaw == nil:
			continue
		case m.method == cancelledMethod:
			// The SDK's cancellation preempter also accepts this method with an ID.
			// Only a notification is a valid cancellation.
			if !m.id.IsValid() {
				s.cancelRequest(m.cancelID, input)
			}
		case m.id.IsValid():
			s.routeCall(m, input)
		case m.method == initializedMethod && !s.initializedNotification:
			s.initializedNotification = true
			input.add(m.requestBytes(), nil)
		}
		if s.stopped {
			return
		}
	}
	s.finishLocal(input.batch)
	if len(input.messages) > 0 && !s.stopped {
		s.enqueueInput(input)
	}
}

func (s *Stdio) routeCall(m wireMessage, input *stdioInput) {
	request := &stdioRequest{id: m.id, initialize: m.method == initializeMethod, batch: input.batch}
	if !s.cfg.AllowRequest() {
		s.cfg.Diagnostics.refused(rateLimited)
		s.refuseCall(m, request)
		return
	}
	if len(s.pending) == s.cfg.Limits.Pending {
		s.stopLocked(pendingLimitText)
		return
	}
	if batch := input.batch; batch != nil {
		batch.members = append(batch.members, request)
		batch.forwarded++
	} else if m.noBatch || m.method == discoverMethod {
		s.batching = batchForbidden
	}
	s.pending[request.id] = request
	request.input = input
	input.add(m.requestBytes(), request)
}

func (s *Stdio) enqueueInput(input *stdioInput) {
	if len(s.incoming) == s.cfg.Limits.InFrames || input.bytes > s.cfg.Limits.InBytes-s.inBytes {
		s.stopLocked(inboundLimitText)
		return
	}
	s.incoming = append(s.incoming, input)
	s.inBytes += input.bytes
	s.ready.Broadcast()
}

// Charge the brackets and newline once per batch, then one comma per
// additional message. Locally generated replies use the same framing.
func batchMemberBytes(data []byte, first bool) int {
	if first {
		return len(data) + len("[]\n")
	}
	return len(data) + len(",")
}

func (input *stdioInput) add(data []byte, request *stdioRequest) {
	if input.batch == nil {
		input.bytes = len(data) + len("\n")
	} else {
		input.bytes += batchMemberBytes(data, len(input.messages) == 0)
	}
	input.messages = append(input.messages, stdioInputMessage{bytes: data, request: request})
}

func (input *stdioInput) remove(request *stdioRequest) {
	for i, message := range input.messages {
		if message.request != request {
			continue
		}
		input.messages = slices.Delete(input.messages, i, i+1)
		if input.batch == nil {
			input.bytes = 0
		} else {
			input.batch.forwarded--
			input.bytes -= batchMemberBytes(message.bytes, len(input.messages) == 0)
		}
		return
	}
}

func (s *Stdio) takeInput() {
	input := s.incoming[0]
	s.incoming[0] = nil
	s.incoming = s.incoming[1:]
	s.inBytes -= input.bytes
	messages := make([][]byte, 0, len(input.messages))
	for _, m := range input.messages {
		if m.request != nil {
			m.request.input = nil
		}
		messages = append(messages, m.bytes)
	}
	s.reading = wireLine(messages, input.batch != nil)
}

func (s *Stdio) cancelRequest(id jsonrpc.ID, current *stdioInput) {
	request := s.pending[id]
	if request == nil || request.initialize || request.cancelled {
		return
	}
	request.cancelled = true
	if request.input == nil {
		if request.cancel != nil {
			request.cancel()
		}
		return
	}

	input := request.input
	previous := input.bytes
	input.remove(request)
	request.input = nil
	delete(s.pending, id)
	if input == current {
		// More calls may follow this cancellation in the same batch.
		return
	}
	s.inBytes -= previous - input.bytes
	if len(input.messages) == 0 {
		i := slices.Index(s.incoming, input)
		s.incoming = slices.Delete(s.incoming, i, i+1)
	}
	s.finishLocal(input.batch)
}

// If no calls reached the SDK, no SDK reply will trigger finishBatch.
func (s *Stdio) finishLocal(batch *stdioBatch) {
	if batch != nil && batch.forwarded == 0 && batch.localSize > 0 {
		s.finishBatch(batch, nil)
	}
}

func (s *Stdio) refuseCall(m wireMessage, request *stdioRequest) {
	var data []byte
	if m.method == callToolMethod {
		// The result consists only of the built-in text content and a boolean.
		result, _ := json.Marshal(busyResult(s.cfg.Redact))
		data = m.responseBytes("result", result)
	} else {
		data = m.responseBytes("error", fixedErrorBytes(CodeWireRate, nil, nil, s.cfg.Redact))
	}
	if request.batch == nil {
		s.enqueueOutput(wireLine([][]byte{data}, false), []jsonrpc.ID{request.id})
		return
	}
	s.holdLocalReply(request, data)
}

func (s *Stdio) holdLocalReply(request *stdioRequest, data []byte) {
	batch := request.batch
	bytes := batchMemberBytes(data, batch.localSize == 0)
	frames := 0
	if batch.localSize == 0 {
		frames = 1
	}
	if !s.chargeOutput(frames, bytes) {
		return
	}
	batch.localSize += bytes
	batch.members = append(batch.members, request)
	request.local = data
	s.reserved[request.id] = struct{}{}
}

func (s *Stdio) acceptOutput(frame wireFrame) bool {
	if frame.batch {
		return s.acceptBatchOutput(frame)
	}
	m := frame.messages[0]
	if m.methodRaw != nil {
		return s.enqueueOutput(wireLine([][]byte{m.requestBytes()}, false), nil)
	}
	request := s.pending[m.id]
	if request != nil && request.cancelled {
		delete(s.pending, m.id)
		return true
	}
	data, err := m.replyBytes(s.cfg.Redact)
	if err != nil {
		return false
	}
	var ids []jsonrpc.ID
	if request != nil {
		if request.initialize && m.rpcError == nil {
			s.observeInitialize(m.result)
		}
		delete(s.pending, m.id)
		ids = append(ids, m.id)
	}
	return s.enqueueOutput(wireLine([][]byte{data}, false), ids)
}

func (s *Stdio) observeInitialize(result []byte) {
	version := wireString(onlyWireMember(result, "protocolVersion"))
	switch {
	case s.batching != batchForbidden && (version == lastBatchVersion || version == firstBatchVersion):
		s.batching = batchAllowed
	case forbidsBatch(version):
		s.batching = batchForbidden
	}
}

func (s *Stdio) acceptBatchOutput(frame wireFrame) bool {
	first := s.pending[frame.messages[0].id]
	if first == nil || first.batch == nil {
		return false
	}
	batch := first.batch
	replies := make(map[jsonrpc.ID][]byte, len(frame.messages))
	for _, m := range frame.messages {
		request := s.pending[m.id]
		if request == nil || request.batch != batch || m.methodRaw != nil {
			return false
		}
		if request.cancelled {
			continue
		}
		data, err := m.replyBytes(s.cfg.Redact)
		if err != nil {
			return false
		}
		replies[m.id] = data
	}
	return s.finishBatch(batch, replies)
}

func (s *Stdio) finishBatch(batch *stdioBatch, replies map[jsonrpc.ID][]byte) bool {
	if batch.localSize > 0 {
		s.outFrames--
		s.outBytes -= batch.localSize
	}
	var messages [][]byte
	var ids []jsonrpc.ID
	for _, request := range batch.members {
		data := request.local
		if request == s.pending[request.id] {
			delete(s.pending, request.id)
			data = replies[request.id]
		}
		if data != nil {
			messages = append(messages, data)
			ids = append(ids, request.id)
		}
	}
	if len(messages) == 0 {
		return true
	}
	return s.enqueueOutput(wireLine(messages, true), ids)
}

func (s *Stdio) enqueueOutput(data []byte, ids []jsonrpc.ID) bool {
	if !s.chargeOutput(1, len(data)) {
		return false
	}
	for _, id := range ids {
		s.reserved[id] = struct{}{}
	}
	s.outgoing = append(s.outgoing, &stdioOutput{bytes: data, ids: ids})
	s.ready.Broadcast()
	return true
}

func (s *Stdio) chargeOutput(frames, bytes int) bool {
	if frames > s.cfg.Limits.OutFrames-s.outFrames || bytes > s.cfg.Limits.OutBytes-s.outBytes {
		s.stopLocked(outboundLimitText)
		return false
	}
	s.outFrames += frames
	s.outBytes += bytes
	return true
}

func (s *Stdio) writeOutput() {
	defer close(s.writerEnd)
	for {
		frame := s.nextOutput()
		if frame == nil {
			return
		}
		n, err := s.out.Write(frame.bytes)
		s.mu.Lock()
		if err != nil || n != len(frame.bytes) {
			if s.stopped {
				s.stdoutErr = errors.New(s.cfg.Redact(stdoutFailedText))
			} else {
				s.stopLocked(stdoutFailedText)
				s.stdoutErr = s.stopErr
			}
			s.dropOutput()
			s.mu.Unlock()
			return
		}
		s.flushed(frame)
		s.mu.Unlock()
	}
}

func (s *Stdio) nextOutput() *stdioOutput {
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(s.outgoing) == 0 && !s.stopped {
		s.ready.Wait()
	}
	if len(s.outgoing) == 0 {
		return nil
	}
	return s.outgoing[0]
}

func (s *Stdio) flushed(frame *stdioOutput) {
	// Drain may have abandoned this frame while the descriptor was blocked.
	if len(s.outgoing) == 0 {
		return
	}
	s.outFrames--
	s.outBytes -= len(frame.bytes)
	s.outgoing[0] = nil
	s.outgoing = s.outgoing[1:]
	for _, id := range frame.ids {
		delete(s.reserved, id)
	}
}

func (s *Stdio) dropOutput() {
	s.outgoing = nil
	s.outBytes = 0
	s.outFrames = 0
	clear(s.reserved)
}

func (s *Stdio) stopLocked(diagnostic string) {
	if s.stopped {
		return
	}
	s.stopped = true
	if diagnostic != "" {
		s.stopErr = errors.New(s.cfg.Redact(diagnostic))
	}
	s.incoming = nil
	s.inBytes = 0
	s.reading = nil
	for _, request := range s.pending {
		if request.cancel != nil {
			request.cancel()
		}
	}
	clear(s.pending)
	clear(s.reserved)
	s.outFrames = len(s.outgoing)
	s.outBytes = 0
	for _, frame := range s.outgoing {
		s.outBytes += len(frame.bytes)
		for _, id := range frame.ids {
			s.reserved[id] = struct{}{}
		}
	}
	s.ready.Broadcast()
	if s.cfg.OnStop != nil {
		go s.cfg.OnStop(s.stopErr)
	}
}
