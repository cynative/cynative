package sandbox

import (
	"io"
	"testing"
)

type stalledReader struct{ calls int }

func (r *stalledReader) ReadRune() (rune, int, error) {
	r.calls++
	if r.calls > 1 {
		return 0, 0, io.EOF
	}
	return 0, 0, io.ErrUnexpectedEOF
}

func TestWriteRunes_StopsOnReaderError(t *testing.T) {
	t.Parallel()

	var r stalledReader
	sink := conversionSink{maxBytes: 64}
	if sink.writeRunes(&r, true) || r.calls != 1 || sink.out.Len() != 0 {
		t.Fatalf("reader called %d times, output %q", r.calls, sink.out.String())
	}
}
