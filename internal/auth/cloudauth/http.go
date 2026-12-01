package cloudauth

import (
	"errors"
	"fmt"
	"io"
)

// ErrBodyTooLarge reports a body that exceeded its caller's byte limit.
var ErrBodyTooLarge = errors.New("body exceeds byte limit")

// ReadBounded reads through EOF, returning an error if it finds more than
// maxBytes bytes. The limit must be nonnegative and leave room for one extra byte.
func ReadBounded(r io.Reader, maxBytes int64) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > maxBytes {
		return nil, fmt.Errorf("%w: more than %d bytes", ErrBodyTooLarge, maxBytes)
	}
	return body, nil
}
