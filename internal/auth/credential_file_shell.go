package auth

import (
	"io"
	"os"
	"syscall"
)

func readRegularCredentialFile(path string) ([]byte, error) {
	return readCredentialFile(path, regularCredentialFile)
}

// Refuse devices and FIFOs before opening. Recheck the descriptor after
// opening to cover a path change between Stat and Open.
func regularCredentialFile(path string) (io.ReadCloser, error) {
	info, err := os.Stat(path) //nolint:gosec // Only operator-selected credential paths enter this function.
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, os.ErrInvalid
	}
	// O_NONBLOCK prevents a FIFO substituted after Stat from hanging a Unix
	// open. On Windows it is an ignored compatibility flag.
	//nolint:gosec // Same trusted configuration path.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err = f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, os.ErrInvalid
	}
	return f, nil
}
