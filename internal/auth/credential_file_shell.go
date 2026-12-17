package auth

import "os"

// Refuse devices and FIFOs before opening. Recheck the descriptor after
// opening to cover a path change between Stat and Open.
func regularCredentialFile(path string) (*os.File, error) {
	info, err := os.Stat(path) //nolint:gosec // Only operator-selected credential paths enter this function.
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, os.ErrInvalid
	}
	f, err := os.OpenFile(path, os.O_RDONLY|credentialOpenFlags, 0) //nolint:gosec // Same trusted configuration path.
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
