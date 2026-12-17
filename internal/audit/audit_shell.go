package audit

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

const fileMode = 0o600

// Open validates the audit path and applies retention while holding the same
// lock used for appends. The lock file must remain in place between processes.
func Open(cfg FileConfig) (io.WriteCloser, error) {
	dir := filepath.Dir(cfg.Path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("audit: create dir %q: %w", dir, err)
	}
	w := &fileWriter{
		cfg: cfg, now: time.Now,
		files: fileOps{
			lock: lockFile, probe: probeActive, append: appendRecord,
			list: os.ReadDir, archive: archiveFile, remove: os.Remove,
		},
	}
	if _, err := w.commit(nil, true); err != nil {
		return nil, fmt.Errorf("audit: open %q: %w", cfg.Path, err)
	}
	return w, nil
}

func regularOrAbsent(path string) error {
	info, err := os.Lstat(path)
	if err == nil && !info.Mode().IsRegular() {
		return errFileType
	}
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func privateFile(path string, flags int) (*os.File, error) {
	if err := regularOrAbsent(path); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, flags|os.O_CREATE, fileMode)
	if err != nil {
		return nil, err
	}
	if err = f.Chmod(fileMode); err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return f, nil
}

func lockFile(path string) (io.Closer, error) {
	f, err := privateFile(path, os.O_RDWR)
	if err != nil {
		return nil, err
	}
	if err = exclusiveLock(f); err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return f, nil
}

func probeActive(path string) (fileState, error) {
	f, err := privateFile(path, os.O_RDWR|os.O_APPEND)
	if err != nil {
		return fileState{}, err
	}
	info, err := f.Stat()
	if err != nil {
		return fileState{}, errors.Join(err, f.Close())
	}
	oldest, err := readAnchor(f)
	return fileState{size: info.Size(), oldest: oldest}, errors.Join(err, f.Close())
}

func readAnchor(f io.Reader) (time.Time, error) {
	line, err := bufio.NewReader(f).ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		// The logger writes time first. Avoid re-reading a large result on
		// every append just to inspect this leading timestamp.
		first, _, _ := bytes.Cut(line, []byte(","))
		line = append(line[:len(first)], '}')
	} else if err != nil && !errors.Is(err, io.EOF) {
		return time.Time{}, err
	}
	oldest, _ := parseFirstRecordTime(line)
	return oldest, nil
}

func appendRecord(path string, p []byte) (int, error) {
	f, err := privateFile(path, os.O_WRONLY|os.O_APPEND)
	if err != nil {
		return 0, err
	}
	n, err := f.Write(p)
	return n, errors.Join(err, f.Close())
}

func archiveFile(src, dst string, compress bool) error {
	if err := os.Rename(src, dst); err != nil {
		return err
	}
	if !compress {
		return nil
	}
	return compressBackup(dst)
}

// Keep the complete plain backup until a complete gzip file has been published.
// Failed compression leaves the original intact and fails the append.
func compressBackup(path string) error {
	src, err := os.Open(path)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".cynative-gzip-*")
	if err != nil {
		return errors.Join(err, src.Close())
	}
	gz := gzip.NewWriter(tmp)
	_, copyErr := io.Copy(gz, src)
	if err = errors.Join(copyErr, gz.Close(), tmp.Sync(), tmp.Close(), src.Close()); err != nil {
		return errors.Join(err, os.Remove(tmp.Name()))
	}
	if err = os.Rename(tmp.Name(), path+".gz"); err != nil {
		return errors.Join(err, os.Remove(tmp.Name()))
	}
	if err = os.Remove(path); err != nil {
		return errors.Join(err, os.Remove(path+".gz"))
	}
	return nil
}
