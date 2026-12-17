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

// Open validates the audit path under the append lock without pruning history.
// The lock file must remain in place between processes.
func Open(cfg FileConfig) (io.WriteCloser, error) {
	dir := filepath.Dir(cfg.Path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("audit: create dir %q: %w", dir, err)
	}
	w := &fileWriter{
		cfg: cfg, now: time.Now,
		files: fileOps{
			lock: lockFile, pause: time.Sleep, probe: probeActive, append: cfg.appendRecord,
			list: os.ReadDir, archive: os.Rename, reserve: cfg.reserveBackup, remove: os.Remove,
		},
	}
	if err := w.withLock(func() error {
		_, probeErr := w.files.probe(cfg.Path)
		return probeErr
	}); err != nil {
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

func (cfg FileConfig) appendRecord(path string, p []byte) (int, error) {
	f, err := privateFile(path, os.O_WRONLY|os.O_APPEND)
	if err != nil {
		return 0, err
	}
	if err = cfg.check(); err != nil {
		return 0, errors.Join(err, f.Close())
	}
	n, err := f.Write(p)
	return n, errors.Join(err, f.Close())
}

// Both handles are opened under the rotation lock with delete sharing
// on Windows. A peer may legitimately retire both during compression.
func (cfg FileConfig) reserveBackup(path string) (*archiveJob, error) {
	if err := cfg.check(); err != nil {
		return nil, err
	}
	src, err := openArchive(path, false)
	if err != nil {
		return nil, err
	}
	original, err := src.Stat()
	if err != nil {
		return nil, errors.Join(err, src.Close())
	}
	tmp, err := openArchive(path+stagingSuffix, true)
	if err != nil {
		return nil, errors.Join(err, src.Close())
	}
	closeFiles := func() error { return errors.Join(tmp.Close(), src.Close()) }
	partial, err := tmp.Stat()
	if err != nil {
		return nil, errors.Join(err, closeFiles())
	}
	return &archiveJob{
		compress: func() error { return cfg.compressBackup(src, tmp) },
		close:    closeFiles,
		publish:  func() (bool, error) { return cfg.publishBackup(path, original, partial) },
	}, nil
}

func (cfg FileConfig) compressBackup(src, tmp *os.File) error {
	gz := gzip.NewWriter(tmp)
	_, err := io.Copy(gz, compressionSource{reader: src, cfg: cfg})
	return errors.Join(err, gz.Close(), tmp.Sync())
}

func sameArchive(path string, original os.FileInfo) error {
	current, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !os.SameFile(original, current) {
		return errArchiveChanged
	}
	return nil
}

func (cfg FileConfig) publishBackup(path string, original, partial os.FileInfo) (bool, error) {
	if err := sameArchive(path, original); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return true, nil
		}
		return false, err
	}
	tmp := path + stagingSuffix
	if err := sameArchive(tmp, partial); err != nil {
		return false, err
	}
	if err := cfg.check(); err != nil {
		return false, err
	}
	if err := os.Rename(tmp, path+".gz"); err != nil {
		return false, err
	}
	// A failure here leaves both complete copies as one generation.
	return false, cfg.removePlain(path)
}

func (cfg FileConfig) removePlain(path string) error {
	if err := cfg.check(); err != nil {
		return err
	}
	return os.Remove(path)
}
