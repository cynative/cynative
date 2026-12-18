package audit

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

const fileMode = 0o600

// Open validates the audit path under the append lock without pruning history.
// The lock file must remain in place between processes.
func Open(cfg FileConfig) (io.WriteCloser, error) {
	if err := validateLogName(filepath.Base(cfg.Path)); err != nil {
		return nil, err
	}
	dir := filepath.Dir(cfg.Path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("audit: create dir %q: %w", dir, err)
	}
	w := &fileWriter{
		cfg: cfg, now: time.Now,
		files: fileOps{
			lock:             lockFile,
			stat:             os.Lstat,
			match:            matchArchive,
			pause:            time.Sleep,
			probe:            probeActive,
			append:           cfg.appendRecord,
			list:             os.ReadDir,
			archive:          os.Rename,
			reserve:          cfg.reserveBackup,
			retire:           cfg.retireBackup,
			remove:           os.Remove,
			removedOrPending: archiveRemovedOrPending,
		},
	}
	if err := w.open(); err != nil {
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

type heldLock struct{ *os.File }

// Mark the first successful probe through the same handle that holds
// the lock. Never overwrite an existing reservation.
func (l heldLock) claim(check func() error) error {
	info, err := l.Stat()
	if err != nil || info.Size() != 0 {
		return err
	}
	// Stat can itself take us past the startup deadline.
	if err = check(); err != nil {
		return err
	}
	_, err = l.WriteAt([]byte{1}, 0)
	return err
}

func lockFile(path string) (pathLock, error) {
	f, err := privateFile(path, os.O_RDWR)
	if err != nil {
		return nil, err
	}
	if err = exclusiveLock(f); err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return heldLock{f}, nil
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
	partial, tailErr := unfinishedLine(f, info.Size())
	state := fileState{size: info.Size(), oldest: oldest, unterminated: partial}
	return state, errors.Join(err, tailErr, f.Close())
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

// All three handles share deletion on Windows so a peer can retire the
// generation during compression. The job file contains no audit data.
func (cfg FileConfig) reserveBackup(path string) (*archiveJob, error) {
	if err := cfg.check(); err != nil {
		return nil, err
	}
	src, err := openArchive(path, false)
	if err != nil {
		return nil, err
	}
	tmp, err := openArchive(path+stagingSuffix, true)
	if err != nil {
		return nil, errors.Join(err, src.Close())
	}
	note, err := openArchive(path+jobSuffix, true)
	if err != nil {
		return nil, errors.Join(err, tmp.Close(), src.Close())
	}
	return cfg.archiveJob(src, tmp, note)
}

func (cfg FileConfig) archiveJob(src, tmp, note *os.File) (*archiveJob, error) {
	closeFiles := func() error { return errors.Join(note.Close(), tmp.Close(), src.Close()) }
	original, srcErr := src.Stat()
	partial, tmpErr := tmp.Stat()
	record, noteErr := note.Stat()
	if err := errors.Join(srcErr, tmpErr, noteErr); err != nil {
		return nil, errors.Join(err, closeFiles())
	}
	return &archiveJob{
		compress: func() error { return cfg.compressBackup(src, tmp) },
		close:    closeFiles,
		retired:  func() (bool, error) { return retirementRecorded(note) },
		source:   func() error { return sameArchive(src.Name(), original) },
		stage:    func() error { return sameArchive(tmp.Name(), partial) },
		publish:  func() error { return cfg.publishBackup(src.Name(), record) },
	}, nil
}

func (cfg FileConfig) retireBackup(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	marked, err := retirementRecorded(f)
	if err == nil && !marked {
		err = cfg.markRetired(f)
	}
	return errors.Join(err, f.Close())
}

func (cfg FileConfig) markRetired(f *os.File) error {
	if err := cfg.check(); err != nil {
		return err
	}
	_, err := f.WriteAt([]byte{retiredFlag}, 0)
	return err
}

func (cfg FileConfig) compressBackup(src, tmp *os.File) error {
	gz := gzip.NewWriter(tmp)
	_, err := io.Copy(gz, compressionSource{reader: src, cfg: cfg})
	return errors.Join(err, gz.Close(), tmp.Sync())
}

func matchArchive(path string, entry fs.DirEntry) error {
	info, err := entry.Info()
	if err != nil {
		return err
	}
	return sameArchive(path, info)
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

func (cfg FileConfig) publishBackup(path string, record os.FileInfo) error {
	if err := sameArchive(path+jobSuffix, record); err != nil {
		return err
	}
	if err := cfg.removeArchiveFile(path + jobSuffix); err != nil {
		return err
	}
	if err := cfg.check(); err != nil {
		return err
	}
	if err := os.Rename(path+stagingSuffix, path+gzipSuffix); err != nil {
		return err
	}
	// A failure here leaves both complete copies as one generation.
	return cfg.removeArchiveFile(path)
}

func (cfg FileConfig) removeArchiveFile(path string) error {
	if err := cfg.check(); err != nil {
		return err
	}
	return os.Remove(path)
}
