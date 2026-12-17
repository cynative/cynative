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
			list: os.ReadDir, archive: os.Rename, compress: cfg.compressBackup, remove: os.Remove,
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

type archiveStage struct {
	src, tmp *os.File
	info     os.FileInfo
}

// Reserve a unique stage for the generation under the lock. A crash can
// leave the stage behind, so age and count retention own it alongside the
// original. A peer can prune both while compression runs outside the lock.
func beginArchive(path string) (archiveStage, error) {
	src, err := openArchive(path, false)
	if errors.Is(err, os.ErrNotExist) {
		return archiveStage{}, nil
	}
	if err != nil {
		return archiveStage{}, err
	}
	info, err := src.Stat()
	if err != nil {
		return archiveStage{}, errors.Join(err, src.Close())
	}
	tmp, err := openArchive(path+stagingSuffix, true)
	if err != nil {
		return archiveStage{}, errors.Join(err, src.Close())
	}
	return archiveStage{src: src, tmp: tmp, info: info}, nil
}

func (cfg FileConfig) compressBackup(path string, locked exclusive) (bool, error) {
	var stage archiveStage
	err := locked(func() error {
		var openErr error
		stage, openErr = beginArchive(path)
		return openErr
	})
	if stage.src == nil {
		return err == nil, err
	}
	if err != nil {
		return false, errors.Join(err, stage.src.Close(), stage.tmp.Close(), removeTemp(stage.tmp.Name()))
	}
	return cfg.finishBackup(path, stage.info, stage.src, stage.tmp, locked)
}

func (cfg FileConfig) finishBackup(path string, info os.FileInfo, src, tmp *os.File, locked exclusive) (bool, error) {
	gz := gzip.NewWriter(tmp)
	_, copyErr := io.Copy(gz, compressionSource{reader: src, cfg: cfg})
	err := errors.Join(copyErr, gz.Close(), tmp.Sync(), tmp.Close(), src.Close())
	var missing bool
	if err == nil {
		err = locked(func() error {
			var publishErr error
			missing, publishErr = cfg.publishBackup(path, tmp.Name(), info)
			return publishErr
		})
	}
	if missing || err != nil {
		return missing, errors.Join(err, removeTemp(tmp.Name()))
	}
	return false, nil
}

func removeTemp(path string) error {
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func (cfg FileConfig) publishBackup(path, tmp string, original os.FileInfo) (bool, error) {
	current, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	if !os.SameFile(original, current) {
		return false, errFileType
	}
	if err = cfg.check(); err != nil {
		return false, err
	}
	if err = os.Rename(tmp, path+".gz"); err != nil {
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
