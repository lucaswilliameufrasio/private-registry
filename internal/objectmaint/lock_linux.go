//go:build linux

package objectmaint

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

// InstanceLock is a local file lock shared by registry processes that use
// the same data directory.
type InstanceLock struct {
	file *os.File
}

var ErrInstanceRunning = errors.New("another registry process holds this data directory; stop serve before offline maintenance")

func AcquireInstanceLock(dataDir string) (*InstanceLock, error) {
	return acquireFileLock(dataDir, "registry.instance.lock", syscall.LOCK_EX, ErrInstanceRunning)
}

func acquireSourceFileLock(dataDir string, exclusive bool) (*InstanceLock, error) {
	mode := syscall.LOCK_SH
	if exclusive {
		mode = syscall.LOCK_EX
	}
	return acquireFileLock(dataDir, "registry.source-objects.lock", mode, ErrSourceBusy)
}

func acquireFileLock(dataDir, name string, mode int, busy error) (*InstanceLock, error) {
	if !filepath.IsAbs(dataDir) {
		return nil, errors.New("data directory must be absolute")
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, errors.New("data directory could not be created")
	}
	info, err := os.Lstat(dataDir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("data directory must be private to its owner")
	}
	path := filepath.Join(dataDir, name)
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, errors.New("instance lock could not be opened")
	}
	if err := syscall.Flock(int(file.Fd()), mode|syscall.LOCK_NB); err != nil {
		_ = file.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, busy
		}
		return nil, errors.New("instance lock could not be acquired")
	}
	return &InstanceLock{file: file}, nil
}

func (l *InstanceLock) Release() error {
	if l == nil || l.file == nil {
		return nil
	}
	err := l.file.Close()
	l.file = nil
	return err
}
