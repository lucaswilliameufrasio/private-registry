//go:build linux

package secrets

import (
	"io"
	"os"
	"syscall"
)

func readPrivateFile(path string, limit int64) ([]byte, error) {
	// O_NONBLOCK makes opening a FIFO without a writer fail immediately instead
	// of blocking. For a regular file it changes nothing; the fstat check below
	// still rejects every non-regular descriptor before anything is read.
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, ErrInvalidSecretFile
	}
	file := os.NewFile(uintptr(fd), "registry-secret")
	if file == nil {
		_ = syscall.Close(fd)
		return nil, ErrInvalidSecretFile
	}
	defer func() {
		_ = file.Close()
	}()
	info, err := file.Stat()
	if err != nil || !isPrivateRegularKeyFile(info) {
		return nil, ErrInvalidSecretFile
	}
	contents, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(contents)) > limit {
		clear(contents)
		return nil, ErrInvalidSecretFile
	}
	return contents, nil
}
