//go:build linux && (amd64 || arm64)

package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Enter installs the egress policy before running any registry command. The
// launcher must give the process a fresh network namespace in its own user
// namespace. Any error is fatal, including an error after partial setup.
func Enter() error {
	if err := checkNamespace(); err != nil {
		return err
	}
	if err := checkDescriptors(); err != nil {
		return err
	}
	// AllThreadsSyscall deliberately fails with cgo; preflight before nft.
	if _, _, errno := syscall.AllThreadsSyscall6(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0); errno != 0 {
		return fmt.Errorf("set no_new_privs on all threads (build with CGO_ENABLED=0): %w", errno)
	}

	var allowlist io.Reader
	if path := os.Getenv("REGISTRY_EGRESS_ALLOWLIST"); path != "" {
		file, err := os.Open(path)
		if err != nil {
			return fmt.Errorf("open egress allowlist: %w", err)
		}
		defer file.Close()
		allowlist = file
	}
	program, err := rules(allowlist)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	nft := exec.CommandContext(ctx, "nft", "-f", "-")
	nft.Stdin = strings.NewReader(program)
	if output, err := nft.CombinedOutput(); err != nil {
		return fmt.Errorf("install egress firewall: %w: %s", err, strings.TrimSpace(string(output)))
	}
	if err := dropCapabilities(); err != nil {
		return err
	}
	return restrictSockets()
}

func checkNamespace() error {
	const message = "registry requires a fresh network namespace owned by its unprivileged user namespace (see docs/egress-sandbox.md)"
	mapping, err := os.ReadFile("/proc/self/uid_map")
	if err != nil {
		return fmt.Errorf("%s: %w", message, err)
	}
	if strings.Join(strings.Fields(string(mapping)), " ") == "0 0 4294967295" {
		return errors.New(message)
	}
	network, err := os.Open("/proc/self/ns/net")
	if err != nil {
		return fmt.Errorf("%s: %w", message, err)
	}
	defer network.Close()
	owner, err := unix.IoctlRetInt(int(network.Fd()), unix.NS_GET_USERNS)
	if err != nil {
		return fmt.Errorf("%s: %w", message, err)
	}
	defer unix.Close(owner)
	var current, owning unix.Stat_t
	if err := unix.Stat("/proc/self/ns/user", &current); err != nil {
		return fmt.Errorf("%s: %w", message, err)
	}
	if err := unix.Fstat(owner, &owning); err != nil {
		return fmt.Errorf("%s: %w", message, err)
	}
	if current.Ino != owning.Ino || current.Dev != owning.Dev {
		return errors.New(message)
	}
	return nil
}

func checkDescriptors() error {
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return fmt.Errorf("inspect inherited descriptors: %w", err)
	}
	for _, entry := range fds {
		fd, err := strconv.Atoi(entry.Name())
		if err != nil {
			return fmt.Errorf("inspect inherited descriptor: %w", err)
		}
		if fd <= 2 {
			var stat unix.Stat_t
			if err := unix.Fstat(fd, &stat); err != nil {
				return fmt.Errorf("inspect standard descriptor %d: %w", fd, err)
			}
			if stat.Mode&unix.S_IFMT == unix.S_IFSOCK {
				return fmt.Errorf("standard descriptor %d is a socket", fd)
			}
			continue
		}
		flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
		if errors.Is(err, unix.EBADF) {
			// ReadDir's descriptor is already closed.
			continue
		}
		if err != nil || flags&unix.FD_CLOEXEC == 0 {
			return fmt.Errorf("unexpected inherited descriptor %d", fd)
		}
	}
	return nil
}

func dropCapabilities() error {
	// Drop each capability in the kernel bounding set, including capabilities
	// newer than the userspace headers. EINVAL marks the end of the set.
	for capability := uintptr(0); ; capability++ {
		_, _, errno := syscall.AllThreadsSyscall6(unix.SYS_PRCTL, unix.PR_CAPBSET_DROP, capability, 0, 0, 0, 0)
		if errno == unix.EINVAL {
			break
		}
		if errno != 0 {
			return fmt.Errorf("drop capability %d from bounding set: %w", capability, errno)
		}
	}
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var empty [2]unix.CapUserData
	_, _, errno := syscall.AllThreadsSyscall(unix.SYS_CAPSET, uintptr(unsafe.Pointer(&header)), uintptr(unsafe.Pointer(&empty)), 0)
	runtime.KeepAlive(&header)
	runtime.KeepAlive(&empty)
	if errno != 0 {
		return fmt.Errorf("clear process capabilities: %w", errno)
	}
	return nil
}
