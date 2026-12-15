//go:build linux && (amd64 || arm64)

package sandbox

import (
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// nftables handles IP destinations. Seccomp closes the other socket families
// (including filesystem Unix sockets), and alternate socket creation paths.
func restrictSockets() error {
	arch := uint32(unix.AUDIT_ARCH_X86_64)
	if runtime.GOARCH == "arm64" {
		arch = unix.AUDIT_ARCH_AARCH64
	}
	const (
		load   = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
		equal  = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
		ge     = unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K
		ret    = unix.BPF_RET | unix.BPF_K
		deny   = unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)
		allow  = unix.SECCOMP_RET_ALLOW
		kill   = unix.SECCOMP_RET_KILL_PROCESS
		nr     = 0  // seccomp_data.nr
		abi    = 4  // seccomp_data.arch
		family = 16 // low word of seccomp_data.args[0] on supported LE ABIs
	)
	filter := []unix.SockFilter{
		{Code: load, K: abi},
		{Code: equal, K: arch, Jt: 1},
		{Code: ret, K: kill},
		{Code: load, K: nr},
		{Code: ge, K: 0x40000000, Jf: 1}, // Reject x32 and negative syscall numbers.
		{Code: ret, K: deny},
		{Code: equal, K: unix.SYS_SOCKETPAIR, Jf: 1},
		{Code: ret, K: deny},
		{Code: equal, K: unix.SYS_IO_URING_SETUP, Jf: 1},
		{Code: ret, K: deny},
		{Code: equal, K: unix.SYS_PIDFD_GETFD, Jf: 1},
		{Code: ret, K: deny},
		{Code: equal, K: unix.SYS_SOCKET, Jt: 1},
		{Code: ret, K: allow},
		{Code: load, K: family},
		{Code: equal, K: unix.AF_INET, Jt: 2},
		{Code: equal, K: unix.AF_INET6, Jt: 1},
		{Code: ret, K: deny},
		{Code: ret, K: allow},
	}
	program := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	result, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER,
		unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&program)))
	runtime.KeepAlive(filter)
	if errno != 0 {
		return fmt.Errorf("restrict socket syscalls on all threads: %w", errno)
	}
	if result != 0 {
		return fmt.Errorf("could not synchronize egress socket filter with thread %d", result)
	}
	return nil
}
