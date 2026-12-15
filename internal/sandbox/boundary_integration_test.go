//go:build integration && linux && !cgo && (amd64 || arm64)

package sandbox

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const localTools = "PATH=/usr/bin:/bin"

func TestEgressBoundary(t *testing.T) {
	switch os.Getenv("EGRESS_FIXTURE_MODE") {
	case "network":
		networkFixture(t)
	case "protected":
		protectedFixture(t)
	case "child":
		checkOutbound(t)
	default:
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		command := exec.CommandContext(t.Context(), "unshare", "--user", "--map-root-user", "--net",
			"--pid", "--fork", "--mount-proc", "--kill-child", exe, "-test.run=^TestEgressBoundary$")
		command.Env = []string{localTools, "EGRESS_FIXTURE_MODE=network", "GOMAXPROCS=2"}
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("isolated fixture: %v\n%s", err, output)
		}
	}
}

func networkFixture(t *testing.T) {
	ip(t, "link", "set", "lo", "up")
	ip(t, "link", "add", "client0", "type", "veth", "peer", "name", "registry0")
	ip(t, "addr", "add", "198.18.0.1/29", "dev", "client0")
	ip(t, "addr", "add", "198.18.0.3/29", "dev", "client0")
	ip(t, "-6", "addr", "add", "fd00::1/64", "dev", "client0", "nodad")
	ip(t, "link", "set", "client0", "up")
	allowed := tcpFixture(t, "tcp4", "198.18.0.1:0")
	port := allowed.Addr().(*net.TCPAddr).Port
	deniedAddr := tcpFixture(t, "tcp4", fmt.Sprintf("198.18.0.3:%d", port))
	deniedPort := tcpFixture(t, "tcp4", "198.18.0.1:0")
	allowed6 := tcpFixture(t, "tcp6", "[fd00::1]:0")
	udp := udpFixture(t)
	deniedUDP := udpFixture(t)
	endpoints := []string{allowed.Addr().String(), deniedAddr.Addr().String(), deniedPort.Addr().String(),
		allowed6.Addr().String(), udp.LocalAddr().String(), deniedUDP.LocalAddr().String()}
	policy := filepath.Join(t.TempDir(), "allowlist")
	contents := fmt.Sprintf("tcp %s\ntcp %s\nudp %s\n", endpoints[0], endpoints[3], endpoints[4])
	if err := os.WriteFile(policy, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(t.Context(), "unshare", "--net", "--", exe, "-test.run=^TestEgressBoundary$", "--", strings.Join(endpoints, ","))
	command.Env = []string{localTools, "EGRESS_FIXTURE_MODE=protected", "GOMAXPROCS=2", "REGISTRY_EGRESS_ALLOWLIST=" + policy}
	stdin, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	command.Stderr = os.Stderr
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = command.Process.Kill()
		_ = command.Wait()
	}()
	reader := bufio.NewReader(stdout)
	line, err := reader.ReadString('\n')
	if err != nil || line != "setup\n" {
		t.Fatalf("protected namespace setup: %q (%v)", line, err)
	}
	ip(t, "link", "set", "registry0", "netns", strconv.Itoa(command.Process.Pid))
	if err := stdin.Close(); err != nil {
		t.Fatal(err)
	}
	line, err = reader.ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "bound ") {
		rest, _ := io.ReadAll(reader)
		t.Fatalf("protected process did not bind: %q %s (%v)", line, rest, err)
	}
	// The protected listener can accept and reply to incoming TCP connections
	// without its bind address in the destination allowlist.
	checkTCP(t, strings.TrimSpace(strings.TrimPrefix(line, "bound ")), true)
	output, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := command.Wait(); err != nil {
		t.Fatalf("protected process: %v\n%s", err, output)
	}
	readUDP(t, udp, "protected")
	readUDP(t, udp, "child")
	readUDP(t, deniedUDP, "baseline")
	readUDP(t, deniedUDP, "")
}

func protectedFixture(t *testing.T) {
	fmt.Println("setup")
	if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
		t.Fatal(err)
	}
	ip(t, "link", "set", "lo", "up")
	ip(t, "addr", "add", "198.18.0.2/29", "dev", "registry0")
	ip(t, "-6", "addr", "add", "fd00::2/64", "dev", "registry0", "nodad")
	ip(t, "link", "set", "registry0", "up")
	endpoints := strings.Split(os.Args[len(os.Args)-1], ",")
	for _, endpoint := range endpoints[:4] {
		checkTCP(t, endpoint, true) // All destinations are reachable before enforcement.
	}
	sendUDP(t, endpoints[5], "baseline", true)
	ip(t, "-6", "neigh", "flush", "dev", "registry0")
	if err := Enter(); err != nil {
		t.Fatal(err)
	}
	checkOutbound(t)
	child := exec.CommandContext(t.Context(), "/proc/self/exe", "-test.run=^TestEgressBoundary$", "--", os.Args[len(os.Args)-1])
	child.Env = []string{"EGRESS_FIXTURE_MODE=child", "GOMAXPROCS=2"}
	if output, err := child.CombinedOutput(); err != nil {
		t.Fatalf("exec child: %v\n%s", err, output)
	}
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(198, 18, 0, 2)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := listener.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	fmt.Println("bound", listener.Addr())
	conn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, "fixture"); err != nil {
		t.Fatal(err)
	}
}

func checkOutbound(t *testing.T) {
	endpoints := strings.Split(os.Args[len(os.Args)-1], ",")
	checkTCP(t, endpoints[0], true)
	checkTCP(t, endpoints[1], false)
	checkTCP(t, endpoints[2], false)
	checkTCP(t, endpoints[3], true)
	mode := os.Getenv("EGRESS_FIXTURE_MODE")
	sendUDP(t, endpoints[4], mode, true)
	sendUDP(t, endpoints[5], mode, false)
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if fd >= 0 {
		_ = unix.Close(fd)
	}
	if !errors.Is(err, unix.EPERM) {
		t.Fatalf("AF_UNIX: expected EPERM, got %v", err)
	}
	fd, err = unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_TCP)
	if fd >= 0 {
		_ = unix.Close(fd)
	}
	if !errors.Is(err, unix.EPERM) {
		t.Fatalf("raw IPv4: expected EPERM, got %v", err)
	}
	if present, err := unix.PrctlRetInt(unix.PR_CAPBSET_READ, unix.CAP_NET_ADMIN, 0, 0, 0); err != nil || present != 0 {
		t.Fatalf("CAP_NET_ADMIN bounding set: present=%d, err=%v", present, err)
	}
}

func tcpFixture(t *testing.T, network, address string) net.Listener {
	t.Helper()
	listener, err := net.Listen(network, address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_, _ = io.WriteString(conn, "fixture")
			_ = conn.Close()
		}
	}()
	return listener
}

func udpFixture(t *testing.T) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(198, 18, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func ip(t *testing.T, args ...string) {
	t.Helper()
	if output, err := exec.CommandContext(t.Context(), "ip", args...).CombinedOutput(); err != nil {
		t.Fatalf("ip %v: %v\n%s", args, err, output)
	}
}

func checkTCP(t *testing.T, endpoint string, allowed bool) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", endpoint, 250*time.Millisecond)
	if !allowed {
		var timeout net.Error
		if conn != nil {
			_ = conn.Close()
		}
		if !errors.As(err, &timeout) || !timeout.Timeout() {
			t.Fatalf("TCP %s: expected firewall drop, got %v", endpoint, err)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	if data, err := io.ReadAll(conn); err != nil || string(data) != "fixture" {
		t.Fatalf("TCP %s: %q, %v", endpoint, data, err)
	}
}

func sendUDP(t *testing.T, endpoint, message string, allowed bool) {
	t.Helper()
	conn, err := net.Dial("udp", endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, err = io.WriteString(conn, message)
	if !allowed {
		if !errors.Is(err, unix.EPERM) {
			t.Fatalf("UDP %s: expected firewall drop, got %v", endpoint, err)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
}

func readUDP(t *testing.T, conn *net.UDPConn, want string) {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(250 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var buffer [16]byte
	n, _, err := conn.ReadFromUDP(buffer[:])
	if want == "" {
		var timeout net.Error
		if !errors.As(err, &timeout) || !timeout.Timeout() {
			t.Fatalf("UDP %s: expected firewall drop, got %q, %v", conn.LocalAddr(), buffer[:n], err)
		}
		return
	}
	if err != nil || string(buffer[:n]) != want {
		t.Fatalf("UDP %s: %q, %v", conn.LocalAddr(), buffer[:n], err)
	}
}
