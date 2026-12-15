//go:build integration && linux

package main

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	ociDockerChild    = "PRIVATE_REGISTRY_OCI_DOCKER_CHILD"
	ociDockerIsolated = "PRIVATE_REGISTRY_OCI_DOCKER_ISOLATED"
	ociDockerTest     = "-test.run=^TestExperimentalOCIServeDockerJourney$"
	ociDockerSocketFD = 3
)

type ociDockerClient struct {
	binary string
	socket string
	home   string
}

func localOCIDocker(t *testing.T) ociDockerClient {
	t.Helper()
	binary, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal(err)
	}
	host := os.Getenv("DOCKER_HOST")
	if host == "" {
		runtimeDir := os.Getenv("XDG_RUNTIME_DIR")
		if runtimeDir == "" {
			runtimeDir = fmt.Sprintf("/run/user/%d", os.Getuid())
		}
		host = (&url.URL{Scheme: "unix", Path: filepath.Join(runtimeDir, "docker.sock")}).String()
	}
	endpoint, err := url.Parse(host)
	if err != nil || endpoint.Scheme != "unix" || endpoint.Opaque != "" || endpoint.Host != "" ||
		endpoint.User != nil || !filepath.IsAbs(endpoint.Path) || endpoint.RawQuery != "" || endpoint.Fragment != "" {
		t.Fatal("Docker OCI fixture requires a local rootless Unix socket; set DOCKER_HOST=unix:///path/to/docker.sock for a non-default socket")
	}
	return ociDockerClient{binary: binary, socket: endpoint.Path, home: t.TempDir()}
}

func (client ociDockerClient) runIsolated(t *testing.T) {
	t.Helper()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, binary, ociDockerTest, "-test.v")
	// The registry fixture gets no host registry configuration, credentials
	// or proxy settings. It will configure its own SQLite and key paths.
	command.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + client.home,
		"TMPDIR=" + client.home,
		"DOCKER_HOST=" + (&url.URL{Scheme: "unix", Path: client.socket}).String(),
		"OCI_TEST_DOCKER=1",
		ociDockerIsolated + "=1",
	}
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("isolated Docker OCI fixture: %v\n%s", err, output)
	}
	t.Logf("isolated Docker OCI fixture:\n%s", output)
}

func (client ociDockerClient) run(ctx context.Context, stdin string, args ...string) ([]byte, error) {
	endpoint := (&url.URL{Scheme: "unix", Path: client.socket}).String()
	command := exec.CommandContext(ctx, client.binary, append([]string{"--host", endpoint}, args...)...)
	command.Stdin = strings.NewReader(stdin)
	// An empty private HOME/config, with no credential helpers in PATH.
	command.Env = []string{"HOME=" + client.home, "DOCKER_CONFIG=" + client.home, "PATH=" + client.home}
	return command.CombinedOutput()
}

// Resolve the daemon by the socket peer, rather than by enumerating processes
// or assuming that the selected daemon's loopback is the host's loopback.
func (client ociDockerClient) daemonNamespaces(t *testing.T) (user, network *os.File) {
	t.Helper()
	conn, err := net.DialTimeout("unix", client.socket, 5*time.Second)
	if err != nil {
		t.Fatalf("connect to the local rootless Docker socket: %v", err)
	}
	defer conn.Close()
	raw, err := conn.(*net.UnixConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var peer *syscall.Ucred
	var peerErr error
	if err := raw.Control(func(fd uintptr) {
		peer, peerErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		t.Fatal(err)
	}
	if peerErr != nil {
		t.Fatal(peerErr)
	}
	if peer.Pid <= 0 || peer.Uid != uint32(os.Getuid()) {
		t.Fatal("Docker socket peer is not visible as the current user")
	}
	proc := fmt.Sprintf("/proc/%d", peer.Pid)
	name, err := os.ReadFile(filepath.Join(proc, "comm"))
	if err != nil || strings.TrimSpace(string(name)) != "dockerd" {
		t.Fatal("Docker socket peer is not a directly connected local dockerd")
	}
	user, err = os.Open(filepath.Join(proc, "ns", "user"))
	if err != nil {
		t.Fatalf("open rootless Docker user namespace: %v", err)
	}
	t.Cleanup(func() { _ = user.Close() })
	network, err = os.Open(filepath.Join(proc, "ns", "net"))
	if err != nil {
		t.Fatalf("open rootless Docker network namespace: %v", err)
	}
	t.Cleanup(func() { _ = network.Close() })
	return user, network
}

func sameOCIDockerNamespace(t *testing.T, target *os.File, kind string) bool {
	t.Helper()
	current, err := os.Stat(filepath.Join("/proc/self/ns", kind))
	if err != nil {
		t.Fatal(err)
	}
	daemon, err := target.Stat()
	if err != nil {
		t.Fatal(err)
	}
	return os.SameFile(current, daemon)
}

func (client ociDockerClient) loopbackListener(t *testing.T) net.Listener {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	user, network := client.daemonNamespaces(t)
	output, err := client.run(ctx, "", "info", "--format", "{{json .SecurityOptions}}")
	if err != nil || !strings.Contains(string(output), `"name=rootless"`) {
		t.Fatalf("could not verify a rootless Docker daemon on the local socket: %v", err)
	}
	if sameOCIDockerNamespace(t, network, "net") {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = listener.Close() })
		return listener
	}
	return openOCIDockerListener(t, user, network)
}

// Open only the listening socket in the daemon namespace. The registry and
// TLS handler retain their original credentials and network namespace.
func openOCIDockerListener(t *testing.T, user, network *os.File) net.Listener {
	t.Helper()
	expectedNetwork, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", network.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	setpriv, err := exec.LookPath("setpriv")
	if err != nil {
		t.Fatal(err)
	}
	sockets, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	receive := os.NewFile(uintptr(sockets[0]), "oci-docker-listener-receive")
	defer receive.Close()
	send := os.NewFile(uintptr(sockets[1]), "oci-docker-listener-send")
	defer send.Close()

	// Pin the namespaces by descriptor and drop capabilities after setns.
	args := []string{"--net=/proc/self/fd/5"}
	if !sameOCIDockerNamespace(t, user, "user") {
		args = append(args, "--user=/proc/self/fd/4")
	}
	args = append(args, "--", setpriv, "--no-new-privs",
		"--bounding-set=-all", "--inh-caps=-all", "--ambient-caps=-all", "--", binary,
		ociDockerTest, "-test.v")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "nsenter", args...)
	command.ExtraFiles = []*os.File{send, user, network}
	command.Env = []string{
		"OCI_TEST_DOCKER=1",
		ociDockerChild + "=" + expectedNetwork,
	}
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("open fixture listener in rootless Docker loopback: %v\n%s", err, output)
	}
	control := make([]byte, syscall.CmsgSpace(4))
	_, controlLen, _, _, err := syscall.Recvmsg(sockets[0], make([]byte, 1), control, syscall.MSG_DONTWAIT|syscall.MSG_CMSG_CLOEXEC)
	if err != nil {
		t.Fatalf("receive fixture listener from Docker loopback: %v", err)
	}
	messages, err := syscall.ParseSocketControlMessage(control[:controlLen])
	if err != nil || len(messages) != 1 {
		t.Fatalf("invalid fixture listener control message: %v", err)
	}
	fds, err := syscall.ParseUnixRights(&messages[0])
	if err != nil || len(fds) != 1 {
		t.Fatalf("invalid fixture listener descriptor: %v", err)
	}
	file := os.NewFile(uintptr(fds[0]), "oci-docker-loopback")
	defer file.Close()
	listener, err := net.FileListener(file)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	return listener
}

func sendOCIDockerListener(t *testing.T, expectedNetwork string) {
	t.Helper()
	currentNetwork, err := os.Readlink("/proc/self/ns/net")
	if err != nil || currentNetwork != expectedNetwork {
		t.Fatalf("listener helper is outside the Docker network namespace: %v", err)
	}
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	file, err := listener.File()
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err := syscall.Sendmsg(ociDockerSocketFD, []byte{1}, syscall.UnixRights(int(file.Fd())), nil, 0); err != nil {
		t.Fatalf("return Docker loopback listener: %v", err)
	}
}

func (client ociDockerClient) journey(t *testing.T, fixture ociServeFixture) func(string, ...string) string {
	t.Helper()
	redact := strings.NewReplacer(fixture.write, "[redacted]", fixture.read, "[redacted]")
	return func(stdin string, args ...string) string {
		t.Helper()
		output, err := client.run(fixture.ctx, stdin, args...)
		text := redact.Replace(string(output))
		if err != nil {
			t.Fatalf("docker %s failed: %v output=%s", args[0], err, text)
		}
		return text
	}
}

func (client ociDockerClient) cleanup(t *testing.T, args ...string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := client.run(ctx, "", args...); err != nil {
		t.Errorf("cleanup docker %s: %v", args[0], err)
	}
}
