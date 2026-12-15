//go:build integration && linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"private-registry/internal/oci"
)

func TestExperimentalOCIServeContainerdFetch(t *testing.T) {
	daemon, err := exec.LookPath("containerd")
	if err != nil {
		t.Skip("containerd is not installed")
	}
	ctr, err := exec.LookPath("ctr")
	if err != nil {
		t.Skip("ctr is not installed")
	}
	fixture := startOCIServe(t)
	// Short private path for the Unix socket. Never use the system socket,
	// configuration, runtime, or existing content store.
	socketDir, err := os.MkdirTemp("/tmp/opencode", "registry-ctr-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(socketDir) })
	socket := filepath.Join(socketDir, "c.sock")
	root := t.TempDir()
	settings := `version = 2
disabled_plugins = [
  "io.containerd.grpc.v1.cri",
  "io.containerd.cri.v1.images",
  "io.containerd.cri.v1.runtime",
  "io.containerd.nri.v1.nri",
  "io.containerd.runtime.v2.task",
  "io.containerd.ttrpc.v1.task",
]
`
	configPath := filepath.Join(root, "containerd.toml")
	if err := os.WriteFile(configPath, []byte(settings), 0o600); err != nil {
		t.Fatal(err)
	}
	processEnv := []string{"PATH=/usr/bin:/bin", "HOME=" + root, "TMPDIR=" + root, "GOMAXPROCS=2"}
	ctx, stop := context.WithTimeout(fixture.ctx, 30*time.Second)
	defer stop()
	logPath := filepath.Join(root, "containerd.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	defer logFile.Close()
	command := exec.CommandContext(ctx, daemon, "--config", configPath, "--address", socket,
		"--root", filepath.Join(root, "root"), "--state", filepath.Join(root, "state"))
	command.Dir = root
	command.Env = processEnv
	command.Stdout, command.Stderr = logFile, logFile
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- command.Wait() }()
	defer func() {
		stop()
		if done != nil {
			<-done
		}
	}()
	for {
		conn, err := net.DialTimeout("unix", socket, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			break
		}
		select {
		case err := <-done:
			done = nil
			log, _ := os.ReadFile(logPath)
			t.Fatalf("isolated containerd exited: %v\n%s", err, log)
		case <-ctx.Done():
			t.Fatal("isolated containerd socket did not become ready")
		case <-time.After(25 * time.Millisecond):
		}
	}

	ca, err := os.ReadFile(fixture.caPath)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		t.Fatal("invalid fixture certificate")
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	defer client.CloseIdleConnections()
	_, name, _ := strings.Cut(fixture.reference, "/")
	base := "https://" + fixture.host + "/v2/" + name
	publish := func(method, path, mediaType string, content []byte) {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(content))
		if err != nil {
			t.Fatal(err)
		}
		request.SetBasicAuth("token", fixture.write)
		request.Header.Set("Content-Type", mediaType)
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusCreated {
			body, _ := io.ReadAll(response.Body)
			t.Fatalf("publish Docker image: %d %s", response.StatusCode, body)
		}
	}
	imageConfig := fmt.Appendf(nil, `{"architecture":%q,"os":"linux","config":{},"rootfs":{"type":"layers","diff_ids":[]}}`, runtime.GOARCH)
	configDigest := fmt.Sprintf("sha256:%x", sha256.Sum256(imageConfig))
	publish(http.MethodPost, "/blobs/uploads/?digest="+configDigest, "application/octet-stream", imageConfig)
	image := fmt.Appendf(nil, `{"schemaVersion":2,"mediaType":%q,"config":{"mediaType":"application/vnd.docker.container.image.v1+json","size":%d,"digest":%q},"layers":[]}`,
		oci.MediaTypeDockerManifest, len(imageConfig), configDigest)
	publish(http.MethodPut, "/manifests/v1", oci.MediaTypeDockerManifest, image)

	runCTR := func(wantSuccess bool, args ...string) []byte {
		t.Helper()
		command := exec.CommandContext(ctx, ctr, append([]string{"--address", socket}, args...)...)
		command.Dir = root
		command.Env = processEnv
		output, err := command.CombinedOutput()
		if (err == nil) != wantSuccess {
			t.Fatalf("ctr %s: %v\n%s", args[0], err, strings.ReplaceAll(string(output), fixture.read, "[redacted]"))
		}
		return output
	}
	fetch := []string{"content", "fetch", "--tlscacert", fixture.caPath}
	denied := runCTR(false, append(fetch, fixture.reference+":v1")...)
	if !strings.Contains(string(denied), "no basic auth credentials") && !strings.Contains(string(denied), "401 Unauthorized") {
		t.Fatalf("anonymous fetch did not fail at authorization: %s", denied)
	}
	runCTR(true, append(fetch, "--user", "token:"+fixture.read, fixture.reference+":v1")...)
	for _, content := range [][]byte{image, imageConfig} {
		digest := fmt.Sprintf("sha256:%x", sha256.Sum256(content))
		if got := runCTR(true, "content", "get", digest); !bytes.Equal(got, content) {
			t.Fatalf("containerd content %s differs from published bytes", digest)
		}
	}
}
