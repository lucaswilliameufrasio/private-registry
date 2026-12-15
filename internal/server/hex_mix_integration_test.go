//go:build linux && integration

package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"private-registry/internal/sessions"
)

type hexTamperRecorder struct {
	*httptest.ResponseRecorder
	target http.ResponseWriter
}

func (r hexTamperRecorder) Unwrap() http.ResponseWriter {
	return r.target
}

func TestHexMixPublishesAndConsumesSignedTransitivePackages(t *testing.T) {
	var tamper atomic.Bool
	var tampered atomic.Int64
	f := newHexHTTPFixture(t, func(handler http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !tamper.Load() || !strings.HasSuffix(r.URL.Path, "/packages/registry_fixture_parent") {
				handler.ServeHTTP(w, r)
				return
			}
			original := hexTamperRecorder{httptest.NewRecorder(), w}
			handler.ServeHTTP(original, r)
			if original.Code != http.StatusOK {
				w.WriteHeader(original.Code)
				return
			}
			in, err := gzip.NewReader(original.Body)
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			raw, err := io.ReadAll(in)
			_ = in.Close()
			if err != nil || len(raw) < 8 {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			raw[len(raw)-1] ^= 1 // signature, with intact protobuf and gzip framing
			var changed bytes.Buffer
			out := gzip.NewWriter(&changed)
			_, _ = out.Write(raw)
			_ = out.Close()
			tampered.Add(1)
			_, _ = w.Write(changed.Bytes())
		})
	})
	mix := newHexMixFixture(t, f.ctx)
	key := f.addKey(t)
	mix.publish(t, f, key)
	mix.consume(t, f, "client", key)
	next := f.addKey(t)
	mix.mustRun(t, mix.configure(t, f, "client-old-key-during-overlap", key), "deps.get")
	mix.mustRun(t, mix.configure(t, f, "client-rotated-key", next), "deps.get")
	f.request(t, "GET", next.URL+"/names", nil, sessions.Credentials{}, f.read, 200)
	f.request(t, "GET", next.URL+"/versions", nil, sessions.Credentials{}, f.read, 200)
	tamper.Store(true)
	output, err := mix.run(mix.configure(t, f, "client-tampered", next), "deps.get")
	if err == nil || tampered.Load() == 0 || !strings.Contains(strings.ToLower(string(output)), "signature") {
		t.Fatalf("Mix did not reject the tampered signature: %v\n%s", err, output)
	}
}

type hexMixFixture struct {
	ctx                    context.Context
	binary, archives, root string
}

func newHexMixFixture(t *testing.T, ctx context.Context) hexMixFixture {
	t.Helper()
	archives := os.Getenv("HEX_TEST_MIX_ARCHIVES")
	pinned := archives != ""
	binary, err := exec.LookPath("mix")
	if err != nil {
		if pinned {
			t.Fatal("HEX_TEST_MIX_ARCHIVES requires Mix on PATH")
		}
		t.Skip("requires locally installed Mix and Hex")
	}
	binary, err = filepath.EvalSymlinks(binary)
	if err != nil {
		t.Fatal(err)
	}
	if !pinned {
		home, err := os.UserHomeDir()
		if err != nil {
			t.Skip("requires HEX_TEST_MIX_ARCHIVES or a home with the pinned Hex archive")
		}
		archives = filepath.Join(home, ".mix", "archives")
	}
	archives, err = filepath.Abs(archives)
	if err != nil {
		t.Fatal(err)
	}
	if stat, err := os.Stat(archives); err != nil || !stat.IsDir() {
		if pinned {
			t.Fatal("HEX_TEST_MIX_ARCHIVES must point to the local Hex 2.5.1 archives directory")
		}
		t.Skip("requires a local Hex 2.5.1 archive")
	}
	mix := hexMixFixture{ctx: ctx, binary: binary, archives: archives, root: t.TempDir()}
	info := mix.mustRun(t, mix.root, "hex.info")
	lines := strings.Split(string(info), "\n")
	for _, supported := range []string{"Hex:    2.5.1", "Elixir: 1.19.5", "OTP:    28.4"} {
		if !slices.Contains(lines, supported) {
			t.Fatalf("unexpected client baseline:\n%s", info)
		}
	}
	t.Logf("client baseline:\n%s", info)
	return mix
}

func writeHexMixFile(t *testing.T, path string, content []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (m hexMixFixture) run(dir string, args ...string) ([]byte, error) {
	// Use installed archives with fresh writable homes, without inheriting
	// operator configuration or credentials. Public Hex requests go to loopback.
	cmd := exec.CommandContext(m.ctx, m.binary, args...)
	cmd.Dir = dir
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + m.root,
		"MIX_HOME=" + filepath.Join(m.root, "mix-home"),
		"MIX_ARCHIVES=" + m.archives,
		"HEX_HOME=" + filepath.Join(dir, "hex-home"),
		"HEX_HTTP_TIMEOUT=4",
		"HEX_HTTP_CONCURRENCY=2",
		"HEX_API_URL=http://127.0.0.1:1",
		"HEX_MIRROR=http://127.0.0.1:1",
		"HEX_TRUSTED_MIRROR_URL=http://127.0.0.1:1",
		"HEX_UNSAFE_REGISTRY=false",
		"HEX_NO_VERIFY_REPO_ORIGIN=false",
		"ERL_FLAGS=+S 2:2 +SDcpu 1:1 +SDio 1 +A 2",
		"ELIXIR_ERL_OPTIONS=+fnu",
	}
	ca := filepath.Join(dir, "ca.pem")
	if _, err := os.Stat(ca); err == nil {
		cmd.Env = append(cmd.Env, "HEX_CACERTS_PATH="+ca)
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	return cmd.CombinedOutput()
}

func (m hexMixFixture) mustRun(t *testing.T, dir, task string, args ...string) []byte {
	t.Helper()
	output, err := m.run(dir, append([]string{task}, args...)...)
	if err != nil {
		t.Fatalf("mix %s: %v\n%s", task, err, output)
	}
	return output
}

func (m hexMixFixture) publish(t *testing.T, f *hexHTTPFixture, key hexConsumerKey) {
	t.Helper()
	for _, item := range []struct{ name, module, value, deps string }{
		{"registry_fixture_leaf", "RegistryFixtureLeaf", `"private-leaf-value"`, ""},
		{"registry_fixture_parent", "RegistryFixtureParent", "RegistryFixtureLeaf.value()", `{:registry_fixture_leaf, "~> 0.1.0", repo: "reg-fixture"}`},
	} {
		dir := filepath.Join(m.root, item.name)
		writeHexMixFile(t, filepath.Join(dir, "mix.exs"), []byte(fmt.Sprintf(`defmodule %s.MixProject do
  use Mix.Project
  def project do
    [app: :%s, version: "0.1.0", elixir: ">= 1.14.0", deps: [%s],
     description: "Synthetic package fixture", package: [files: ["lib", "mix.exs"], licenses: ["MIT"], links: %%{}]]
  end
end
`, item.module, item.name, item.deps)))
		writeHexMixFile(t, filepath.Join(dir, "lib", item.name+".ex"), []byte(fmt.Sprintf("defmodule %s do\n  def value, do: %s\nend\n", item.module, item.value)))
		path := filepath.Join(dir, "fixture.tar")
		m.mustRun(t, dir, "hex.build", "--output", path)
		archive, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		receipt := f.submit(t, archive)
		if receipt.Status != "pending" {
			t.Fatalf("new release status: %q", receipt.Status)
		}
		decision := f.api() + "/reviews/" + receipt.ID
		f.request(t, "GET", key.URL+"/packages/"+item.name, nil, sessions.Credentials{}, f.read, 404)
		f.request(t, "POST", decision+"/approve", nil, f.publisher, "", 403)
		if got := f.request(t, "GET", decision+"/archive", nil, f.owner, "", 200); !bytes.Equal(got, archive) {
			t.Fatal("review archive does not match submission")
		}
		f.request(t, "POST", decision+"/approve", nil, f.owner, "", 204)
	}
}

func (m hexMixFixture) configure(t *testing.T, f *hexHTTPFixture, name string, key hexConsumerKey) string {
	t.Helper()
	dir := filepath.Join(m.root, name)
	writeHexMixFile(t, filepath.Join(dir, "mix.exs"), []byte(`defmodule HexFixtureClient.MixProject do
  use Mix.Project
  def project do
    [app: :hex_fixture_client, version: "0.1.0", deps: [{:registry_fixture_parent, "~> 0.1.0", repo: "reg-fixture"}]]
  end
end
`))
	pemPath := filepath.Join(dir, "registry.pem")
	writeHexMixFile(t, pemPath, []byte(key.PublicKey))
	writeHexMixFile(t, filepath.Join(dir, "ca.pem"), f.caPEM)
	m.mustRun(t, dir, "hex.repo", "add", "reg-fixture", key.URL, "--public-key", pemPath, "--auth-key", f.read)
	return dir
}

func (m hexMixFixture) consume(t *testing.T, f *hexHTTPFixture, name string, key hexConsumerKey) {
	t.Helper()
	client := m.configure(t, f, name, key)
	m.mustRun(t, client, "deps.get")
	if output := m.mustRun(t, client, "run", "-e", "IO.puts(RegistryFixtureParent.value())"); !bytes.Contains(output, []byte("private-leaf-value")) {
		t.Fatalf("private transitive package did not run:\n%s", output)
	}
}
