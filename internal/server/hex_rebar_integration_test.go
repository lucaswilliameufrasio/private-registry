//go:build linux && integration

package server

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestHexRebar3CompilesFromAuthenticatedSignedRegistry(t *testing.T) {
	rebar, err := exec.LookPath("rebar3")
	if err != nil {
		// Mix's pinned local installation can supply the client even when the
		// executable isn't on PATH.
		mix, err := exec.LookPath("mix")
		if err != nil {
			t.Skip("requires local Rebar3")
		}
		mix, err = filepath.EvalSymlinks(mix)
		if err != nil {
			t.Fatal(err)
		}
		rebar = filepath.Join(filepath.Dir(filepath.Dir(mix)), ".mix", "elixir", "1-19-otp-28", "rebar3")
		if _, err := os.Stat(rebar); err != nil {
			t.Skip("requires local Rebar3")
		}
	}
	f := newHexHTTPFixture(t, nil)
	key := f.addKey(t)
	for _, item := range []struct{ name, value, requirements, apps, deps string }{
		{"registry_erl_leaf", `<<"private-erlang-value">>`, "", "", ""},
		{"registry_erl_parent", "registry_erl_leaf:value()",
			`[{<<"name">>,<<"registry_erl_leaf">>},{<<"app">>,<<"registry_erl_leaf">>},{<<"optional">>,false},{<<"repository">>,<<"reg-fixture">>},{<<"requirement">>,<<"1.0.0">>}]`,
			", registry_erl_leaf", `{registry_erl_leaf, "1.0.0"}`},
	} {
		metadata := fmt.Sprintf(`{<<"name">>,<<%q>>}.
{<<"app">>,<<%q>>}.
{<<"version">>,<<"1.0.0">>}.
{<<"requirements">>,[%s]}.
{<<"build_tools">>,[<<"rebar3">>]}.
`, item.name, item.name, item.requirements)
		archive := hexFixtureArchive(t, metadata, map[string]string{
			"src/" + item.name + ".app.src": fmt.Sprintf(`{application, %s, [{vsn, "1.0.0"}, {applications, [kernel, stdlib%s]}]}.`, item.name, item.apps),
			"src/" + item.name + ".erl":     fmt.Sprintf("-module(%s).\n-export([value/0]).\nvalue() -> %s.\n", item.name, item.value),
			"rebar.config":                  fmt.Sprintf("{deps, [%s]}.\n", item.deps),
		})
		receipt := f.submit(t, archive)
		f.request(t, "POST", f.api()+"/reviews/"+receipt.ID+"/approve", nil, f.owner, "", 204)
	}
	root := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("ca.pem", string(f.caPEM))
	write(".config/rebar3/rebar.config", fmt.Sprintf("{ssl_cacerts_path, %q}.\n", filepath.Join(root, "ca.pem")))
	write(".config/rebar3/hex.config", fmt.Sprintf(`#{<<"reg-fixture">> => #{repo_key => <<%q>>}}.`+"\n", f.read))
	write("rebar.config", fmt.Sprintf(`{hex, [{repos, replace, [#{name => <<"reg-fixture">>, repo_url => <<%q>>,
  repo_public_key => <<%q>>, repo_verify => true, repo_verify_origin => true}]}]}.
{deps, [{registry_erl_parent, "1.0.0"}]}.
`, key.URL, key.PublicKey))
	write("src/rebar_fixture.app.src", `{application, rebar_fixture, [{vsn, "1.0.0"}, {applications, [kernel, stdlib, registry_erl_parent]}]}.`)
	env := []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + root,
		"REBAR_GLOBAL_CONFIG_DIR=" + root,
		"ERL_FLAGS=+S 2:2 +SDcpu 1:1 +SDio 1 +A 2",
		"DEBUG=1",
	}
	run := func(binary string, args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(f.ctx, binary, args...)
		cmd.Dir, cmd.Env = root, env
		out, err := cmd.CombinedOutput()
		if err != nil {
			// The fixture token can appear in client diagnostics.
			t.Fatalf("%s %s: %v\n%s", filepath.Base(binary), args[0], err, strings.ReplaceAll(string(out), f.read, "[fixture-token]"))
		}
		return out
	}
	t.Logf("%s", run(rebar, "version"))
	run(rebar, "compile")
	out := run("erl", "-noshell", "-pa", "_build/default/lib/registry_erl_parent/ebin", "_build/default/lib/registry_erl_leaf/ebin",
		"-eval", "io:format(\"~s\", [registry_erl_parent:value()]), halt().")
	if !bytes.Contains(out, []byte("private-erlang-value")) {
		t.Fatalf("Rebar3 did not compile the private transitive dependency: %s", out)
	}
}
