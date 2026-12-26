package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/zalando/go-keyring"
)

func TestCargoCredentialKeychain(t *testing.T) {
	const index = "sparse+https://registry.example/cargo/w/r/index/"
	const other = "sparse+https://registry.example/cargo/w/other/index/"
	ask := func(index, kind, operation, token string, extra ...string) string {
		t.Helper()
		encoded, err := json.Marshal(map[string]any{"v": 1, "kind": kind, "operation": operation, "token": token,
			"registry": map[string]string{"index-url": index}, "args": append([]string{"-index", index, "-keychain"}, extra...)})
		if err != nil {
			t.Fatal(err)
		}
		var output bytes.Buffer
		if err := runCargoCredential(bytes.NewReader(append(encoded, '\n')), &output); err != nil {
			t.Fatal(err)
		}
		return strings.Split(output.String(), "\n")[1]
	}
	expect := func(label, response string, parts ...string) {
		t.Helper()
		for _, part := range parts {
			if !strings.Contains(response, part) {
				t.Errorf("%s = %s, want %s", label, response, part)
			}
		}
	}

	keyring.MockInit()
	expect("read before login", ask(index, "get", "read", ""), `"not-found"`)
	expect("read login", ask(index, "login", "", "prp_synthetic"), `"Ok"`, `"login"`)
	expect("write before its login", ask(index, "get", "publish", ""), `"not-found"`)
	expect("write login", ask(index, "login", "", "prcw_synthetic"), `"Ok"`)
	expect("read", ask(index, "get", "read", ""), `"token":"prp_synthetic"`, `"cache":"never"`, `"operation_independent":false`)
	for _, operation := range []string{"publish", "yank", "unyank"} {
		expect(operation, ask(index, "get", operation, ""), `"token":"prcw_synthetic"`)
	}
	expect("unknown operation", ask(index, "get", "owners", ""), `"operation-not-supported"`)
	expect("another index", ask(other, "get", "read", ""), `"not-found"`)
	for _, token := range []string{"", "ghp_unrelated", "prp_two\nlines"} {
		response := ask(index, "login", "", token)
		expect("refused login", response, `"other"`)
		if strings.Contains(response, "unrelated") || strings.Contains(response, "lines") {
			t.Errorf("refusal repeats the token: %s", response)
		}
	}
	expect("both sources", ask(index, "get", "read", "", "-read-token-file", "/unused"), `"other"`)

	expect("login elsewhere", ask(other, "login", "", "prp_other"), `"Ok"`)
	expect("logout", ask(index, "logout", "", ""), `"Ok"`, `"logout"`)
	expect("read after logout", ask(index, "get", "read", ""), `"not-found"`)
	expect("write after logout", ask(index, "get", "publish", ""), `"not-found"`)
	expect("logout is per index", ask(other, "get", "read", ""), `"token":"prp_other"`)
	expect("repeated logout", ask(index, "logout", "", ""), `"Ok"`)

	// A locked or missing store is an error, never "not found": Cargo would
	// otherwise move on to the next configured provider.
	keyring.MockInitWithError(errors.New("synthetic backend detail"))
	for _, response := range []string{ask(index, "get", "read", ""), ask(index, "login", "", "prp_synthetic"), ask(index, "logout", "", "")} {
		expect("unavailable store", response, `"other"`, "locked or unavailable")
		if strings.Contains(response, "synthetic") {
			t.Errorf("response exposes backend detail or token: %s", response)
		}
	}
}
