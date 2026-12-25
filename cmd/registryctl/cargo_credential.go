package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"runtime"
	"strings"
)

// runCargoCredential implements Cargo's credential-provider protocol (v1).
// The registry issues separate read and write tokens, so the provider answers
// `read` with the read token and `publish`/`yank`/`unyank` with the write
// token. Tokens are read on every request, from files or, with -keychain, from
// the operating system's credential store, and Cargo is told never to cache
// them. `cargo login` and `cargo logout` only manage the local -keychain
// entries: tokens are issued and revoked through the registry API.
//
// Cargo starts the provider as `registryctl --cargo-plugin` and sends the
// arguments configured in credential-alias inside every request, so one
// installed binary serves any number of registries:
//
//	[credential-alias]
//	private-registry = ["registryctl", "-index", "sparse+https://HOST/cargo/WORKSPACE/REPOSITORY/index/", "-read-token-file", "/path/read", "-write-token-file", "/path/write"]
//	[registries.private]
//	index = "sparse+https://HOST/cargo/WORKSPACE/REPOSITORY/index/"
//	credential-provider = "private-registry"
//
// With -keychain in place of both token files, `cargo login` stores each token
// and the token's own prefix decides whether it is the read or the write one.
func runCargoCredential(in io.Reader, out io.Writer) error {
	if in == nil || out == nil {
		return errors.New("credential provider streams are required")
	}
	encoder := json.NewEncoder(out)
	if err := encoder.Encode(map[string][]int{"v": {1}}); err != nil {
		return errors.New("credential provider handshake could not be written")
	}
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for scanner.Scan() {
		response := cargoCredentialResponse(scanner.Bytes())
		if err := encoder.Encode(response); err != nil {
			return errors.New("credential provider response could not be written")
		}
	}
	if scanner.Err() != nil {
		return errors.New("credential provider request could not be read")
	}
	return nil
}

func cargoCredentialResponse(line []byte) map[string]any {
	refuse := func(kind, message string) map[string]any {
		failure := map[string]any{"kind": kind}
		if message != "" {
			failure["message"] = message
		}
		return map[string]any{"Err": failure}
	}
	var request struct {
		Version   int      `json:"v"`
		Kind      string   `json:"kind"`
		Operation string   `json:"operation"`
		Token     string   `json:"token"`
		Args      []string `json:"args"`
		Registry  struct {
			IndexURL string `json:"index-url"`
		} `json:"registry"`
	}
	if err := json.Unmarshal(line, &request); err != nil || request.Version != 1 {
		return refuse("other", "unsupported credential provider request")
	}
	flags := flag.NewFlagSet("cargo-credential", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	index := flags.String("index", "", "exact registry index URL these token files belong to")
	readFile := flags.String("read-token-file", "", "file holding the personal read token")
	writeFile := flags.String("write-token-file", "", "file holding the Cargo write token")
	keychain := flags.Bool("keychain", false, "keep the tokens in the operating system's credential store")
	err := flags.Parse(request.Args)
	files := *readFile != "" || *writeFile != ""
	if err != nil || flags.NArg() != 0 || *index == "" || files == *keychain {
		return refuse("other", "credential-alias must pass -index and either -keychain or -read-token-file and/or -write-token-file")
	}
	// A token is only ever released for the index it was configured for:
	// reusing the alias for another registry yields nothing.
	if request.Registry.IndexURL != *index {
		return refuse("url-not-supported", "")
	}
	if *keychain && request.Kind == "login" {
		if err := storeKeychainToken(*index, request.Token); err != nil {
			return refuse("other", err.Error())
		}
		return map[string]any{"Ok": map[string]string{"kind": "login"}}
	}
	if *keychain && request.Kind == "logout" {
		if err := deleteKeychainTokens(*index); err != nil {
			return refuse("other", err.Error())
		}
		return map[string]any{"Ok": map[string]string{"kind": "logout"}}
	}
	path, slot := "", ""
	if request.Kind == "get" {
		switch request.Operation {
		case "read":
			path, slot = *readFile, readSlot
		case "publish", "yank", "unyank":
			path, slot = *writeFile, writeSlot
		}
	}
	if slot == "" || (path == "" && !*keychain) {
		return refuse("operation-not-supported", "")
	}
	var token string
	if *keychain {
		token, err = readKeychainToken(*index, slot)
		// Only a confirmed absence may let Cargo try another provider.
		if err != nil && !errors.Is(err, errNoKeychainToken) {
			return refuse("other", err.Error())
		}
	} else {
		token, err = readTokenFile(path)
	}
	if err != nil {
		return refuse("not-found", "")
	}
	return map[string]any{"Ok": map[string]any{"kind": "get", "token": token, "cache": "never", "operation_independent": false}}
}

// readTokenFile returns a single-line token. On Unix-like systems the file
// must not be accessible to group or others.
func readTokenFile(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 4096 {
		return "", errors.New("token file is unavailable")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return "", errors.New("token file must not be accessible to group or others")
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		return "", errors.New("token file is unavailable")
	}
	token := strings.TrimSuffix(strings.TrimSuffix(string(contents), "\n"), "\r")
	if !validTokenText(token) {
		return "", errors.New("token file is malformed")
	}
	return token, nil
}

func validTokenText(token string) bool {
	return token != "" && !strings.ContainsAny(token, " \t\r\n\x00")
}
