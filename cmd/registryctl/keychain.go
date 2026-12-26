package main

import (
	"errors"
	"strings"

	"github.com/zalando/go-keyring"
)

const (
	keychainService = "private-registry-cargo"
	readSlot        = "read"
	writeSlot       = "write"
)

var (
	errNoKeychainToken = errors.New("no token is stored for this registry")
	// Backend errors are not repeated: they may name accounts or paths.
	errKeychainUnavailable = errors.New("the operating system's credential store is locked or unavailable")
)

// keychainAccount keeps the index readable so an operator can find and remove
// the entry with the system's own tools.
func keychainAccount(index, slot string) string {
	return slot + " " + index
}

func readKeychainToken(index, slot string) (string, error) {
	token, err := keyring.Get(keychainService, keychainAccount(index, slot))
	if errors.Is(err, keyring.ErrNotFound) {
		return "", errNoKeychainToken
	}
	if err != nil || !validTokenText(token) {
		return "", errKeychainUnavailable
	}
	return token, nil
}

// storeKeychainToken files the token under the slot its prefix names, so a
// write token can never be handed out for reads or the reverse.
func storeKeychainToken(index, token string) error {
	slot := ""
	switch {
	case !validTokenText(token) || len(token) > 4096:
	case strings.HasPrefix(token, "prp_"):
		slot = readSlot
	case strings.HasPrefix(token, "prcw_"):
		slot = writeSlot
	}
	if slot == "" {
		return errors.New("provide a personal read token (prp_) or a Cargo write token (prcw_) on cargo login's standard input")
	}
	if err := keyring.Set(keychainService, keychainAccount(index, slot), token); err != nil {
		return errKeychainUnavailable
	}
	return nil
}

func deleteKeychainTokens(index string) error {
	for _, slot := range []string{readSlot, writeSlot} {
		err := keyring.Delete(keychainService, keychainAccount(index, slot))
		if err != nil && !errors.Is(err, keyring.ErrNotFound) {
			return errKeychainUnavailable
		}
	}
	return nil
}
