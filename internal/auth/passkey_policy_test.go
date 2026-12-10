//go:build linux

package auth

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func insertSyntheticPasskey(t *testing.T, fixture *sqliteFixture, userID, credentialID string) {
	t.Helper()
	if _, err := fixture.db.ExecContext(context.Background(), `INSERT INTO registry_webauthn_credentials
		(credential_id, user_id, name, credential, sign_count, created_at_ms)
		VALUES (?, ?, 'synthetic', ?, 0, ?)`,
		credentialID, userID, []byte(`{}`), time.Now().UTC().UnixMilli()); err != nil {
		t.Fatal(err)
	}
}

// A passkey-only account must not receive a session from a federated primary
// factor either: issuePrimarySession is the shared point used by Muira login.
func TestPrimarySessionRefusesPasskeyOnlyAccount(t *testing.T) {
	fixture := newSQLiteFixture(t)
	ctx := context.Background()
	userID := fixture.addAccount(t, "passkey.only", "active", false, "")
	insertSyntheticPasskey(t, fixture, userID, "synthetic-credential-0001")

	if _, err := fixture.service.issuePrimarySession(ctx, userID, false, nil, nil); !errors.Is(err, ErrPasskeyRequired) {
		t.Fatalf("passkey-only primary session = %v; want ErrPasskeyRequired", err)
	}
	var count int
	if err := fixture.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM registry_auth_sessions WHERE user_id = ?`, userID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("passkey-only login persisted %d session(s)", count)
	}
}

// A login that read the account before the first passkey was registered must
// not issue a standard session after the passkey exists.
func TestPasswordLoginDoesNotIssueSessionAfterConcurrentPasskeyRegistration(t *testing.T) {
	fixture := newSQLiteFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	userID := fixture.addAccount(t, "passkey.race", "active", false, "")

	verified := make(chan struct{})
	release := make(chan struct{})
	released := false
	defer func() {
		if !released {
			close(release)
		}
	}()
	originalVerify := fixture.service.verify
	var once sync.Once
	fixture.service.verify = func(hash string, value []byte) bool {
		matches := originalVerify(hash, value)
		once.Do(func() { close(verified) })
		<-release
		return matches
	}

	type loginOutcome struct {
		result Result
		err    error
	}
	outcome := make(chan loginOutcome, 1)
	go func() {
		result, err := fixture.service.Login(ctx, "passkey.race", fixture.password, "192.0.2.70")
		outcome <- loginOutcome{result: result, err: err}
	}()

	select {
	case <-verified:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	insertSyntheticPasskey(t, fixture, userID, "synthetic-credential-0002")
	close(release)
	released = true

	select {
	case login := <-outcome:
		if !errors.Is(login.err, ErrRejected) {
			t.Fatalf("login completed during passkey registration: stage=%q err=%v", login.result.Stage, login.err)
		}
		if login.result.Credentials.BearerToken != "" || login.result.Credentials.Session.ID != "" {
			t.Fatal("login issued a session for credentials changed by passkey registration")
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}

	var count int
	if err := fixture.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM registry_auth_sessions WHERE user_id = ?`, userID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("passkey race persisted %d session(s)", count)
	}
}
