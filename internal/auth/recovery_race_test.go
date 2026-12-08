//go:build linux

package auth

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"private-registry/internal/sessions"
)

// TestPasswordLoginDoesNotIssueSessionAfterConcurrentRecovery pauses a login
// after the password was verified and completes an account recovery before the
// login is allowed to create its session. The old password must not survive the
// reset as a freshly issued session.
func TestPasswordLoginDoesNotIssueSessionAfterConcurrentRecovery(t *testing.T) {
	fixture := newSQLiteFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	adminID := fixture.addAccount(t, "recovery.admin", "active", true, "")
	userID := fixture.addAccount(t, "race.user", "active", false, "")
	issued, err := fixture.service.IssueRecovery(ctx, adminID, userID, false)
	if err != nil {
		t.Fatal(err)
	}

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
		result, err := fixture.service.Login(ctx, "race.user", fixture.password, "192.0.2.60")
		outcome <- loginOutcome{result: result, err: err}
	}()

	select {
	case <-verified:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err := fixture.service.CompleteRecovery(ctx, issued.Token, []byte("another-synthetic-password-1")); err != nil {
		t.Fatal(err)
	}
	close(release)
	released = true

	select {
	case login := <-outcome:
		if !errors.Is(login.err, ErrRejected) {
			t.Fatalf("login completed during recovery: stage=%q err=%v", login.result.Stage, login.err)
		}
		if login.result.Credentials.BearerToken != "" || login.result.Credentials.Session.ID != "" {
			t.Fatal("login issued a session for credentials replaced by recovery")
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}

	var count int
	if err := fixture.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM registry_auth_sessions WHERE user_id = ?`, userID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("recovery race persisted %d session(s)", count)
	}
	// The fresh password remains usable; the race only refuses the stale attempt.
	if result, err := fixture.service.Login(ctx, "race.user", []byte("another-synthetic-password-1"), "192.0.2.61"); err != nil || result.Stage != StageAuthenticated {
		t.Fatalf("recovered password login: stage=%q err=%v", result.Stage, err)
	} else if result.Credentials.Session.Level != sessions.LevelStandard {
		t.Fatalf("recovered password login level=%q", result.Credentials.Session.Level)
	}
}
