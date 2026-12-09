package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/google/uuid"
	"private-registry/internal/authattempts"
	"private-registry/internal/config"
	"private-registry/internal/loginname"
	"private-registry/internal/mfa"
	"private-registry/internal/password"
	"private-registry/internal/secrets"
	"private-registry/internal/sessions"

	"github.com/go-webauthn/webauthn/webauthn"
)

const (
	maxLoginNameBytes           = 256
	maxConcurrentPasswordChecks = 2
)

type Stage string

const (
	StageAuthenticated Stage = "authenticated"
	StageMFAChallenge  Stage = "mfa_challenge"
	StageMFAEnrollment Stage = "mfa_enrollment"
)

var (
	ErrUnavailable           = errors.New("authentication is temporarily unavailable")
	ErrBusy                  = errors.New("authentication capacity is temporarily full")
	ErrRejected              = errors.New("credentials or authentication code were rejected")
	ErrRateLimited           = authattempts.ErrRateLimited
	ErrInvalidClientAddress  = authattempts.ErrInvalidSource
	ErrEnrollmentUnavailable = errors.New("MFA enrollment is not available")
	ErrPasskeyRequired       = errors.New("use sua passkey para entrar")
)

type Result struct {
	Stage       Stage
	Credentials sessions.Credentials
}

type EnrollmentCompletion struct {
	Credentials   sessions.Credentials
	RecoveryCodes []string
}

type EnrollmentStart struct {
	Credentials sessions.Credentials
	Enrollment  mfa.Enrollment
}

type accountRecord struct {
	userID            string
	status            string
	passwordHash      string
	passwordChangedAt string
	requiresMFA       bool
	hasTOTP           bool
	hasPasskey        bool
}

// credentialSnapshot records the primary-factor state observed when a sign-in
// attempt started. A session is only issued while the same credential and
// factor state is still current, so a concurrent recovery that changes the
// password, removes the second factor or registers the first passkey wins over
// the in-flight attempt.
type credentialSnapshot struct {
	passwordChangedAt string
	hasFactor         bool
	hasPasskey        bool
}

type Service struct {
	db       *sql.DB
	driver   config.DatabaseDriver
	mfa      *mfa.Service
	sessions *sessions.Store
	attempts *authattempts.Limiter
	verify   func(string, []byte) bool
	key      *secrets.MasterKey
	muira    *muiraLogin
	passkeys *webauthn.WebAuthn
	mail     *mailer
}

var passwordHashAdmission = make(chan struct{}, maxConcurrentPasswordChecks)

func New(db *sql.DB, driver config.DatabaseDriver, key *secrets.MasterKey) (*Service, error) {
	if db == nil || key == nil || (driver != config.SQLite && driver != config.Postgres) {
		return nil, ErrUnavailable
	}
	mfaService, err := mfa.New(db, driver, key)
	if err != nil {
		return nil, ErrUnavailable
	}
	sessionStore, err := sessions.New(db, driver)
	if err != nil {
		return nil, ErrUnavailable
	}
	attemptLimiter, err := authattempts.New(db, driver)
	if err != nil {
		return nil, ErrUnavailable
	}
	return &Service{
		db:       db,
		driver:   driver,
		mfa:      mfaService,
		sessions: sessionStore,
		attempts: attemptLimiter,
		verify:   password.Verify,
		key:      key,
	}, nil
}

// BeginPersonalToken and CompletePersonalToken use a separate source bucket;
// callers must complete only after the bearer and current authority validate.
func (s *Service) BeginPersonalToken(ctx context.Context, source string) (time.Duration, error) {
	if s == nil || s.attempts == nil {
		return 0, ErrUnavailable
	}
	return s.attempts.BeginPersonalToken(ctx, source)
}

func (s *Service) CompletePersonalToken(ctx context.Context, source string) error {
	if s == nil || s.attempts == nil {
		return ErrUnavailable
	}
	return s.attempts.CompletePersonalToken(ctx, source)
}

// BeginInvitation and CompleteInvitation use a source bucket that invitation
// redemption does not share with personal tokens.
func (s *Service) BeginInvitation(ctx context.Context, source string) (time.Duration, error) {
	if s == nil || s.attempts == nil {
		return 0, ErrUnavailable
	}
	return s.attempts.BeginInvitation(ctx, source)
}

func (s *Service) CompleteInvitation(ctx context.Context, source string) error {
	if s == nil || s.attempts == nil {
		return ErrUnavailable
	}
	return s.attempts.CompleteInvitation(ctx, source)
}

// Login verifies a local username/password pair and returns the next restricted
// authentication stage. The source address must come from the accepted network
// peer; a future HTTP adapter may use forwarded headers only from configured
// trusted proxies. This method does not create or expose an HTTP route.
func (s *Service) Login(ctx context.Context, loginName string, passwordValue []byte, sourceAddress string) (Result, error) {
	if err := s.validate(ctx); err != nil {
		return Result{}, err
	}
	identity, validLoginName := normalizedLogin(loginName)
	if _, err := s.attempts.BeginPassword(ctx, identity, sourceAddress); err != nil {
		if errors.Is(err, authattempts.ErrRateLimited) {
			return Result{}, ErrRateLimited
		}
		if errors.Is(err, authattempts.ErrInvalidSource) {
			return Result{}, ErrInvalidClientAddress
		}
		return Result{}, ErrUnavailable
	}
	if len(passwordValue) > password.MaxPasswordBytes {
		return Result{}, ErrRejected
	}
	select {
	case passwordHashAdmission <- struct{}{}:
		defer func() {
			<-passwordHashAdmission
		}()
	default:
		return Result{}, ErrBusy
	}

	var account accountRecord
	found := false
	if validLoginName {
		var err error
		account, found, err = s.findLocalAccount(ctx, identity)
		if err != nil {
			return Result{}, ErrUnavailable
		}
	}
	encodedHash := ""
	if found {
		encodedHash = account.passwordHash
	}
	passwordMatches := s.verify(encodedHash, passwordValue)
	if !found || !validLoginName || !passwordMatches || account.status != "active" {
		return Result{}, ErrRejected
	}
	if err := s.attempts.CompletePassword(ctx, identity); err != nil {
		return Result{}, ErrUnavailable
	}
	// An account that holds a passkey and no TOTP is passkey-only: the
	// password proved nothing that the passkey flow does not prove better,
	// and a password-only session must not exist or enroll a TOTP factor.
	if account.hasPasskey && !account.hasTOTP {
		return Result{}, ErrPasskeyRequired
	}

	return s.issuePrimarySession(ctx, account.userID, account.requiresMFA, &account.passwordChangedAt, &account.hasPasskey)
}

// issuePrimarySession applies the local MFA policy after a primary factor
// (local password or a verified external identity) succeeded. An external
// provider never satisfies or bypasses the local second factor. For a local
// password, the prior values are those read with the verified hash; external
// identities pass nil and the current values are captured now.
//
// A passkey-only account never receives a session from a primary factor that
// did not use the passkey, including the federated Muira sign-in: the caller
// must complete the discoverable passkey ceremony instead.
func (s *Service) issuePrimarySession(ctx context.Context, userID string, requiresMFA bool, priorPasswordChangedAt *string, priorHasPasskey *bool) (Result, error) {
	hasFactor, err := s.mfa.HasActiveFactor(ctx, userID)
	if err != nil {
		return Result{}, ErrUnavailable
	}
	hasPasskey := false
	if priorHasPasskey != nil {
		hasPasskey = *priorHasPasskey
	} else if hasPasskey, err = s.hasPasskey(ctx, userID); err != nil {
		return Result{}, ErrUnavailable
	}
	if hasPasskey && !hasFactor {
		return Result{}, ErrPasskeyRequired
	}
	passwordChangedAt, err := s.expectedPasswordChangedAt(ctx, userID, priorPasswordChangedAt)
	if err != nil {
		return Result{}, ErrUnavailable
	}
	guard := s.credentialUnchangedGuard(userID, credentialSnapshot{passwordChangedAt: passwordChangedAt, hasFactor: hasFactor, hasPasskey: hasPasskey})
	if requiresMFA || hasFactor {
		level := sessions.LevelMFAChallenge
		stage := StageMFAChallenge
		if !hasFactor {
			level = sessions.LevelEnrollmentOnly
			stage = StageMFAEnrollment
		}
		credentials, err := s.sessions.CreateGuarded(ctx, userID, level, guard)
		if err != nil {
			return Result{}, sessionResultError(err)
		}
		return Result{Stage: stage, Credentials: credentials}, nil
	}
	credentials, err := s.sessions.CreateGuarded(ctx, userID, sessions.LevelStandard, guard)
	if err != nil {
		return Result{}, sessionResultError(err)
	}
	return Result{Stage: StageAuthenticated, Credentials: credentials}, nil
}

// sessionResultError keeps a refused credential change generic at the caller
// boundary and maps every other session failure to temporary unavailability.
func sessionResultError(err error) error {
	if errors.Is(err, ErrRejected) {
		return ErrRejected
	}
	return ErrUnavailable
}

func (s *Service) expectedPasswordChangedAt(ctx context.Context, userID string, prior *string) (string, error) {
	if prior != nil {
		return *prior, nil
	}
	var changedAt sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT password_changed_at FROM registry_local_credentials WHERE user_id = `+bind(s.driver, 1), userID).Scan(&changedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return changedAt.String, nil
}

// credentialUnchangedGuard runs inside the session transaction after the
// account row is locked. Any change committed before that lock is visible and
// refuses the session; a later change is applied by recovery to the account
// and revokes this session in the same transaction.
func (s *Service) credentialUnchangedGuard(userID string, expected credentialSnapshot) func(context.Context, *sql.Tx) error {
	return func(ctx context.Context, tx *sql.Tx) error {
		query := `SELECT COALESCE((SELECT password_changed_at FROM registry_local_credentials WHERE user_id = ` + bind(s.driver, 1) + `), ''), EXISTS (
			SELECT 1 FROM registry_totp_credentials WHERE user_id = ` + bind(s.driver, 2) + ` AND status = 'active'
		), EXISTS (
			SELECT 1 FROM registry_webauthn_credentials WHERE user_id = ` + bind(s.driver, 3) + `
		)`
		var passwordChangedAt string
		var hasFactor, hasPasskey bool
		if err := tx.QueryRowContext(ctx, query, userID, userID, userID).Scan(&passwordChangedAt, &hasFactor, &hasPasskey); err != nil {
			return ErrUnavailable
		}
		if passwordChangedAt != expected.passwordChangedAt || hasFactor != expected.hasFactor || hasPasskey != expected.hasPasskey {
			return ErrRejected
		}
		return nil
	}
}

func (s *Service) BeginMFAEnrollment(ctx context.Context, bearerToken string) (mfa.Enrollment, error) {
	session, err := s.validateRestrictedSession(ctx, bearerToken, sessions.LevelEnrollmentOnly)
	if err != nil {
		return mfa.Enrollment{}, err
	}
	enrollment, err := s.mfa.BeginEnrollment(ctx, session.UserID)
	if err != nil {
		if errors.Is(err, mfa.ErrEnrollmentExpired) {
			return mfa.Enrollment{}, ErrEnrollmentUnavailable
		}
		return mfa.Enrollment{}, ErrUnavailable
	}
	return enrollment, nil
}

// BeginVoluntaryMFAEnrollment replaces a standard session with an enrollment-
// only session before creating a pending TOTP factor. The old bearer is revoked
// and the caller must install the returned session credentials.
func (s *Service) BeginVoluntaryMFAEnrollment(ctx context.Context, bearerToken string) (EnrollmentStart, error) {
	if err := s.validate(ctx); err != nil {
		return EnrollmentStart{}, err
	}
	session, err := s.sessions.Validate(ctx, bearerToken)
	if err != nil {
		if errors.Is(err, sessions.ErrSessionUnavailable) {
			return EnrollmentStart{}, ErrRejected
		}
		return EnrollmentStart{}, ErrUnavailable
	}
	if session.Level != sessions.LevelStandard {
		return EnrollmentStart{}, ErrRejected
	}
	enrollment, err := s.mfa.BeginEnrollment(ctx, session.UserID)
	if err != nil {
		if errors.Is(err, mfa.ErrFactorEnrolled) {
			return EnrollmentStart{}, ErrRejected
		}
		if errors.Is(err, mfa.ErrEnrollmentExpired) {
			return EnrollmentStart{}, ErrEnrollmentUnavailable
		}
		return EnrollmentStart{}, ErrUnavailable
	}
	credentials, err := s.sessions.RestrictForMFAEnrollment(ctx, bearerToken)
	if err != nil {
		if errors.Is(err, sessions.ErrSessionUnavailable) || errors.Is(err, sessions.ErrInvalidTransition) {
			return EnrollmentStart{}, ErrRejected
		}
		return EnrollmentStart{}, ErrUnavailable
	}
	return EnrollmentStart{Credentials: credentials, Enrollment: enrollment}, nil
}

func (s *Service) CompleteMFAEnrollment(
	ctx context.Context,
	bearerToken string,
	code string,
	sourceAddress string,
) (EnrollmentCompletion, error) {
	session, err := s.validateRestrictedSession(ctx, bearerToken, sessions.LevelEnrollmentOnly)
	if err != nil {
		return EnrollmentCompletion{}, err
	}
	if _, err := s.attempts.BeginMFA(ctx, session.UserID, sourceAddress); err != nil {
		if errors.Is(err, authattempts.ErrRateLimited) {
			return EnrollmentCompletion{}, ErrRateLimited
		}
		if errors.Is(err, authattempts.ErrInvalidSource) {
			return EnrollmentCompletion{}, ErrInvalidClientAddress
		}
		return EnrollmentCompletion{}, ErrUnavailable
	}
	recoveryCodes, err := s.mfa.ConfirmEnrollment(ctx, session.UserID, code)
	if err != nil {
		if errors.Is(err, mfa.ErrInvalidCode) {
			return EnrollmentCompletion{}, ErrRejected
		}
		return EnrollmentCompletion{}, ErrEnrollmentUnavailable
	}
	if err := s.attempts.CompleteMFA(ctx, session.UserID); err != nil {
		return EnrollmentCompletion{}, ErrUnavailable
	}
	// The factor is already active; a notice that cannot be queued must not
	// undo the enrollment.
	now := time.Now().UTC()
	_ = s.withTransaction(ctx, func(tx *sql.Tx) error {
		return s.notifyUser(ctx, tx, "totp:"+session.UserID+":"+strconv.FormatInt(now.UnixMilli(), 10), session.UserID, "aplicativo autenticador (TOTP) cadastrado", now)
	})
	credentials, err := s.sessions.Rotate(ctx, bearerToken, sessions.LevelMFA)
	if err != nil {
		return EnrollmentCompletion{}, ErrUnavailable
	}
	return EnrollmentCompletion{Credentials: credentials, RecoveryCodes: recoveryCodes}, nil
}

func (s *Service) CompleteMFA(ctx context.Context, bearerToken, code, sourceAddress string) (sessions.Credentials, error) {
	session, err := s.validateRestrictedSession(ctx, bearerToken, sessions.LevelMFAChallenge)
	if err != nil {
		return sessions.Credentials{}, err
	}
	if _, err := s.attempts.BeginMFA(ctx, session.UserID, sourceAddress); err != nil {
		if errors.Is(err, authattempts.ErrRateLimited) {
			return sessions.Credentials{}, ErrRateLimited
		}
		if errors.Is(err, authattempts.ErrInvalidSource) {
			return sessions.Credentials{}, ErrInvalidClientAddress
		}
		return sessions.Credentials{}, ErrUnavailable
	}
	verified, err := s.mfa.VerifyTOTP(ctx, session.UserID, code)
	if err != nil {
		return sessions.Credentials{}, ErrUnavailable
	}
	if !verified {
		verified, err = s.mfa.ConsumeRecoveryCode(ctx, session.UserID, code)
		if err != nil {
			return sessions.Credentials{}, ErrUnavailable
		}
	}
	if !verified {
		return sessions.Credentials{}, ErrRejected
	}
	if err := s.attempts.CompleteMFA(ctx, session.UserID); err != nil {
		return sessions.Credentials{}, ErrUnavailable
	}
	credentials, err := s.sessions.Rotate(ctx, bearerToken, sessions.LevelMFA)
	if err != nil {
		return sessions.Credentials{}, ErrUnavailable
	}
	return credentials, nil
}

// ValidateWithCSRF validates a browser session and its synchronizer token. The
// HTTP boundary must additionally validate the configured Origin before writes.
func (s *Service) ValidateWithCSRF(ctx context.Context, bearerToken, csrfToken string) (sessions.Session, error) {
	if err := s.validate(ctx); err != nil {
		return sessions.Session{}, err
	}
	session, err := s.sessions.ValidateWithCSRF(ctx, bearerToken, csrfToken)
	if err != nil {
		return sessions.Session{}, err
	}
	return session, nil
}

// ValidateSession rechecks the local account and persisted session state for
// every authenticated request. The HTTP boundary adds CSRF and Origin checks to
// browser writes.
func (s *Service) ValidateSession(ctx context.Context, bearerToken string) (sessions.Session, error) {
	if err := s.validate(ctx); err != nil {
		return sessions.Session{}, err
	}
	session, err := s.sessions.Validate(ctx, bearerToken)
	if err != nil {
		return sessions.Session{}, err
	}
	return session, nil
}

// Logout revokes the supplied opaque bearer without revealing whether it was
// already absent or revoked.
func (s *Service) Logout(ctx context.Context, bearerToken string) error {
	if err := s.validate(ctx); err != nil {
		return err
	}
	if err := s.sessions.Revoke(ctx, bearerToken); err != nil {
		return ErrUnavailable
	}
	return nil
}

func (s *Service) validateRestrictedSession(ctx context.Context, bearerToken string, requiredLevel sessions.Level) (sessions.Session, error) {
	if err := s.validate(ctx); err != nil {
		return sessions.Session{}, err
	}
	session, err := s.sessions.Validate(ctx, bearerToken)
	if err != nil {
		if errors.Is(err, sessions.ErrSessionUnavailable) {
			return sessions.Session{}, ErrRejected
		}
		return sessions.Session{}, ErrUnavailable
	}
	if session.Level != requiredLevel {
		return sessions.Session{}, ErrRejected
	}
	return session, nil
}

func (s *Service) findLocalAccount(ctx context.Context, normalizedName string) (accountRecord, bool, error) {
	if ctx == nil || len(normalizedName) > 63 {
		return accountRecord{}, false, ErrUnavailable
	}
	query := `SELECT users.user_id, users.status, credentials.password_hash, credentials.password_changed_at,
		(EXISTS (
			SELECT 1 FROM registry_instance_admins AS admins
			WHERE admins.user_id = users.user_id
		) OR EXISTS (
			SELECT 1 FROM registry_workspace_memberships AS memberships
			JOIN registry_workspaces AS workspaces ON workspaces.workspace_id = memberships.workspace_id
			WHERE memberships.user_id = users.user_id
				AND memberships.role IN ('owner', 'administrator')
				AND memberships.status = 'active'
				AND workspaces.status = 'active'
		)),
		EXISTS (
			SELECT 1 FROM registry_totp_credentials AS factors
			WHERE factors.user_id = users.user_id AND factors.status = 'active'
		),
		EXISTS (
			SELECT 1 FROM registry_webauthn_credentials AS passkeys
			WHERE passkeys.user_id = users.user_id
		)
		FROM registry_local_credentials AS credentials
		JOIN registry_users AS users ON users.user_id = credentials.user_id
		WHERE credentials.login_name = ` + bind(s.driver, 1)
	var account accountRecord
	err := s.db.QueryRowContext(ctx, query, normalizedName).Scan(
		&account.userID, &account.status, &account.passwordHash, &account.passwordChangedAt, &account.requiresMFA, &account.hasTOTP, &account.hasPasskey)
	if errors.Is(err, sql.ErrNoRows) {
		return accountRecord{}, false, nil
	}
	if err != nil {
		return accountRecord{}, false, err
	}
	if _, err := uuid.Parse(account.userID); err != nil {
		return accountRecord{}, false, errors.New("local account identity is invalid")
	}
	return account, true, nil
}

func (s *Service) validate(ctx context.Context) error {
	if s == nil || s.db == nil || s.mfa == nil || s.sessions == nil || s.attempts == nil || s.verify == nil ||
		(s.driver != config.SQLite && s.driver != config.Postgres) || ctx == nil {
		return ErrUnavailable
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return nil
}

func normalizedLogin(value string) (string, bool) {
	if len(value) > maxLoginNameBytes {
		return "<invalid-login>", false
	}
	normalized := loginname.Normalize(value)
	if !loginname.Valid(normalized) {
		return "<invalid-login>", false
	}
	return normalized, true
}

func bind(driver config.DatabaseDriver, position int) string {
	if driver == config.Postgres {
		return fmt.Sprintf("$%d", position)
	}
	return "?"
}
