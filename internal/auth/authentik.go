package auth

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const authentikStateContext = "private-registry/authentik-authorization-state/v1"

// AuthentikLogin shares the registry's normal session and local MFA policy.
// Its authorization state and subject matching are independent of Muira.
type AuthentikLogin struct {
	auth    *Service
	options AuthentikOptions
	mu      sync.Mutex
	cached  atomic.Pointer[authentikProvider]
}

type authentikProvider struct {
	oidc  *oidc.IDTokenVerifier
	oauth *oauth2.Config
}

type AuthentikOptions struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	RedirectURL  string
	HTTPClient   *http.Client
}

func NewAuthentikLogin(service *Service, options AuthentikOptions) (*AuthentikLogin, error) {
	if service == nil || service.key == nil || options.HTTPClient == nil || options.HTTPClient.Timeout <= 0 ||
		options.ClientID == "" || options.ClientSecret == "" || len(options.ClientSecret) > 4096 {
		return nil, errors.New("invalid Authentik OIDC configuration")
	}
	issuer, err := url.Parse(options.Issuer)
	if err != nil || issuer.Scheme != "https" || issuer.Hostname() == "" || issuer.User != nil || issuer.RawQuery != "" || issuer.ForceQuery || issuer.Fragment != "" {
		return nil, errors.New("invalid Authentik issuer")
	}
	if _, err := parseRedirectURL(options.RedirectURL); err != nil {
		return nil, errors.New("invalid Authentik callback")
	}
	return &AuthentikLogin{auth: service, options: options}, nil
}

func (a *AuthentikLogin) provider(ctx context.Context) (*oauth2.Config, *oidc.IDTokenVerifier, error) {
	if provider := a.cached.Load(); provider != nil {
		return provider.oauth, provider.oidc, nil
	}
	if !a.mu.TryLock() {
		return nil, nil, ErrUnavailable
	}
	defer a.mu.Unlock()
	if provider := a.cached.Load(); provider != nil {
		return provider.oauth, provider.oidc, nil
	}
	// Discovery is lazy so a directory outage cannot stop local sign-in or
	// prevent the registry from starting to enforce an expired snapshot.
	provider, err := oidc.NewProvider(oidc.ClientContext(ctx, a.options.HTTPClient), a.options.Issuer)
	if err != nil {
		return nil, nil, ErrUnavailable
	}
	issuer, _ := url.Parse(a.options.Issuer)
	endpoint := provider.Endpoint()
	for _, raw := range []string{endpoint.AuthURL, endpoint.TokenURL} {
		endpoint, err := url.Parse(raw)
		if err != nil || endpoint.Scheme != "https" || !strings.EqualFold(endpoint.Host, issuer.Host) || endpoint.User != nil || endpoint.Fragment != "" {
			return nil, nil, ErrUnavailable
		}
	}
	endpoint.AuthStyle = oauth2.AuthStyleInHeader
	oauth := &oauth2.Config{ClientID: a.options.ClientID, ClientSecret: a.options.ClientSecret, RedirectURL: a.options.RedirectURL, Endpoint: endpoint, Scopes: []string{"openid"}}
	verifier := provider.VerifierContext(oidc.ClientContext(context.Background(), a.options.HTTPClient), &oidc.Config{
		ClientID: a.options.ClientID, SupportedSigningAlgs: []string{oidc.RS256},
	})
	a.cached.Store(&authentikProvider{oidc: verifier, oauth: oauth})
	return oauth, verifier, nil
}

type authentikAttempt struct {
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	Expires  int64  `json:"e"`
}

type AuthentikStart struct {
	AuthorizeURL string
	SealedState  string
	ExpiresIn    time.Duration
}

func (a *AuthentikLogin) Begin(ctx context.Context) (AuthentikStart, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	oauth, _, err := a.provider(ctx)
	if err != nil {
		return AuthentikStart{}, err
	}
	state, err := randomURLToken()
	if err != nil {
		return AuthentikStart{}, ErrUnavailable
	}
	nonce, err := randomURLToken()
	if err != nil {
		return AuthentikStart{}, ErrUnavailable
	}
	attempt := authentikAttempt{State: state, Nonce: nonce, Verifier: oauth2.GenerateVerifier(), Expires: time.Now().Add(10 * time.Minute).Unix()}
	plaintext, err := json.Marshal(attempt)
	if err != nil {
		return AuthentikStart{}, ErrUnavailable
	}
	defer clear(plaintext)
	sealed, err := a.auth.key.Seal(plaintext, []byte(authentikStateContext))
	if err != nil {
		return AuthentikStart{}, ErrUnavailable
	}
	return AuthentikStart{AuthorizeURL: oauth.AuthCodeURL(state, oauth2.S256ChallengeOption(attempt.Verifier), oauth2.SetAuthURLParam("nonce", nonce)),
		SealedState: base64.RawURLEncoding.EncodeToString(sealed), ExpiresIn: 10 * time.Minute}, nil
}

func (a *AuthentikLogin) Complete(ctx context.Context, sealed, state, code string) (Result, error) {
	if len(sealed) > 2048 || len(state) != 43 || code == "" || len(code) > 2048 {
		return Result{}, ErrRejected
	}
	ciphertext, err := base64.RawURLEncoding.Strict().DecodeString(sealed)
	if err != nil {
		return Result{}, ErrRejected
	}
	plaintext, err := a.auth.key.Open(ciphertext, []byte(authentikStateContext))
	if err != nil {
		return Result{}, ErrRejected
	}
	defer clear(plaintext)
	var attempt authentikAttempt
	if json.Unmarshal(plaintext, &attempt) != nil || attempt.Expires <= time.Now().Unix() ||
		subtle.ConstantTimeCompare([]byte(attempt.State), []byte(state)) != 1 {
		return Result{}, ErrRejected
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	oauth, verifier, err := a.provider(ctx)
	if err != nil {
		return Result{}, err
	}
	token, err := oauth.Exchange(oidc.ClientContext(ctx, a.options.HTTPClient), code, oauth2.VerifierOption(attempt.Verifier))
	if err != nil {
		return Result{}, ErrRejected
	}
	raw, ok := token.Extra("id_token").(string)
	if !ok || raw == "" || len(raw) > 16<<10 {
		return Result{}, ErrRejected
	}
	identity, err := verifier.Verify(ctx, raw)
	if err != nil || len(identity.Audience) != 1 ||
		subtle.ConstantTimeCompare([]byte(identity.Nonce), []byte(attempt.Nonce)) != 1 ||
		identity.Subject == "" || len(identity.Subject) > 1024 {
		return Result{}, ErrRejected
	}
	var userID string
	query := `SELECT u.user_id FROM registry_external_identities i
		JOIN registry_authorized_users u ON u.user_id = i.user_id
		JOIN registry_scim_users s ON s.user_id = u.user_id
		WHERE i.provider_id = 'authentik' AND i.issuer = ` + bind(a.auth.driver, 1) +
		` AND i.subject = ` + bind(a.auth.driver, 2)
	err = a.auth.db.QueryRowContext(ctx, query, a.options.Issuer, identity.Subject).Scan(&userID)
	if errors.Is(err, sql.ErrNoRows) {
		return Result{}, ErrRejected
	}
	if err != nil {
		return Result{}, ErrUnavailable
	}
	requiresMFA, err := a.auth.accountRequiresMFA(ctx, userID)
	if err != nil {
		return Result{}, ErrUnavailable
	}
	return a.auth.issuePrimarySession(ctx, userID, requiresMFA, nil, nil)
}
