package main

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"strings"
	"time"

	"private-registry/internal/auth"
	"private-registry/internal/config"
	"private-registry/internal/egress"
	"private-registry/internal/scim"
	"private-registry/internal/secrets"
	"private-registry/internal/server"
)

func configureAuthentik(ctx context.Context, db *sql.DB, cfg config.Config, authentication *auth.Service, httpConfig *server.AuthHTTPConfig) (*scim.Directory, error) {
	directory := scim.New(db, cfg.DatabaseDriver)
	settings := cfg.Authentik
	if settings.Enabled {
		scimToken, err := secrets.LoadSecretFile(settings.SCIMTokenFile)
		if err != nil {
			return nil, errors.New("Authentik SCIM credential file is unavailable")
		}
		snapshotToken, err := secrets.LoadSecretFile(settings.SnapshotTokenFile)
		if err != nil {
			return nil, errors.New("Authentik snapshot credential file is unavailable")
		}
		clientSecret, err := secrets.LoadSecretFile(settings.ClientSecretFile)
		if err != nil {
			return nil, errors.New("Authentik OIDC credential file is unavailable")
		}
		if clientSecret == scimToken || clientSecret == snapshotToken {
			return nil, errors.New("Authentik requires distinct credentials")
		}
		receiver, err := scim.NewReceiver(directory, scimToken, snapshotToken, settings.SnapshotInterval)
		if err != nil {
			return nil, err
		}
		roots, err := loadCertificatePool(settings.CAFile)
		if err != nil {
			return nil, errors.New("Authentik CA file is unavailable")
		}
		issuer, err := url.Parse(settings.Issuer)
		if err != nil {
			return nil, errors.New("Authentik issuer is invalid")
		}
		destinations := []egress.Destination{{Origin: "https://" + issuer.Host, CIDRs: settings.AllowedNetworks}}
		client, err := egress.NewHTTPSClient(destinations, roots)
		if settings.DNSServer.IsValid() {
			client, err = egress.NewHTTPSClientWithDNS(destinations, roots, settings.DNSServer)
		}
		if err != nil {
			return nil, errors.New("Authentik network policy is invalid")
		}
		client.Timeout = 10 * time.Second
		login, err := auth.NewAuthentikLogin(authentication, auth.AuthentikOptions{
			Issuer: settings.Issuer, ClientID: settings.ClientID, ClientSecret: clientSecret, HTTPClient: client,
			RedirectURL: strings.TrimSuffix(cfg.CanonicalOrigin, "/") + "/api/v1/auth/authentik/callback",
		})
		if err != nil {
			return nil, err
		}
		if err := directory.Configure(ctx, settings.Issuer, settings.Grace); err != nil {
			return nil, err
		}
		httpConfig.SCIM, httpConfig.Authentik = receiver, login
	} else {
		var exists bool
		if err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM registry_scim_directory)`).Scan(&exists); err != nil {
			return nil, errors.New("SCIM configuration status could not be read")
		}
		if !exists {
			return nil, nil
		}
	}
	// Authorization reads enforce deadlines from startup. The worker can
	// materialize revocations without delaying unrelated sign-ins.
	return directory, nil
}
