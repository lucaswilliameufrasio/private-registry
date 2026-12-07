package config

import (
	"errors"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

type AuthentikConfig struct {
	Enabled           bool
	Issuer            string
	ClientID          string
	ClientSecretFile  string
	CAFile            string
	AllowedNetworks   []netip.Prefix
	DNSServer         netip.AddrPort
	SCIMTokenFile     string
	SnapshotTokenFile string
	SnapshotInterval  time.Duration
	Grace             time.Duration
}

func loadAuthentik(lookup LookupEnv) (AuthentikConfig, error) {
	var cfg AuthentikConfig
	enabled, configured := lookup("REGISTRY_AUTHENTIK_ENABLED")
	if !configured || enabled == "false" {
		return cfg, nil
	}
	if enabled != "true" {
		return cfg, errors.New("REGISTRY_AUTHENTIK_ENABLED must be true or false")
	}
	cfg.Enabled = true
	var err error
	cfg.Issuer, err = required(lookup, "REGISTRY_AUTHENTIK_ISSUER")
	if err != nil {
		return cfg, err
	}
	issuer, err := url.Parse(cfg.Issuer)
	if err != nil || len(cfg.Issuer) > 2048 || issuer.Scheme != "https" || issuer.Hostname() == "" ||
		issuer.User != nil || issuer.RawQuery != "" || issuer.ForceQuery || issuer.Fragment != "" || issuer.String() != cfg.Issuer {
		return cfg, errors.New("REGISTRY_AUTHENTIK_ISSUER must be an HTTPS issuer URL")
	}
	cfg.ClientID, err = required(lookup, "REGISTRY_AUTHENTIK_CLIENT_ID")
	if err != nil || len(cfg.ClientID) > 256 || strings.ContainsAny(cfg.ClientID, " \t\r\n\x00") {
		return cfg, errors.New("REGISTRY_AUTHENTIK_CLIENT_ID is invalid")
	}
	for key, path := range map[string]*string{
		"REGISTRY_AUTHENTIK_CLIENT_SECRET_FILE":  &cfg.ClientSecretFile,
		"REGISTRY_AUTHENTIK_SCIM_TOKEN_FILE":     &cfg.SCIMTokenFile,
		"REGISTRY_AUTHENTIK_SNAPSHOT_TOKEN_FILE": &cfg.SnapshotTokenFile,
	} {
		*path, err = requiredFilePath(lookup, key)
		if err != nil {
			return cfg, err
		}
	}
	if _, set := lookup("REGISTRY_AUTHENTIK_CA_FILE"); set {
		cfg.CAFile, err = requiredFilePath(lookup, "REGISTRY_AUTHENTIK_CA_FILE")
		if err != nil {
			return cfg, err
		}
	}
	cfg.AllowedNetworks, err = requiredNetworks(lookup, "REGISTRY_AUTHENTIK_ALLOWED_NETWORKS")
	if err != nil {
		return cfg, err
	}
	cfg.DNSServer, err = optionalDNSServer(lookup, "REGISTRY_AUTHENTIK_DNS_SERVER")
	if err != nil {
		return cfg, err
	}
	for _, setting := range []struct {
		key, fallback string
		destination   *time.Duration
		maximum       time.Duration
	}{
		{"REGISTRY_AUTHENTIK_SNAPSHOT_INTERVAL", "10m", &cfg.SnapshotInterval, time.Hour},
		{"REGISTRY_AUTHENTIK_SYNC_GRACE", "1h", &cfg.Grace, 24 * time.Hour},
	} {
		raw, err := value(lookup, setting.key, setting.fallback)
		if err != nil {
			return cfg, err
		}
		*setting.destination, err = time.ParseDuration(raw)
		if err != nil || *setting.destination < time.Minute || *setting.destination > setting.maximum {
			return cfg, errors.New(setting.key + " is outside its supported duration")
		}
	}
	return cfg, nil
}
