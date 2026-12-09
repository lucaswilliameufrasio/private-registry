package fullbackup

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
)

const (
	testBackupID        = "20260101T000000Z-0123abcd"
	testInstallationID  = "0190f0d0-0000-7000-8000-000000000000"
	testWorkspaceID     = "0190f0d0-0000-7000-8000-000000000001"
	testObjectSHA256    = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testFingerprintJSON = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

func manifestDocument(t *testing.T, fingerprint string) []byte {
	t.Helper()
	manifest := Manifest{
		Version:              manifestVersion,
		ID:                   testBackupID,
		InstallationID:       testInstallationID,
		CreatedAt:            time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		Driver:               "sqlite",
		SchemaVersion:        47,
		DatabaseSHA256:       strings.Repeat("b", 64),
		DatabaseBytes:        128,
		RecipientFingerprint: fingerprint,
		Objects: []ManifestObject{{
			WorkspaceID: testWorkspaceID,
			SHA256:      testObjectSHA256,
			Size:        10,
		}},
	}
	document, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	return document
}

func TestLegacyManifestWithoutFingerprintKeepsLegacyObjectPath(t *testing.T) {
	bucket := Bucket{Prefix: "registry/backups"}
	manifest, err := decodeManifest(manifestDocument(t, ""), testBackupID)
	if err != nil {
		t.Fatalf("legacy manifest without fingerprint was rejected: %v", err)
	}
	if manifest.RecipientFingerprint != "" {
		t.Fatalf("legacy manifest gained a fingerprint: %q", manifest.RecipientFingerprint)
	}
	got := manifestObjectKey(bucket, manifest, manifest.Objects[0])
	want := "registry/backups/objects/" + testWorkspaceID + "/" + testObjectSHA256 + ".age"
	if got != want {
		t.Fatalf("legacy object path: got %q, want %q", got, want)
	}
}

func TestManifestWithFingerprintReadsAndWritesFingerprintPrefix(t *testing.T) {
	bucket := Bucket{Prefix: "registry/backups"}
	document := manifestDocument(t, testFingerprintJSON)
	if !strings.Contains(string(document), `"recipient_fingerprint"`) {
		t.Fatal("new manifest does not record the recipient fingerprint")
	}
	manifest, err := decodeManifest(document, testBackupID)
	if err != nil {
		t.Fatalf("manifest with fingerprint was rejected: %v", err)
	}
	if manifest.RecipientFingerprint != testFingerprintJSON {
		t.Fatalf("fingerprint round trip: %q", manifest.RecipientFingerprint)
	}
	got := manifestObjectKey(bucket, manifest, manifest.Objects[0])
	want := "registry/backups/objects/" + testFingerprintJSON + "/" + testWorkspaceID + "/" + testObjectSHA256 + ".age"
	if got != want {
		t.Fatalf("fingerprint object path: got %q, want %q", got, want)
	}
}

func TestManifestRejectsMalformedFingerprint(t *testing.T) {
	for _, fingerprint := range []string{"../escape", strings.Repeat("A", 64), strings.Repeat("a", 63)} {
		if _, err := decodeManifest(manifestDocument(t, fingerprint), testBackupID); err == nil {
			t.Fatalf("malformed fingerprint %q was accepted", fingerprint)
		}
	}
}

func TestRecipientFingerprintIsStablePerRecipient(t *testing.T) {
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	other, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	first, err := recipientFingerprint(identity.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	again, err := recipientFingerprint(identity.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	if first != again || !fingerprintPattern.MatchString(first) {
		t.Fatalf("recipient fingerprint is not stable: %q %q", first, again)
	}
	rotated, err := recipientFingerprint(other.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	if rotated == first {
		t.Fatal("different recipients share a fingerprint")
	}
	if _, err := recipientFingerprint(nil); err == nil {
		t.Fatal("a missing recipient was accepted")
	}
}
