//go:build linux && integration

package fullbackup

import (
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"filippo.io/age"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"private-registry/internal/storage"
)

// Run this disk-intensive capacity check explicitly on a filesystem with
// room for the encrypted fixture, the verified plaintext and the stored object.
func TestRestoreAtObjectLimit(t *testing.T) {
	if os.Getenv("REGISTRY_TEST_GIB_RESTORE") != "1" {
		t.Skip("set REGISTRY_TEST_GIB_RESTORE=1 to exercise the 1 GiB limit")
	}
	const size = 1 << 30
	dir := t.TempDir()
	identity := restoreTestIdentity(t)
	sealedPath := filepath.Join(dir, "fixture.age")
	file, err := os.Create(sealedPath)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	encoder, err := age.Encrypt(file, identity.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	zeros, err := os.Open("/dev/zero")
	if err != nil {
		t.Fatal(err)
	}
	defer zeros.Close()
	hash := sha256.New()
	if _, err := io.CopyN(io.MultiWriter(hash, encoder), zeros, size); err != nil {
		t.Fatal(err)
	}
	if err := encoder.Close(); err != nil {
		t.Fatal(err)
	}
	key, err := storage.NewObjectKey("28a0c1eb-e03c-4f39-a48e-16dba3453a2c", fmt.Sprintf("%x", hash.Sum(nil)))
	if err != nil {
		t.Fatal(err)
	}
	client := s3.New(s3.Options{
		Region: "us-east-1", Credentials: aws.AnonymousCredentials{},
		BaseEndpoint: aws.String("http://s3.invalid"), UsePathStyle: true,
		HTTPClient: restoreTestHTTPClient(func(*http.Request) (*http.Response, error) {
			body, err := os.Open(sealedPath)
			if err != nil {
				return nil, err
			}
			return &http.Response{StatusCode: 200, Body: body, ContentLength: -1}, nil
		}),
	})
	store, err := storage.NewFileSystem(filepath.Join(dir, "objects"))
	if err != nil {
		t.Fatal(err)
	}
	opts := RestoreOptions{Bucket: Bucket{Client: client, Name: "backup"}, Staging: dir, Identity: identity, Store: store}
	if err := restoreObject(t.Context(), opts, key, size); err != nil {
		t.Fatal(err)
	}
}
