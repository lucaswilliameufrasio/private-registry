package fullbackup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"filippo.io/age"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"private-registry/internal/storage"
)

func TestVerifyObjectStreamsBeforeDownloadCompletes(t *testing.T) {
	plaintext := bytes.Repeat([]byte("x"), 8<<20)
	key := restoreTestKey(t, plaintext)
	identity := restoreTestIdentity(t)
	body := restoreTestCiphertext(t, identity, plaintext)
	bucket, download := restoreTestBucket(t, key, body)
	var written int
	destination := restoreTestWriter(func(chunk []byte) (int, error) {
		if written == 0 && download.Len() == 0 {
			t.Error("download was fully buffered before verification wrote its first chunk")
		}
		written += len(chunk)
		return len(chunk), nil
	})
	if err := verifyObject(t.Context(), bucket, identity, key, int64(len(plaintext)), destination); err != nil {
		t.Fatal(err)
	}
	if written != len(plaintext) || !download.closed || download.Len() != 0 {
		t.Fatalf("wrote %d bytes; download closed=%v, remaining=%d", written, download.closed, download.Len())
	}
}

func TestVerifyObjectRejectsInvalidStreams(t *testing.T) {
	identity := restoreTestIdentity(t)
	plaintext := bytes.Repeat([]byte("x"), 128<<10)
	size := int64(len(plaintext))
	key := restoreTestKey(t, plaintext)
	sealed := restoreTestCiphertext(t, identity, plaintext)
	badTag := bytes.Clone(sealed)
	badTag[len(badTag)-1] ^= 1

	for _, test := range []struct {
		name     string
		body     []byte
		size     int64
		key      storage.ObjectKey
		maxReads int
	}{
		{name: "truncated", body: sealed[:len(sealed)-1], size: size, key: key},
		{name: "bad final tag", body: badTag, size: size, key: key},
		{name: "trailing ciphertext", body: append(bytes.Clone(sealed), 0), size: size, key: key},
		{name: "digest mismatch", body: sealed, size: size, key: restoreTestKey(t, []byte("different digest"))},
		{name: "short plaintext", body: sealed, size: size + 1, key: key},
		{name: "long plaintext", body: sealed, size: size - 1, key: key},
		{name: "ciphertext limit", body: sealed, size: 0, key: key, maxReads: 4097},
	} {
		t.Run(test.name, func(t *testing.T) {
			bucket, download := restoreTestBucket(t, test.key, test.body)
			if err := verifyObject(t.Context(), bucket, identity, test.key, test.size, io.Discard); err == nil {
				t.Fatal("accepted invalid object")
			}
			if !download.closed {
				t.Error("response body was not closed")
			}
			if read := len(test.body) - download.Len(); test.maxReads != 0 && read != test.maxReads {
				t.Errorf("read %d ciphertext bytes, want %d", read, test.maxReads)
			}
		})
	}
	if err := verifyObject(t.Context(), Bucket{}, identity, key, math.MaxInt64, io.Discard); err == nil {
		t.Fatal("accepted an object size that overflows the ciphertext limit")
	}
}

func TestVerifyObjectEmpty(t *testing.T) {
	identity := restoreTestIdentity(t)
	key := restoreTestKey(t, nil)
	bucket, download := restoreTestBucket(t, key, restoreTestCiphertext(t, identity, nil))
	if err := verifyObject(t.Context(), bucket, identity, key, 0, io.Discard); err != nil {
		t.Fatal(err)
	}
	if !download.closed {
		t.Error("response body was not closed")
	}
}

func TestRestoreObjectStagesVerifiedContentAndCleansUp(t *testing.T) {
	identity := restoreTestIdentity(t)
	plaintext := bytes.Repeat([]byte("x"), 8<<20)
	size := int64(len(plaintext))
	key := restoreTestKey(t, plaintext)
	sealed := restoreTestCiphertext(t, identity, plaintext)
	putErr := errors.New("synthetic store failure")

	for _, test := range []struct {
		name       string
		body       []byte
		putErr     error
		cancel     bool
		wantStored bool
	}{
		{name: "valid", body: sealed, wantStored: true},
		{name: "corrupted", body: sealed[:len(sealed)-1]},
		{name: "store failure", body: sealed, putErr: putErr},
		{name: "canceled", body: sealed, cancel: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			bucket, download := restoreTestBucket(t, key, test.body)
			fs, err := storage.NewFileSystem(filepath.Join(t.TempDir(), "store"))
			if err != nil {
				t.Fatal(err)
			}
			store := &restoreTestStore{Driver: fs, t: t, download: download, putErr: test.putErr}
			staging := filepath.Join(t.TempDir(), "staging")
			if err := os.Mkdir(staging, 0o700); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if test.cancel {
				download.onRead = cancel
			}
			err = restoreObject(ctx, RestoreOptions{Bucket: bucket, Identity: identity, Staging: staging, Store: store}, key, size)
			if (err == nil) != test.wantStored {
				t.Fatalf("restore returned %v, want success=%v", err, test.wantStored)
			}
			if test.putErr != nil && !errors.Is(err, test.putErr) {
				t.Errorf("restore did not propagate the store failure: %v", err)
			}
			if test.cancel && !errors.Is(err, context.Canceled) {
				t.Errorf("restore did not propagate cancellation: %v", err)
			}
			wantPut := test.wantStored || test.putErr != nil
			if store.called != wantPut {
				t.Errorf("store called=%v, want %v", store.called, wantPut)
			}
			entries, err := os.ReadDir(staging)
			if err != nil || len(entries) != 0 {
				t.Fatalf("object staging not empty: entries=%v, err=%v", entries, err)
			}
			if !download.closed {
				t.Error("response body was not closed")
			}
			object, info, err := fs.Open(t.Context(), key)
			if !test.wantStored {
				if err == nil {
					_ = object.Close()
					t.Fatal("failed restore published an object")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer object.Close()
			if info.Size != size {
				t.Errorf("restored size=%d, want %d", info.Size, size)
			}
		})
	}
}

func restoreTestIdentity(t *testing.T) *age.X25519Identity {
	t.Helper()
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	return identity
}

func restoreTestKey(t *testing.T, plaintext []byte) storage.ObjectKey {
	t.Helper()
	key, err := storage.NewObjectKey("28a0c1eb-e03c-4f39-a48e-16dba3453a2c", fmt.Sprintf("%x", sha256.Sum256(plaintext)))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func restoreTestCiphertext(t *testing.T, identity *age.X25519Identity, plaintext []byte) []byte {
	t.Helper()
	var sealed bytes.Buffer
	writer, err := age.Encrypt(&sealed, identity.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write(plaintext); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return sealed.Bytes()
}

func restoreTestBucket(t *testing.T, key storage.ObjectKey, ciphertext []byte) (Bucket, *restoreTestBody) {
	t.Helper()
	body := &restoreTestBody{Reader: bytes.NewReader(ciphertext)}
	client := s3.New(s3.Options{
		Region: "us-east-1", Credentials: aws.AnonymousCredentials{},
		BaseEndpoint: aws.String("http://s3.invalid"), UsePathStyle: true,
		HTTPClient: restoreTestHTTPClient(func(request *http.Request) (*http.Response, error) {
			if want := "/backup/objects/" + key.WorkspaceID + "/" + key.SHA256 + ".age"; request.Method != "GET" || request.URL.Path != want {
				t.Errorf("unexpected object request: %s %s", request.Method, request.URL.Path)
			}
			return &http.Response{StatusCode: 200, Body: body, ContentLength: -1}, nil
		}),
	})
	return Bucket{Client: client, Name: "backup"}, body
}

type restoreTestHTTPClient func(*http.Request) (*http.Response, error)

func (client restoreTestHTTPClient) Do(request *http.Request) (*http.Response, error) {
	return client(request)
}

type restoreTestWriter func([]byte) (int, error)

func (writer restoreTestWriter) Write(data []byte) (int, error) {
	return writer(data)
}

type restoreTestBody struct {
	*bytes.Reader
	closed bool
	onRead func()
}

func (body *restoreTestBody) Read(data []byte) (int, error) {
	if body.onRead != nil {
		body.onRead()
		return 0, context.Canceled
	}
	return body.Reader.Read(data)
}

func (body *restoreTestBody) Close() error {
	body.closed = true
	return nil
}

type restoreTestStore struct {
	storage.Driver
	t        *testing.T
	download *restoreTestBody
	putErr   error
	called   bool
}

func (store *restoreTestStore) Put(ctx context.Context, workspace string, source io.Reader, maxBytes int64) (storage.ObjectInfo, error) {
	store.called = true
	if store.download.Len() != 0 || !store.download.closed {
		store.t.Error("store called before the full download was verified and closed")
	}
	file, ok := source.(*os.File)
	if !ok {
		store.t.Fatal("store did not receive a staged file")
	}
	info, err := file.Stat()
	if err != nil {
		store.t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 || info.Size() != maxBytes {
		store.t.Errorf("staged file permissions=%o, size=%d; want 0600 and %d bytes", info.Mode().Perm(), info.Size(), maxBytes)
	}
	if store.putErr != nil {
		return storage.ObjectInfo{}, store.putErr
	}
	return store.Driver.Put(ctx, workspace, source, maxBytes)
}
