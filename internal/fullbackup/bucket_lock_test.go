package fullbackup

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

func TestBucketLockRetainedAfterUncertainMutation(t *testing.T) {
	const etag = `"owner-etag"`
	var locked atomic.Bool
	var deletes atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/backup/"+bucketLockKey {
			switch r.Method {
			case http.MethodPut:
				if r.Header.Get("If-None-Match") != "*" {
					t.Error("lock acquisition was not conditional")
				}
				if !locked.CompareAndSwap(false, true) {
					w.WriteHeader(http.StatusPreconditionFailed)
					return
				}
				w.Header().Set("ETag", etag)
				return
			case http.MethodDelete:
				deletes.Add(1)
				if r.Header.Get("If-Match") != etag {
					t.Error("lock release was not conditional on the owner ETag")
				}
				locked.Store(false)
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			t.Error(err)
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	bucket := Bucket{Client: s3.New(s3.Options{
		BaseEndpoint: aws.String(server.URL), UsePathStyle: true,
		Region: "us-east-1", Credentials: aws.AnonymousCredentials{},
	}), Name: "backup"}

	ctx, cancel := context.WithCancel(context.Background())
	lock, err := acquireBucketLock(ctx, bucket)
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := lock.release(ctx); err != nil || deletes.Load() != 1 {
		t.Fatalf("clean cancellation should release under a fresh context: %v", err)
	}

	ctx = context.Background()
	lock, err = acquireBucketLock(ctx, bucket)
	if err != nil {
		t.Fatal(err)
	}
	bucket.lock = lock
	if err := bucket.put(ctx, "backups/test/database.age", strings.NewReader("test"), 4, true); err == nil {
		t.Fatal("expected an uncertain mutation")
	}
	if err := lock.release(ctx); err == nil || !strings.Contains(err.Error(), "manual recovery") {
		t.Fatalf("release did not report uncertain mutation: %v", err)
	}
	if _, err := acquireBucketLock(ctx, bucket); !errors.Is(err, ErrBucketLocked) || deletes.Load() != 1 {
		t.Fatalf("a second writer got past the retained lock: %v", err)
	}
}
