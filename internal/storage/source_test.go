package storage_test

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"private-registry/internal/storage"
)

type blockingReadCloser struct {
	closed chan struct{}
	once   sync.Once
}

func (s *blockingReadCloser) Read([]byte) (int, error) {
	<-s.closed
	return 0, io.ErrClosedPipe
}

func (s *blockingReadCloser) Close() error {
	s.once.Do(func() { close(s.closed) })
	return nil
}

type contextOnlyReader struct{}

func (contextOnlyReader) Read([]byte) (int, error) {
	return 0, errors.New("the plain Read path must not be used")
}

func (contextOnlyReader) ReadContext(ctx context.Context, _ []byte) (int, error) {
	<-ctx.Done()
	return 0, ctx.Err()
}

func TestPutAbortsBlockedReadCloser(t *testing.T) {
	store, err := storage.NewFileSystem(filepath.Join(t.TempDir(), "objects"))
	if err != nil {
		t.Fatal(err)
	}
	workspace := "018f0000-0000-7000-8000-000000000001"
	source := &blockingReadCloser{closed: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := store.Put(ctx, workspace, source, 1<<20)
		done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("blocked Put error = %v; want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Put stayed blocked after its context was canceled")
	}
	select {
	case <-source.closed:
	default:
		t.Fatal("canceled Put did not close its source")
	}
}

func TestPutUsesContextAwareReader(t *testing.T) {
	store, err := storage.NewFileSystem(filepath.Join(t.TempDir(), "objects"))
	if err != nil {
		t.Fatal(err)
	}
	workspace := "018f0000-0000-7000-8000-000000000002"
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := store.Put(ctx, workspace, contextOnlyReader{}, 1<<20)
		done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("context-aware Put error = %v; want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Put did not use the context-aware reader")
	}
}
