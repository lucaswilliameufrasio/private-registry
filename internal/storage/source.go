package storage

import (
	"context"
	"io"
	"sync"
)

// ContextReader is a source that can stop a blocked read when its context is
// canceled. Put accepts a plain io.Reader for compatibility, but a source that
// implements this interface, io.Closer, or both is aborted instead of leaving
// the upload goroutine blocked forever.
type ContextReader interface {
	ReadContext(context.Context, []byte) (int, error)
}

type contextAwareReader struct {
	ctx    context.Context
	source io.Reader
	reader ContextReader
}

func (r *contextAwareReader) Read(buffer []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	if r.reader != nil {
		return r.reader.ReadContext(r.ctx, buffer)
	}
	return r.source.Read(buffer)
}

// cancelableSource wraps a source so cancellation is checked between reads and
// a source that owns a resource is closed when the context ends. The returned
// stop function must be called when the operation finishes; without a closer it
// does nothing.
func cancelableSource(ctx context.Context, source io.Reader) (io.Reader, func()) {
	reader := io.Reader(&contextAwareReader{ctx: ctx, source: source})
	if contextual, ok := source.(ContextReader); ok {
		reader = &contextAwareReader{ctx: ctx, source: source, reader: contextual}
	}
	closer, ok := source.(io.Closer)
	if !ok {
		return reader, func() {}
	}
	done := make(chan struct{})
	var once sync.Once
	stop := func() { once.Do(func() { close(done) }) }
	go func() {
		select {
		case <-ctx.Done():
			_ = closer.Close()
		case <-done:
		}
	}()
	return reader, stop
}
