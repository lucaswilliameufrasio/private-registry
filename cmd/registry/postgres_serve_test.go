package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestServeLockLossCancelsActiveRequestsAndRejectsNewOnes(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	loss, loseLock := context.WithCancel(ctx)
	defer loseLock()
	started := make(chan struct{}, 1)
	handler := stopRequestsOnLockLoss(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		started <- struct{}{}
		<-r.Context().Done()
	}), loss)

	done := make(chan struct{})
	go func() {
		defer close(done)
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(ctx, http.MethodGet, "/", nil))
	}()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("request did not reach handler while holding lock")
	}
	loseLock()
	select {
	case <-done:
		if ctx.Err() != nil {
			t.Fatal("active request was not canceled by lock loss")
		}
	case <-ctx.Done():
		t.Fatal("active request was not canceled by lock loss")
	}

	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequestWithContext(ctx, http.MethodGet, "/", nil))
	if response.Code != http.StatusServiceUnavailable || len(started) != 0 {
		t.Fatalf("new request was not rejected on lock loss: status=%d", response.Code)
	}
}
