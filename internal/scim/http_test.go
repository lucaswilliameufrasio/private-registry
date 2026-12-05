package scim

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type scimWireDeadlines struct {
	read, write time.Time
}

type scimDeadlineListener struct {
	net.Listener
	writes chan scimWireDeadlines
}

func (l scimDeadlineListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &scimDeadlineConn{Conn: conn, writes: l.writes}, nil
}

type scimDeadlineConn struct {
	net.Conn
	deadlines scimWireDeadlines
	writes    chan scimWireDeadlines
}

func (c *scimDeadlineConn) SetReadDeadline(deadline time.Time) error {
	c.deadlines.read = deadline
	return c.Conn.SetReadDeadline(deadline)
}

func (c *scimDeadlineConn) SetWriteDeadline(deadline time.Time) error {
	c.deadlines.write = deadline
	return c.Conn.SetWriteDeadline(deadline)
}

func (c *scimDeadlineConn) Write(p []byte) (int, error) {
	c.writes <- c.deadlines
	return c.Conn.Write(p)
}

func TestSCIMHTTP1DeadlineThroughResponseFinalization(t *testing.T) {
	const path = "/scim/v2/ServiceProviderConfig"
	bearer := strings.Repeat("a", 32)
	receiver, err := NewReceiver(&Directory{}, bearer, strings.Repeat("b", 32), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, method, path, bearer, body string
		busy, readsBody                  bool
		want                             int
	}{
		{name: "buffered success", method: http.MethodGet, path: path, bearer: bearer, want: http.StatusOK},
		{name: "bearer rejected", method: http.MethodPost, path: "/scim/v2/Users", body: `{}`, want: http.StatusUnauthorized},
		{name: "receiver busy", method: http.MethodPost, path: "/scim/v2/Users", bearer: bearer, body: `{}`, busy: true, want: http.StatusServiceUnavailable},
		{name: "body rejected", method: http.MethodPost, path: "/scim/v2/Users", bearer: bearer, body: `{}`, want: http.StatusBadRequest},
		{name: "consumed body permits reuse", method: http.MethodPost, path: "/scim/v2/Users", bearer: bearer, body: `{}`, readsBody: true, want: http.StatusNoContent},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.busy {
				for range cap(receiver.slots) {
					receiver.slots <- struct{}{}
					defer func() { <-receiver.slots }()
				}
			}
			afterHandler := make(chan struct{})
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if test.readsBody {
					receiver.serve(w, r, receiver.token, receiver.slots, func(w http.ResponseWriter, r *http.Request) error {
						if err := decode(w, r, &struct{}{}, 4096); err != nil {
							return err
						}
						w.WriteHeader(http.StatusNoContent)
						return nil
					})
				} else {
					receiver.ServeHTTP(w, r)
				}
				close(afterHandler)
			}))
			writes := make(chan scimWireDeadlines, 8)
			server.Listener = scimDeadlineListener{Listener: server.Listener, writes: writes}
			server.Start()
			defer server.Close()
			client := server.Client()
			client.Timeout = 2 * time.Second
			request, err := http.NewRequest(test.method, server.URL+test.path, strings.NewReader(test.body))
			if err != nil {
				t.Fatal(err)
			}
			if test.bearer != "" {
				request.Header.Set("Authorization", "Bearer "+test.bearer)
			}
			if test.readsBody {
				request.Header.Set("Content-Type", "application/scim+json")
			} else if test.body != "" {
				request.Header.Set("Expect", "100-continue")
				request.Header.Set("Content-Type", "text/plain")
			}
			response, err := client.Do(request)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			if _, err := io.Copy(io.Discard, response.Body); err != nil {
				t.Fatal(err)
			}
			if response.StatusCode != test.want || response.Close != (test.body != "" && !test.readsBody) {
				t.Fatalf("status = %d, close = %t", response.StatusCode, response.Close)
			}
			select {
			case <-afterHandler:
			default:
				t.Fatal("expected net/http to send the buffered response after the handler returned")
			}
			deadlines := <-writes
			if deadlines.write.IsZero() {
				t.Fatal("buffered response was sent without a write deadline")
			}
			if response.Close && (deadlines.read.IsZero() || deadlines.read.After(time.Now())) {
				t.Fatal("an unread body retained time for post-handler draining")
			}
		})
	}
}
