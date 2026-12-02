package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"tailscale.com/ipn/ipnstate"
)

type fakeStatus struct {
	state string
	err   error
}

func (f fakeStatus) StatusWithoutPeers(context.Context) (*ipnstate.Status, error) {
	return &ipnstate.Status{BackendState: f.state}, f.err
}

func TestHealthHandler(t *testing.T) {
	for _, tc := range []struct {
		name string
		src  fakeStatus
		want int
	}{
		{"running", fakeStatus{state: "Running"}, http.StatusOK},
		{"starting", fakeStatus{state: "Starting"}, http.StatusOK},
		{"needs login", fakeStatus{state: "NeedsLogin"}, http.StatusServiceUnavailable},
		{"status error", fakeStatus{err: errors.New("boom")}, http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			healthHandler(tc.src).ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
			if w.Code != tc.want {
				t.Errorf("status = %d, want %d", w.Code, tc.want)
			}
		})
	}
}
