package main

import (
	"context"
	"net/http"

	"tailscale.com/ipn/ipnstate"
)

// statusSource is the part of tsnet's local client that healthHandler uses.
type statusSource interface {
	StatusWithoutPeers(ctx context.Context) (*ipnstate.Status, error)
}

// healthHandler backs a Kubernetes liveness probe. It answers 503 when the node
// needs a login: its node key is no longer valid (for example Tailscale removed
// the ephemeral node after a long outage), jitd only makes an auth key at
// start, so only a restart recovers. A node that is merely disconnected stays
// healthy, so a network blip does not restart the pod. It is served on a local
// address (-health-addr), never on the tailnet.
func healthHandler(lc statusSource) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st, err := lc.StatusWithoutPeers(r.Context())
		switch {
		case err != nil:
			http.Error(w, "tsnet status: "+err.Error(), http.StatusServiceUnavailable)
		case st.BackendState == "NeedsLogin":
			http.Error(w, "tailscale node needs login", http.StatusServiceUnavailable)
		default:
			w.Write([]byte("ok\n"))
		}
	})
}
