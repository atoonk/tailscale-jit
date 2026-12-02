package main

import (
	"net"
	"time"

	"github.com/pires/go-proxyproto"
)

// proxyListener makes connections report the client's address, not
// 127.0.0.1. tsnet forwards a Service's connections to a local listener, so
// without this every caller looks local and the Tailscale WhoIs lookup that
// identifies them fails. With PROXYProtocolVersion set on the Service, tsnet
// sends a PROXY header first; this reads it and rejects connections without
// one.
func proxyListener(ln net.Listener) net.Listener {
	return &proxyproto.Listener{
		Listener:          ln,
		ConnPolicy:        func(proxyproto.ConnPolicyOptions) (proxyproto.Policy, error) { return proxyproto.REQUIRE, nil },
		ReadHeaderTimeout: 10 * time.Second,
	}
}
