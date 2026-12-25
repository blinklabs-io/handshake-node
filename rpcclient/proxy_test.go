// Copyright (c) 2026 Blink Labs Software
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package rpcclient

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/btcsuite/websocket"
)

// TestDialThroughProxy checks that the websocket connection is made through
// the configured SOCKS5 proxy, with its credentials.
func TestDialThroughProxy(t *testing.T) {
	t.Parallel()

	upgrader := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			c, err := upgrader.Upgrade(w, r, nil)
			if err == nil {
				_ = c.Close()
			}
		}))
	defer srv.Close()

	proxyAddr, requests := startTestSOCKS5(t, true)
	conn, err := dial(&ConnConfig{
		Host:       strings.TrimPrefix(srv.URL, "http://"),
		Endpoint:   "ws",
		User:       "rpcuser",
		Pass:       "rpcpass",
		DisableTLS: true,
		Proxy:      proxyAddr,
		ProxyUser:  "user",
		ProxyPass:  "pass",
	})
	if err != nil {
		t.Fatalf("dial through proxy: %v", err)
	}
	defer func() { _ = conn.Close() }()

	req := <-requests
	if req.user != "user" || req.pass != "pass" {
		t.Fatalf("proxy credentials = %q/%q, want user/pass",
			req.user, req.pass)
	}
	if req.host != "127.0.0.1" {
		t.Fatalf("proxy destination host = %q, want 127.0.0.1", req.host)
	}
}
