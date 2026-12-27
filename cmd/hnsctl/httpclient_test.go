// Copyright (c) 2026 Blink Labs Software
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/blinklabs-io/handshake-node/internal/socks/sockstest"
)

// TestNewHTTPClientDialsThroughProxy checks that the RPC HTTP client reaches
// the server through the configured SOCKS5 proxy, with its credentials.
func TestNewHTTPClientDialsThroughProxy(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "ok")
		}))
	defer srv.Close()

	proxyAddr, requests := sockstest.Start(t, true)
	client, err := newHTTPClient(&config{
		Proxy:     proxyAddr,
		ProxyUser: "user",
		ProxyPass: "pass",
		NoTLS:     true,
	})
	if err != nil {
		t.Fatal(err)
	}

	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("request through proxy: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "ok" {
		t.Fatalf("body = %q, want ok", body)
	}

	req := <-requests
	if req.User != "user" || req.Pass != "pass" {
		t.Fatalf("proxy credentials = %q/%q, want user/pass",
			req.User, req.Pass)
	}
	if req.Host != "127.0.0.1" {
		t.Fatalf("proxy destination host = %q, want 127.0.0.1", req.Host)
	}
}
