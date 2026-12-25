// Copyright (c) 2026 Blink Labs Software
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package main

import (
	"os"
	"os/exec"
	"testing"
	"time"
)

// TestLoadConfigProxyDialers checks, through loadConfig, that the configured
// dial functions reach a SOCKS5 proxy with the configured credentials, with
// fresh random credentials per connection under Tor stream isolation, and
// with onion hostnames passed to the onion proxy unresolved.
func TestLoadConfigProxyDialers(t *testing.T) {
	t.Parallel()

	const helperEnv = "HANDSHAKE_NODE_TEST_PROXY_DIALERS"

	if mode := os.Getenv(helperEnv); mode != "" {
		setConfigTestDefaultPaths(os.Getenv("HOME"))
		proxy := os.Getenv("HANDSHAKE_NODE_TEST_PROXY_ADDR")
		switch mode {
		case "auth":
			os.Args = []string{"handshake-node", "--proxy=" + proxy,
				"--proxyuser=user", "--proxypass=pass"}
		case "isolation":
			os.Args = []string{"handshake-node", "--proxy=" + proxy,
				"--proxyuser=user", "--proxypass=pass", "--torisolation"}
		case "onion":
			os.Args = []string{"handshake-node", "--onion=" + proxy,
				"--onionuser=ouser", "--onionpass=opass"}
		}
		cfg, _, err := loadConfig()
		if err != nil {
			t.Fatalf("loadConfig: %v", err)
		}
		dial := cfg.dial
		addr := "192.0.2.1:12038"
		if mode == "onion" {
			dial = cfg.oniondial
			addr = "exampleonionaddress.onion:12038"
		}
		for i := 0; i < 2; i++ {
			conn, err := dial("tcp", addr, 5*time.Second)
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			if got := conn.RemoteAddr().String(); got != addr {
				t.Fatalf("remote address = %q, want %q", got, addr)
			}
			_ = conn.Close()
		}
		return
	}

	for _, mode := range []string{"auth", "isolation", "onion"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()

			proxyAddr, requests := startTestSOCKS5(t, false)
			cmd := exec.Command(os.Args[0],
				"-test.run=^TestLoadConfigProxyDialers$")
			cmd.Env = configTestEnvironment(t.TempDir(),
				helperEnv+"="+mode,
				"HANDSHAKE_NODE_TEST_PROXY_ADDR="+proxyAddr)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("helper: %v\n%s", err, out)
			}

			first, second := <-requests, <-requests
			switch mode {
			case "auth":
				if first.user != "user" || first.pass != "pass" {
					t.Fatalf("credentials = %q/%q", first.user, first.pass)
				}
				if first.host != "192.0.2.1" || first.port != 12038 {
					t.Fatalf("destination = %s:%d", first.host, first.port)
				}
			case "isolation":
				if first.user == "" || first.pass == "" ||
					first.user == second.user ||
					first.pass == second.pass {

					t.Fatalf("isolation credentials not random per "+
						"connection: %+v %+v", first, second)
				}
			case "onion":
				if first.user != "ouser" || first.pass != "opass" {
					t.Fatalf("credentials = %q/%q", first.user, first.pass)
				}
				if first.host != "exampleonionaddress.onion" {
					t.Fatalf("onion host = %q, want it unresolved", first.host)
				}
			}
		})
	}
}
