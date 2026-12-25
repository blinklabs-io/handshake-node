// Copyright (c) 2026 Blink Labs Software
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package rpcclient

import (
	"io"
	"net"
	"strconv"
	"testing"
)

// socksRequest is what the test SOCKS5 proxy saw from one client.
type socksRequest struct {
	user, pass, host string
	port             int
}

// startTestSOCKS5 runs a minimal in-process SOCKS5 proxy that accepts
// no-auth or username/password, records each connect request and, when
// forward is set, relays the connection to the requested destination.
func startTestSOCKS5(t *testing.T, forward bool) (string, chan socksRequest) {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	requests := make(chan socksRequest, 16)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveTestSOCKS5(conn, forward, requests)
		}
	}()

	return ln.Addr().String(), requests
}

func serveTestSOCKS5(conn net.Conn, forward bool, requests chan socksRequest) {
	defer func() { _ = conn.Close() }()

	var req socksRequest
	b := make([]byte, 262)
	if _, err := io.ReadFull(conn, b[:2]); err != nil {
		return
	}
	methods := make([]byte, b[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	auth := false
	for _, m := range methods {
		auth = auth || m == 2
	}
	if auth {
		_, _ = conn.Write([]byte{5, 2})
		if _, err := io.ReadFull(conn, b[:2]); err != nil {
			return
		}
		user := make([]byte, b[1])
		if _, err := io.ReadFull(conn, user); err != nil {
			return
		}
		if _, err := io.ReadFull(conn, b[:1]); err != nil {
			return
		}
		pass := make([]byte, b[0])
		if _, err := io.ReadFull(conn, pass); err != nil {
			return
		}
		req.user, req.pass = string(user), string(pass)
		_, _ = conn.Write([]byte{1, 0})
	} else {
		_, _ = conn.Write([]byte{5, 0})
	}

	if _, err := io.ReadFull(conn, b[:4]); err != nil {
		return
	}
	switch b[3] {
	case 1:
		if _, err := io.ReadFull(conn, b[:4]); err != nil {
			return
		}
		req.host = net.IP(append([]byte(nil), b[:4]...)).String()
	case 3:
		if _, err := io.ReadFull(conn, b[:1]); err != nil {
			return
		}
		host := make([]byte, b[0])
		if _, err := io.ReadFull(conn, host); err != nil {
			return
		}
		req.host = string(host)
	default:
		return
	}
	if _, err := io.ReadFull(conn, b[:2]); err != nil {
		return
	}
	req.port = int(b[0])<<8 | int(b[1])
	requests <- req

	var upstream net.Conn
	if forward {
		var err error
		upstream, err = net.Dial("tcp", net.JoinHostPort(req.host,
			strconv.Itoa(req.port)))
		if err != nil {
			_, _ = conn.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
			return
		}
		defer func() { _ = upstream.Close() }()
	}
	_, _ = conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	if upstream == nil {
		_, _ = io.Copy(io.Discard, conn)
		return
	}
	go func() { _, _ = io.Copy(upstream, conn); _ = upstream.Close() }()
	_, _ = io.Copy(conn, upstream)
}
