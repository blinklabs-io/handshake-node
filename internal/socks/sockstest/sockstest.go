// Copyright (c) 2026 Blink Labs Software
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

// Package sockstest provides a minimal in-process SOCKS5 proxy for tests.
package sockstest

import (
	"io"
	"net"
	"strconv"
	"testing"
)

// Request is what the test SOCKS5 proxy saw from one client.
type Request struct {
	User, Pass, Host string
	Port             int
}

// Start runs a minimal in-process SOCKS5 proxy that accepts
// no-auth or username/password, records each connect request and, when
// forward is set, relays the connection to the requested destination.
func Start(t *testing.T, forward bool) (string, chan Request) {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	requests := make(chan Request, 16)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serve(conn, forward, requests)
		}
	}()

	return ln.Addr().String(), requests
}

func serve(conn net.Conn, forward bool, requests chan Request) {
	defer func() { _ = conn.Close() }()

	var req Request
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
		req.User, req.Pass = string(user), string(pass)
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
		req.Host = net.IP(append([]byte(nil), b[:4]...)).String()
	case 3:
		if _, err := io.ReadFull(conn, b[:1]); err != nil {
			return
		}
		host := make([]byte, b[0])
		if _, err := io.ReadFull(conn, host); err != nil {
			return
		}
		req.Host = string(host)
	default:
		return
	}
	if _, err := io.ReadFull(conn, b[:2]); err != nil {
		return
	}
	req.Port = int(b[0])<<8 | int(b[1])
	requests <- req

	var upstream net.Conn
	if forward {
		var err error
		upstream, err = net.Dial("tcp", net.JoinHostPort(req.Host,
			strconv.Itoa(req.Port)))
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
