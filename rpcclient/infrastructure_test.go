// Copyright (c) 2024-2026 Blink Labs Software
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package rpcclient

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/blinklabs-io/handshake-node/chaincfg/chainhash"
	"github.com/blinklabs-io/handshake-node/hnsjson"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"
)

// TestParseAddressString checks different variation of supported and
// unsupported addresses.
func TestParseAddressString(t *testing.T) {
	t.Parallel()

	// Using localhost only to avoid network calls.
	testCases := []struct {
		name          string
		addressString string
		expNetwork    string
		expAddress    string
		expErrStr     string
	}{
		{
			name:          "localhost",
			addressString: "localhost",
			expNetwork:    "tcp",
			expAddress:    "127.0.0.1:0",
		},
		{
			name:          "localhost ip",
			addressString: "127.0.0.1",
			expNetwork:    "tcp",
			expAddress:    "127.0.0.1:0",
		},
		{
			name:          "localhost ipv6",
			addressString: "::1",
			expNetwork:    "tcp",
			expAddress:    "[::1]:0",
		},
		{
			name:          "localhost and port",
			addressString: "localhost:80",
			expNetwork:    "tcp",
			expAddress:    "127.0.0.1:80",
		},
		{
			name:          "localhost ipv6 and port",
			addressString: "[::1]:80",
			expNetwork:    "tcp",
			expAddress:    "[::1]:80",
		},
		{
			name:          "colon and port",
			addressString: ":80",
			expNetwork:    "tcp",
			expAddress:    ":80",
		},
		{
			name:          "colon only",
			addressString: ":",
			expNetwork:    "tcp",
			expAddress:    ":0",
		},
		{
			name:          "localhost and path",
			addressString: "localhost/path",
			expNetwork:    "tcp",
			expAddress:    "127.0.0.1:0",
		},
		{
			name:          "localhost port and path",
			addressString: "localhost:80/path",
			expNetwork:    "tcp",
			expAddress:    "127.0.0.1:80",
		},
		{
			name:          "unix prefix",
			addressString: "unix://the/rest/of/the/path",
			expNetwork:    "unix",
			expAddress:    "the/rest/of/the/path",
		},
		{
			name:          "unix prefix",
			addressString: "unixpacket://the/rest/of/the/path",
			expNetwork:    "unixpacket",
			expAddress:    "the/rest/of/the/path",
		},
		{
			name:          "error http prefix",
			addressString: "http://localhost:1010",
			expErrStr:     "unsupported protocol in address",
		},
	}

	for _, tc := range testCases {

		t.Run(tc.name, func(t *testing.T) {
			addr, err := ParseAddressString(tc.addressString)
			if tc.expErrStr != "" {
				require.Error(t, err)
				require.Contains(t, err.Error(), tc.expErrStr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.expNetwork, addr.Network())
			require.Equal(t, tc.expAddress, addr.String())
		})
	}
}

// TestShouldLogReadError checks which websocket read errors are logged: a
// normal close by the server or a shutdown of the client is not an error worth
// logging, while a dropped connection or any other failure is.
func TestShouldLogReadError(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "EOF", err: io.EOF, want: false},
		{
			name: "normal close",
			err: &websocket.CloseError{
				Code: websocket.CloseNormalClosure,
			},
			want: false,
		},
		{
			name: "going away",
			err: &websocket.CloseError{
				Code: websocket.CloseGoingAway,
			},
			want: false,
		},
		{
			name: "connection dropped",
			err: &websocket.CloseError{
				Code: websocket.CloseAbnormalClosure,
				Text: io.ErrUnexpectedEOF.Error(),
			},
			want: true,
		},
		{name: "other error", err: errors.New("read failed"), want: true},
	}

	for _, test := range tests {
		c := &Client{shutdown: make(chan struct{})}
		require.Equal(t, test.want, c.shouldLogReadError(test.err),
			test.name)

		// Nothing is logged once the client is shutting down.
		close(c.shutdown)
		require.False(t, c.shouldLogReadError(test.err), test.name)
	}
}

// dialStalledServer dials a websocket over an in-memory connection to a server
// that runs serve on its end, and returns the dial error. It must be called in
// a synctest bubble, where a dial that never returns makes the bubble deadlock
// and fails the test.
func dialStalledServer(t *testing.T, serve func(net.Conn)) error {
	t.Helper()

	server, client := net.Pipe()
	go func() {
		defer server.Close()

		serve(server)
	}()

	_, err := dial(&ConnConfig{
		Host:       "127.0.0.1:8334",
		Endpoint:   "ws",
		User:       "user",
		Pass:       "pass",
		DisableTLS: true,
		netDialContext: func(context.Context, string, string) (net.Conn,
			error) {

			return client, nil
		},
	})

	return err
}

// TestDialHandshakeTimeout checks that dialing a websocket gives up after the
// timeout when the server never answers the opening handshake.
func TestDialHandshakeTimeout(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		err := dialStalledServer(t, func(conn net.Conn) {
			_, _ = io.Copy(io.Discard, conn)
		})
		require.Error(t, err)
		require.Equal(t, defaultHTTPTimeout, time.Since(start))
	})
}

// TestDialStalledErrorBody checks that a failed handshake still returns the
// authentication error after the timeout when the body of the error response
// never arrives.
func TestDialStalledErrorBody(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		err := dialStalledServer(t, func(conn net.Conn) {
			// Read the request, then promise a body that never
			// arrives.
			_, _ = http.ReadRequest(bufio.NewReader(conn))
			_, _ = io.WriteString(conn, "HTTP/1.1 401 Unauthorized"+
				"\r\nContent-Length: 2048\r\n\r\n")
			_, _ = io.Copy(io.Discard, conn)
		})
		require.ErrorIs(t, err, ErrInvalidAuth)
		require.Equal(t, defaultHTTPTimeout, time.Since(start))
	})
}

// TestWSReconnectWaitsForPriorInHandler verifies that automatic websocket
// reconnection waits for the previous connection's wsInHandler callback to
// finish before dialing and activating the replacement socket.
func TestWSReconnectWaitsForPriorInHandler(t *testing.T) {
	t.Parallel()

	// Arrange a loopback websocket server that sends one blockconnected
	// notification on the first connection and answers getblockcount on
	// the replacement connection.
	upgrader := websocket.Upgrader{}
	var connCount atomic.Int32
	conn2Accepted := make(chan struct{})
	var connsMu sync.Mutex
	var serverConns []*websocket.Conn

	srv := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			conn, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			connsMu.Lock()
			serverConns = append(serverConns, conn)
			connsMu.Unlock()

			idx := connCount.Add(1)
			if idx == 1 {
				//nolint:staticcheck // Exercises OnBlockConnected.
				ntfn := hnsjson.NewBlockConnectedNtfn(
					chainhash.Hash{1}.String(), 1, 1000,
				)
				raw, err := hnsjson.MarshalCmd(
					hnsjson.RpcVersion1, nil, ntfn,
				)
				if err == nil {
					_ = conn.WriteMessage(
						websocket.TextMessage, raw,
					)
				}
				for {
					_, _, err := conn.ReadMessage()
					if err != nil {
						return
					}
				}
			}

			if idx == 2 {
				close(conn2Accepted)
			}

			// Serve JSON-RPC requests on the reconnected socket.
			for {
				_, msg, err := conn.ReadMessage()
				if err != nil {
					return
				}
				var req hnsjson.Request
				err = json.Unmarshal(msg, &req)
				if err != nil {
					return
				}
				reply, err := hnsjson.MarshalResponse(
					hnsjson.RpcVersion1, req.ID,
					int64(42), nil,
				)
				if err != nil {
					return
				}
				if err := conn.WriteMessage(
					websocket.TextMessage, reply,
				); err != nil {
					return
				}
			}
		},
	))
	t.Cleanup(func() {
		connsMu.Lock()
		for _, conn := range serverConns {
			_ = conn.Close()
		}
		connsMu.Unlock()
		srv.Close()
	})

	inCallback := make(chan struct{})
	releaseCallback := make(chan struct{})
	var releaseOnce sync.Once
	release := func() {
		releaseOnce.Do(func() {
			close(releaseCallback)
		})
	}
	var callbackOnce sync.Once
	handlers := &NotificationHandlers{
		OnBlockConnected: func(*chainhash.Hash, int32, time.Time) {
			callbackOnce.Do(func() {
				close(inCallback)
				<-releaseCallback
			})
		},
	}

	host := strings.TrimPrefix(srv.URL, "http://")
	client, err := New(&ConnConfig{
		Host:         host,
		Endpoint:     "ws",
		User:         "user",
		Pass:         "pass",
		DisableTLS:   true,
		HTTPPostMode: false,
	}, handlers)
	require.NoError(t, err)
	t.Cleanup(func() {
		release()
		client.Shutdown()
		client.WaitForShutdown()
	})

	// Act: wait until socket 1's wsInHandler is paused inside the
	// notification callback, trigger disconnect, verify reconnect does
	// not dial socket 2 until the callback returns, then release it.
	select {
	case <-inCallback:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "timed out waiting for socket 1 callback")
	}

	client.Disconnect()

	select {
	case <-conn2Accepted:
		require.FailNow(
			t, "reconnect accepted socket 2 before prior "+
				"wsInHandler exited",
		)
	case <-time.After(150 * time.Millisecond):
	}

	release()

	// Assert: socket 2 connects once socket 1's wsInHandler finishes and
	// serves RPC requests cleanly.
	select {
	case <-conn2Accepted:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "timed out waiting for socket 2 reconnect")
	}

	count, err := client.GetBlockCount()
	require.NoError(t, err)
	require.Equal(t, int64(42), count)
}

// TestWSReconnectShutdownDuringDialClosesNewConn verifies that shutting down
// the client while wsReconnectHandler is dialing closes the newly dialed
// connection without invoking OnClientConnected or leaking goroutines.
func TestWSReconnectShutdownDuringDialClosesNewConn(t *testing.T) {
	t.Parallel()

	// Arrange a loopback server that holds the second websocket upgrade
	// until the test calls Shutdown.
	upgrader := websocket.Upgrader{}
	var connCount atomic.Int32
	upgrade2Started := make(chan struct{})
	releaseUpgrade2 := make(chan struct{})
	var releaseOnce sync.Once
	releaseUpgrade := func() {
		releaseOnce.Do(func() {
			close(releaseUpgrade2)
		})
	}
	conn2Closed := make(chan struct{})

	srv := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			idx := connCount.Add(1)
			if idx == 2 {
				close(upgrade2Started)
				<-releaseUpgrade2
			}
			conn, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer func() { _ = conn.Close() }()
			if idx == 2 {
				defer close(conn2Closed)
			}
			for {
				if _, _, err := conn.ReadMessage(); err != nil {
					return
				}
			}
		},
	))
	t.Cleanup(func() {
		releaseUpgrade()
		srv.Close()
	})

	var connectedCount atomic.Int32
	conn1Ready := make(chan struct{})
	handlers := &NotificationHandlers{
		OnClientConnected: func() {
			if connectedCount.Add(1) == 1 {
				close(conn1Ready)
			}
		},
	}

	host := strings.TrimPrefix(srv.URL, "http://")
	client, err := New(&ConnConfig{
		Host:         host,
		Endpoint:     "ws",
		User:         "user",
		Pass:         "pass",
		DisableTLS:   true,
		HTTPPostMode: false,
	}, handlers)
	require.NoError(t, err)
	t.Cleanup(func() {
		client.Shutdown()
		releaseUpgrade()
		client.WaitForShutdown()
	})

	select {
	case <-conn1Ready:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "timed out waiting for socket 1 connect")
	}

	// Act: disconnect socket 1, wait for socket 2's dial to reach the
	// server, initiate Shutdown, then release the held upgrade.
	client.Disconnect()

	select {
	case <-upgrade2Started:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "timed out waiting for socket 2 dial")
	}

	client.Shutdown()
	releaseUpgrade()

	// Assert: WaitForShutdown returns cleanly, the newly dialed socket 2
	// is closed by the client, and OnClientConnected never fires again.
	waitDone := make(chan struct{})
	go func() {
		client.WaitForShutdown()
		close(waitDone)
	}()

	select {
	case <-waitDone:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "timed out waiting for client shutdown")
	}

	select {
	case <-conn2Closed:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "expected socket 2 to be closed on shutdown")
	}

	require.Equal(t, int32(1), connectedCount.Load())
}
