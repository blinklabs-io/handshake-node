// Copyright (c) 2026 Blink Labs Software
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package main

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/blinklabs-io/handshake-node/hnsjson"
	"github.com/btcsuite/btclog"
	"github.com/gorilla/websocket"
)

const (
	testWSUser = "ws-user"
	testWSPass = "ws-pass"
)

// syncBuffer is a bytes.Buffer that server goroutines can log into while a
// test reads it.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// testRPCLog collects what the RPC server logs during the tests.  TestMain
// installs it before any test runs: server goroutines read rpcsLog without
// synchronization, even after their client has shut down, so it must never be
// reassigned while tests run.
var testRPCLog = &syncBuffer{}

func TestMain(m *testing.M) {
	rpcsLog = btclog.NewBackend(testRPCLog).Logger("RPCS")
	os.Exit(m.Run())
}

// rpcLogFor returns the lines of testRPCLog about the client connected through
// conn.  The server logs clients by their address.
func rpcLogFor(conn *websocket.Conn) string {
	addr := conn.LocalAddr().String()

	var lines []string
	for _, line := range strings.Split(testRPCLog.String(), "\n") {
		if strings.Contains(line, addr) {
			lines = append(lines, line)
		}
	}
	return strings.Join(lines, "\n")
}

// lastTestClientPort numbers the in-memory connections of the websocket tests
// so that each has its own client address and rpcLogFor can tell their log
// lines apart.
var lastTestClientPort atomic.Int32

// pipeListener is a net.Listener whose connections are in-memory pipes made by
// its dial method.  Unlike loopback connections, pipes let the websocket tests
// run in a synctest bubble.
type pipeListener struct {
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{
		conns:  make(chan net.Conn),
		closed: make(chan struct{}),
	}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.conns:
		return conn, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *pipeListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}
}

// dial connects to the listener through an in-memory pipe.  The server sees
// the connection coming from a distinct client address.
func (l *pipeListener) dial(ctx context.Context, _, _ string) (net.Conn,
	error) {

	port := 50000 + int(lastTestClientPort.Add(1))
	addr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}

	server, client := net.Pipe()
	select {
	case l.conns <- &addrConn{Conn: server, remoteAddr: addr}:
		return &addrConn{Conn: client, localAddr: addr}, nil
	case <-l.closed:
		_, _ = server.Close(), client.Close()
		return nil, net.ErrClosed
	case <-ctx.Done():
		_, _ = server.Close(), client.Close()
		return nil, ctx.Err()
	}
}

// addrConn reports the given local and remote addresses, when set, instead of
// those of the underlying connection.
type addrConn struct {
	net.Conn

	localAddr  net.Addr
	remoteAddr net.Addr
}

func (c *addrConn) LocalAddr() net.Addr {
	if c.localAddr != nil {
		return c.localAddr
	}
	return c.Conn.LocalAddr()
}

func (c *addrConn) RemoteAddr() net.Addr {
	if c.remoteAddr != nil {
		return c.remoteAddr
	}
	return c.Conn.RemoteAddr()
}

// wsTestServer serves the websocket endpoint of an rpcServer that has no chain
// behind it, which is enough to exercise authentication and request parsing.
type wsTestServer struct {
	listener *pipeListener

	// done receives a value each time WebsocketHandler returns.
	done chan struct{}
}

// newWSTestServer starts a websocket test server.  When authenticated is set,
// clients count as having passed HTTP Basic auth during the upgrade; otherwise
// they must send the authenticate command.
//
// It must be called in a synctest bubble so the server runs on the bubble's
// fake clock and a server that never does what a test waits for deadlocks the
// bubble, failing the test.  It replaces the package-level cfg, so tests using
// it must not run in parallel.
func newWSTestServer(t *testing.T, authenticated bool) *wsTestServer {
	t.Helper()

	originalCfg := cfg
	cfg = &config{
		RPCMaxClients:        defaultMaxRPCClients,
		RPCMaxWebsockets:     defaultMaxRPCWebsockets,
		RPCMaxConcurrentReqs: defaultMaxRPCConcurrentReqs,
	}
	t.Cleanup(func() { cfg = originalCfg })

	s := &rpcServer{authsha: testRPCAuthHash(testWSUser, testWSPass)}
	s.ntfnMgr = newWsNotificationManager(s)
	s.ntfnMgr.Start()
	t.Cleanup(func() {
		s.ntfnMgr.Shutdown()
		s.ntfnMgr.WaitForShutdown()
	})

	// Hijacked connections are not tracked by the HTTP server, so wait for
	// the handlers before the config is restored.
	var handlers sync.WaitGroup
	t.Cleanup(handlers.Wait)

	done := make(chan struct{}, 16)
	httpServer := &http.Server{Handler: http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			handlers.Add(1)
			defer handlers.Done()

			ws, err := wsUpgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			s.WebsocketHandler(ws, r.RemoteAddr, authenticated, true)
			done <- struct{}{}
		})}
	listener := newPipeListener()
	go func() { _ = httpServer.Serve(listener) }()
	t.Cleanup(func() { _ = httpServer.Close() })

	return &wsTestServer{listener: listener, done: done}
}

// dial connects a websocket client to the test server.  The connection is
// closed when the test ends.
func (ts *wsTestServer) dial(t *testing.T) *websocket.Conn {
	t.Helper()

	dialer := websocket.Dialer{NetDialContext: ts.listener.dial}
	conn, _, err := dialer.Dial("ws://handshake-node/ws", nil)
	if err != nil {
		t.Fatalf("dial websocket: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// waitDone waits for the server to finish handling a connection.  The wait is
// bounded on the bubble's fake clock so a server that never finishes fails the
// test legibly instead of deadlocking the bubble.
func (ts *wsTestServer) waitDone(t *testing.T) {
	t.Helper()

	select {
	case <-ts.done:
	case <-time.After(time.Hour):
		t.Fatal("websocket handler did not return")
	}
}

// TestWebsocketNormalCloseNotLogged checks that a client closing the
// connection with a normal close frame is not logged as a receive error.
//
// Not t.Parallel: the server swaps the package-level cfg.
func TestWebsocketNormalCloseNotLogged(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ts := newWSTestServer(t, true)
		conn := ts.dial(t)

		msg := websocket.FormatCloseMessage(
			websocket.CloseNormalClosure, "",
		)
		err := conn.WriteControl(websocket.CloseMessage, msg,
			time.Now().Add(time.Second))
		if err != nil {
			t.Fatalf("write close frame: %v", err)
		}
		ts.waitDone(t)

		log := rpcLogFor(conn)
		if !strings.Contains(log, "Disconnected websocket client") {
			t.Fatalf("client disconnect not logged: %q", log)
		}
		if strings.Contains(log, "Websocket receive error") {
			t.Fatalf("normal close logged as a receive error: %q", log)
		}
	})
}

func TestWsNotificationManagerSendersReturnAfterShutdown(t *testing.T) {
	manager := newWsNotificationManager(nil)
	close(manager.quit)
	client := &wsClient{quit: make(chan struct{})}

	tests := []struct {
		name string
		call func()
	}{
		{
			name: "block connected",
			call: func() { manager.NotifyBlockConnected(nil) },
		},
		{
			name: "block disconnected",
			call: func() { manager.NotifyBlockDisconnected(nil) },
		},
		{
			name: "mempool transaction",
			call: func() { manager.NotifyMempoolTx(nil, false) },
		},
		{
			name: "register blocks",
			call: func() { manager.RegisterBlockUpdates(client) },
		},
		{
			name: "unregister blocks",
			call: func() { manager.UnregisterBlockUpdates(client) },
		},
		{
			name: "register names",
			call: func() { manager.RegisterNameUpdates(client, nil) },
		},
		{
			name: "unregister names",
			call: func() { manager.UnregisterNameUpdates(client) },
		},
		{
			name: "register mempool transactions",
			call: func() { manager.RegisterNewMempoolTxsUpdates(client) },
		},
		{
			name: "unregister mempool transactions",
			call: func() { manager.UnregisterNewMempoolTxsUpdates(client) },
		},
		{
			name: "register spent requests",
			call: func() { manager.RegisterSpentRequests(client, nil) },
		},
		{
			name: "unregister spent request",
			call: func() { manager.UnregisterSpentRequest(client, nil) },
		},
		{
			name: "register address requests",
			call: func() { manager.RegisterTxOutAddressRequests(client, nil) },
		},
		{
			name: "unregister address request",
			call: func() { manager.UnregisterTxOutAddressRequest(client, "") },
		},
		{
			name: "remove client",
			call: func() { manager.RemoveClient(client) },
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			test.call()
		})
	}

	if manager.AddClient(client) {
		t.Fatal("client registered after manager shutdown")
	}
	if manager.enqueueNotification(struct{}{}) {
		t.Fatal("notification queued after manager shutdown")
	}
}

func TestWsClientClosedQuitOperations(t *testing.T) {
	quit := make(chan struct{})
	close(quit)
	client := &wsClient{
		serviceRequestSem: makeSemaphore(1),
		ntfnChan:          make(chan []byte, 1024),
		sendChan:          make(chan wsResponse, 1024),
		quit:              quit,
	}

	for range 1024 {
		if client.serviceRequestSem.acquire(client.quit) {
			t.Fatal("acquired service request slot after shutdown")
		}

		done := make(chan bool, 1)
		client.SendMessage([]byte("response"), done)
		select {
		case sent := <-done:
			if sent {
				t.Fatal("shutdown response reported as sent")
			}
		default:
			t.Fatal("shutdown response did not report completion")
		}

		if err := client.QueueNotification([]byte("notification")); err != ErrClientQuit {
			t.Fatalf("QueueNotification error = %v, want %v", err, ErrClientQuit)
		}
	}

	// An unread completion channel must not prevent shutdown from rejecting a
	// response.
	client.SendMessage([]byte("response"), make(chan bool))

	if len(client.serviceRequestSem) != 0 {
		t.Fatal("service request acquired a slot after shutdown")
	}
	if len(client.sendChan) != 0 {
		t.Fatal("response queued after shutdown")
	}
	if len(client.ntfnChan) != 0 {
		t.Fatal("notification queued after shutdown")
	}
}

func TestWsClientEnqueueDrain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := &wsClient{
			ntfnChan: make(chan []byte, 1),
			quit:     make(chan struct{}),
		}
		client.ntfnChan <- []byte("occupy queue")

		queueResult := make(chan error)
		go func() {
			queueResult <- client.QueueNotification([]byte("pending"))
		}()
		synctest.Wait()

		drained := false
		go func() {
			client.enqueueWg.Wait()
			drained = true
		}()
		synctest.Wait()
		if drained {
			t.Fatal("enqueue drain completed while an admitted sender was blocked")
		}

		client.Lock()
		client.disconnected = true
		close(client.quit)
		client.Unlock()
		synctest.Wait()

		if err := <-queueResult; err != ErrClientQuit {
			t.Fatalf("QueueNotification error = %v, want %v", err, ErrClientQuit)
		}
		if !drained {
			t.Fatal("enqueue drain did not wait for admitted sender")
		}
	})
}

func TestWsClientServiceRequestLifecycle(t *testing.T) {
	const method = "test-ws-client-service-request-lifecycle"
	originalHandler, hadOriginal := wsHandlers[method]
	defer func() {
		if hadOriginal {
			wsHandlers[method] = originalHandler
		} else {
			delete(wsHandlers, method)
		}
	}()

	synctest.Test(t, func(t *testing.T) {
		started := make(chan struct{})
		release := make(chan struct{})
		wsHandlers[method] = func(*wsClient, any) (any, error) {
			close(started)
			<-release
			return "done", nil
		}

		client := &wsClient{
			serviceRequestSem: makeSemaphore(1),
			sendChan:          make(chan wsResponse, 1),
			quit:              make(chan struct{}),
		}
		cmd := &parsedRPCCmd{
			jsonrpc: hnsjson.RpcVersion1,
			id:      1,
			method:  method,
		}
		if !client.serviceRequestAsync(cmd) {
			t.Fatal("service request rejected before shutdown")
		}
		<-started

		waitReturned := false
		go func() {
			client.WaitForShutdown()
			waitReturned = true
		}()
		synctest.Wait()
		if waitReturned {
			t.Fatal("shutdown completed while service request was running")
		}

		close(release)
		synctest.Wait()
		if !waitReturned {
			t.Fatal("shutdown did not complete after service request returned")
		}
		if len(client.serviceRequestSem) != 0 {
			t.Fatal("service request slot was not released")
		}
	})
}

// newQueueTestConnection returns the server end of an in-memory websocket.
func newQueueTestConnection(t *testing.T) *websocket.Conn {
	t.Helper()

	listener := newPipeListener()
	serverConn := make(chan *websocket.Conn, 1)
	httpServer := &http.Server{Handler: http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			conn, err := wsUpgrader.Upgrade(w, r, nil)
			if err == nil {
				serverConn <- conn
			}
		})}
	go func() { _ = httpServer.Serve(listener) }()
	t.Cleanup(func() { _ = httpServer.Close() })

	dialer := websocket.Dialer{NetDialContext: listener.dial}
	clientConn, _, err := dialer.Dial("ws://handshake-node/ws", nil)
	if err != nil {
		t.Fatalf("dial websocket: %v", err)
	}
	t.Cleanup(func() { _ = clientConn.Close() })
	return <-serverConn
}

// TestWsClientFullReplyQueueDisconnects checks that a client whose reply
// queue is full when a notification arrives is disconnected, rather than
// holding the notification queue handler and the manager feeding it.
func TestWsClientFullReplyQueueDisconnects(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		c := &wsClient{
			conn:     newQueueTestConnection(t),
			ntfnChan: make(chan []byte, 1),
			sendChan: make(chan wsResponse, websocketSendBufferSize),
			quit:     make(chan struct{}),
		}
		for range cap(c.sendChan) {
			c.sendChan <- wsResponse{msg: []byte("unread reply")}
		}
		c.wg.Add(1)
		go c.notificationQueueHandler()
		t.Cleanup(func() {
			c.Disconnect()
			c.wg.Wait()
		})

		if err := c.QueueNotification([]byte("notification")); err != nil {
			t.Fatalf("QueueNotification: %v", err)
		}
		synctest.Wait()

		select {
		case <-c.quit:
		default:
			t.Fatal("full reply queue did not disconnect the client")
		}
		err := c.QueueNotification([]byte("next notification"))
		if err != ErrClientQuit {
			t.Fatalf("QueueNotification error = %v, want %v", err,
				ErrClientQuit)
		}
	})
}

// authenticateRequest returns an authenticate command with the credentials of
// the websocket test server.
func authenticateRequest(jsonrpc string) string {
	return fmt.Sprintf(`{"jsonrpc":%q,"id":1,"method":"authenticate",`+
		`"params":[%q,%q]}`, jsonrpc, testWSUser, testWSPass)
}

// malformedRequest returns a request without a method whose ID is a string of
// idSize bytes.  The server answers it with an error that echoes the ID.
func malformedRequest(idSize int) string {
	return fmt.Sprintf(`{"jsonrpc":"1.0","id":"%s","params":[]}`,
		strings.Repeat("a", idSize))
}

func sendText(t *testing.T, conn *websocket.Conn, msg string) {
	t.Helper()

	err := conn.WriteMessage(websocket.TextMessage, []byte(msg))
	if err != nil {
		t.Fatalf("write message: %v", err)
	}
}

func readReply(t *testing.T, conn *websocket.Conn) string {
	t.Helper()

	_, msg, err := conn.ReadMessage()
	if err != nil {
		t.Fatalf("read reply: %v", err)
	}
	return string(msg)
}

// requireClosed checks that the server closes the connection without sending
// anything.
func requireClosed(t *testing.T, ts *wsTestServer, conn *websocket.Conn) {
	t.Helper()

	// Read before waiting for shutdown so a queued reply cannot be hidden by
	// the authentication timeout closing the connection.
	if _, msg, err := conn.ReadMessage(); err == nil {
		t.Fatalf("unexpected message %q", msg)
	}
	ts.waitDone(t)
}

// TestWebsocketUnauthenticatedReadLimit checks that a client that has not
// authenticated cannot send a message bigger than the unauthenticated limit.
//
// Not t.Parallel: the server swaps the package-level cfg.
func TestWebsocketUnauthenticatedReadLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ts := newWSTestServer(t, false)
		conn := ts.dial(t)

		// The server stops reading once the message exceeds the limit
		// and closes the connection, so the write may fail midway.
		msg := malformedRequest(websocketReadLimitUnauthenticated)
		_ = conn.WriteMessage(websocket.TextMessage, []byte(msg))
		requireClosed(t, ts, conn)
		if log := rpcLogFor(conn); !strings.Contains(log,
			"read limit exceeded") {

			t.Fatalf("read limit not enforced: %q", log)
		}
	})
}

// TestWebsocketUnauthenticatedMalformedRequest checks that a client that has
// not authenticated is disconnected without a reply when it sends a request
// without a method, so it cannot make the server queue replies.
//
// Not t.Parallel: the server swaps the package-level cfg.
func TestWebsocketUnauthenticatedMalformedRequest(t *testing.T) {
	tests := []struct {
		name string
		msg  string
	}{
		{name: "single", msg: `{"jsonrpc":"1.0","id":1}`},
		{name: "batch", msg: `[{"jsonrpc":"2.0","id":1}]`},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ts := newWSTestServer(t, false)
				conn := ts.dial(t)

				sendText(t, conn, test.msg)
				requireClosed(t, ts, conn)
			})
		})
	}
}

// TestWebsocketUnauthenticatedNullRequest checks that a null request is
// rejected without panicking before authentication, including in a batch.
//
// Not t.Parallel: the server swaps the package-level cfg.
func TestWebsocketUnauthenticatedNullRequest(t *testing.T) {
	for _, msg := range []string{"null", "[null]"} {
		t.Run(msg, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ts := newWSTestServer(t, false)
				conn := ts.dial(t)

				sendText(t, conn, msg)
				requireClosed(t, ts, conn)
			})
		})
	}
}

// TestWebsocketUnauthenticatedInvalidScriptPubKey checks that invalid
// registered command parameters are rejected before authentication.
//
// Not t.Parallel: the server swaps the package-level cfg.
func TestWebsocketUnauthenticatedInvalidScriptPubKey(t *testing.T) {
	request := `{"jsonrpc":"1.0","id":1,"method":"importmulti",` +
		`"params":[[{"scriptPubKey":{}}]]}`
	for _, msg := range []string{request, "[" + request + "]"} {
		t.Run(msg, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ts := newWSTestServer(t, false)
				conn := ts.dial(t)

				sendText(t, conn, msg)
				requireClosed(t, ts, conn)
			})
		})
	}
}

// TestWebsocketUnauthenticatedNullTemplate checks the getblocktemplate
// null-parameter path through command parsing.
//
// Not t.Parallel: the server swaps the package-level cfg.
func TestWebsocketUnauthenticatedNullTemplate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ts := newWSTestServer(t, false)
		conn := ts.dial(t)

		sendText(t, conn, `{"jsonrpc":"1.0","id":1,`+
			`"method":"getblocktemplate","params":[null]}`)
		requireClosed(t, ts, conn)
	})
}

// TestWebsocketAuthTimeout checks that a client that does not authenticate is
// disconnected once the authentication timeout expires.
//
// Not t.Parallel: the server swaps the package-level cfg.
func TestWebsocketAuthTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ts := newWSTestServer(t, false)
		conn := ts.dial(t)

		start := time.Now()
		requireClosed(t, ts, conn)
		if got := time.Since(start); got != websocketAuthTimeout {
			t.Fatalf("disconnected after %v, want %v", got,
				websocketAuthTimeout)
		}
	})
}

// TestWebsocketAuthenticate checks that a client that authenticates with the
// authenticate command, alone or in a batch, stays connected past the
// authentication timeout and may then send messages bigger than the
// unauthenticated limit.
//
// Not t.Parallel: the server swaps the package-level cfg.
func TestWebsocketAuthenticate(t *testing.T) {
	tests := []struct {
		name string
		msg  string
	}{
		{name: "single", msg: authenticateRequest("1.0")},
		{name: "batch", msg: "[" + authenticateRequest("2.0") + "]"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ts := newWSTestServer(t, false)
				conn := ts.dial(t)

				sendText(t, conn, test.msg)
				if reply := readReply(t, conn); strings.Contains(
					reply, `"code"`) {

					t.Fatalf("authenticate failed: %s", reply)
				}

				time.Sleep(2 * websocketAuthTimeout)
				sendText(t, conn, malformedRequest(1<<20))
				if reply := readReply(t, conn); !strings.Contains(
					reply, "Invalid request: malformed") {

					t.Fatalf("unexpected reply: %.100s", reply)
				}
			})
		})
	}
}

// TestWebsocketHTTPAuthenticated checks that a client that authenticated
// during the HTTP upgrade has no authentication timeout and may send messages
// bigger than the unauthenticated limit right away.
//
// Not t.Parallel: the server swaps the package-level cfg.
func TestWebsocketHTTPAuthenticated(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ts := newWSTestServer(t, true)
		conn := ts.dial(t)

		time.Sleep(2 * websocketAuthTimeout)
		sendText(t, conn, malformedRequest(1<<20))
		if reply := readReply(t, conn); !strings.Contains(reply,
			"Invalid request: malformed") {

			t.Fatalf("unexpected reply: %.100s", reply)
		}
	})
}

// TestWebsocketWriteTimeout checks that an authenticated client that stops
// reading is disconnected once a write to it times out.
//
// Not t.Parallel: the server swaps the package-level cfg.
func TestWebsocketWriteTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ts := newWSTestServer(t, true)
		conn := ts.dial(t)

		// The client never reads the reply, so writing it blocks until
		// the write times out.
		start := time.Now()
		sendText(t, conn, malformedRequest(1))
		ts.waitDone(t)
		if got := time.Since(start); got != websocketWriteTimeout {
			t.Fatalf("disconnected after %v, want %v", got,
				websocketWriteTimeout)
		}
	})
}

// TestWebsocketAuthenticatedReadLimit checks that both authentication paths
// leave the client under the RPC request size limit: an ordinary large message
// is accepted and one over the limit closes the connection.
//
// Not t.Parallel: the server swaps the package-level cfg.
func TestWebsocketAuthenticatedReadLimit(t *testing.T) {
	for _, basicAuth := range []bool{false, true} {
		name := "in-band"
		if basicAuth {
			name = "basic"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ts := newWSTestServer(t, basicAuth)
				conn := ts.dial(t)
				if !basicAuth {
					sendText(t, conn, authenticateRequest("1.0"))
					if reply := readReply(t, conn); strings.Contains(
						reply, `"code"`) {

						t.Fatalf("authenticate failed: %s", reply)
					}
				}

				sendText(t, conn, malformedRequest(1<<20))
				if reply := readReply(t, conn); !strings.Contains(
					reply, "Invalid request: malformed") {

					t.Fatalf("unexpected reply: %.100s", reply)
				}

				oversize := `{"jsonrpc":"1.0","id":1,"params":[],` +
					`"padding":"` +
					strings.Repeat("a", maxRPCRequestSize) + `"}`
				_ = conn.WriteMessage(websocket.TextMessage,
					[]byte(oversize))
				requireClosed(t, ts, conn)
				if log := rpcLogFor(conn); !strings.Contains(log,
					"read limit exceeded") {

					t.Fatalf("read limit not enforced: %q", log)
				}
			})
		})
	}
}
