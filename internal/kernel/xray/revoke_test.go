package xray

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/model"
	xrayCore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"
)

func TestXrayCloseUserConnections(t *testing.T) {
	user := model.UserSpec{ID: 1, UUID: rotationOldUUID}
	kept := model.UserSpec{ID: 2, UUID: rotationOtherUUID}
	target := rotationEchoServer(t)
	x, addr := newRotationXray(t, []model.UserSpec{user, kept})
	live := requireRotationEcho(t, addr, user.UUID, target)
	other := requireRotationEcho(t, addr, kept.UUID, target)
	if err := x.CloseUserConnections(context.Background(), user.UUID); err != nil {
		t.Fatal(err)
	}
	if connEchoes(live) || !connEchoes(other) {
		t.Fatal("force-close missed the target user or interrupted another user")
	}
}

// Removing a user from the inbound only blocks new VLESS handshakes. A user
// removed for exhausted traffic, expiry or a ban must also lose connections
// that already authenticated, including mux sub-streams opened later on an
// authenticated mux connection. Otherwise they keep using the node.

func TestXrayRemovedUserLosesExistingConnection(t *testing.T) {
	removed := model.UserSpec{ID: 1, UUID: rotationOldUUID}
	kept := model.UserSpec{ID: 2, UUID: rotationOtherUUID}
	target := rotationEchoServer(t)
	x, addr := newRotationXray(t, []model.UserSpec{removed, kept})
	removedConn := requireRotationEcho(t, addr, removed.UUID, target)
	keptConn := requireRotationEcho(t, addr, kept.UUID, target)

	if _, err := x.RemoveUsers([]model.UserSpec{{ID: removed.ID}}); err != nil {
		t.Fatalf("RemoveUsers() error = %v", err)
	}

	if connEchoes(removedConn) {
		t.Error("removed user's existing connection still relays traffic")
	}
	if !connEchoes(keptConn) {
		t.Error("remaining user's existing connection was disrupted")
	}
}

func TestXrayRemovedUserLosesMuxSession(t *testing.T) {
	removed := model.UserSpec{ID: 1, UUID: rotationOldUUID}
	kept := model.UserSpec{ID: 2, UUID: rotationOtherUUID}
	target := rotationEchoServer(t)
	x, addr := newRotationXray(t, []model.UserSpec{removed, kept})
	removedMux := startMuxClient(t, addr, removed.UUID, target)
	keptMux := startMuxClient(t, addr, kept.UUID, target)

	existing := dialThrough(t, removedMux)
	keptExisting := dialThrough(t, keptMux)

	if _, err := x.RemoveUsers([]model.UserSpec{{ID: removed.ID}}); err != nil {
		t.Fatalf("RemoveUsers() error = %v", err)
	}

	if connEchoes(existing) {
		t.Error("removed user's existing mux sub-stream still relays traffic")
	}
	if c, err := net.DialTimeout("tcp", removedMux, time.Second); err == nil {
		defer c.Close()
		if connEchoes(c) {
			t.Error("removed user opened a new sub-stream on the authenticated mux connection")
		}
	}

	if !connEchoes(keptExisting) {
		t.Error("remaining user's existing mux sub-stream was disrupted")
	}
	dialThrough(t, keptMux)
}

func TestXrayLastUserRevokesIdleMuxAndCanRenew(t *testing.T) {
	user := model.UserSpec{ID: 1, UUID: rotationOldUUID}
	target := rotationEchoServer(t)
	x, addr := newRotationXray(t, []model.UserSpec{user})
	relay, parentClosed := observeSingleMuxConnection(t, addr)
	oldMux := startMuxClient(t, relay, user.UUID, target)
	dialThrough(t, oldMux).Close()

	// Wait until the last sub-stream has gone, leaving only the parent.
	deadline := time.Now().Add(2 * time.Second)
	for x.limitDispatcher.connCount.Load() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("mux sub-stream did not close")
		}
		time.Sleep(5 * time.Millisecond)
	}
	active := requireRotationEcho(t, addr, user.UUID, target)
	select {
	case <-parentClosed:
		t.Fatal("mux transport closed before the user was revoked")
	default:
	}
	if _, removed, err := x.UpdateUsers([]model.UserSpec{}); err != nil || removed != 1 {
		t.Fatalf("clear user list: removed=%d err=%v", removed, err)
	}
	active.SetReadDeadline(time.Now().Add(2 * time.Second))
	var b [1]byte
	if n, err := active.Read(b[:]); n != 0 || err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("active VLESS connection did not close: n=%d err=%v", n, err)
	}
	select {
	case <-parentClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("revocation left the idle VLESS mux transport open")
	}
	if conn, err := openRotationEcho(addr, user.UUID, target); err == nil {
		conn.Close()
		t.Fatal("VLESS accepted a fresh login with an empty user list")
	}
	if added, _, err := x.UpdateUsers([]model.UserSpec{user}); err != nil || added != 1 {
		t.Fatalf("restore user: added=%d err=%v", added, err)
	}
	freshMux := startMuxClient(t, addr, user.UUID, target)
	dialThrough(t, freshMux)
}

func TestXrayStopReleasesPortForRenewal(t *testing.T) {
	user := model.UserSpec{ID: 1, UUID: rotationOldUUID}
	users := []model.UserSpec{user}
	x, addr := newRotationXray(t, users)
	node, cert := x.nodeConfig, x.tls
	target := rotationEchoServer(t)
	requireRotationEcho(t, addr, user.UUID, target)
	if _, _, err := x.UpdateUsers([]model.UserSpec{}); err != nil {
		t.Fatal(err)
	}
	x.Stop()
	// A successful restart alone can mask the race because Xray retries bind.
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("VLESS listener still held after Stop returned: %v", err)
	}
	ln.Close()
	if err := x.Start(node, users, cert); err != nil {
		t.Fatalf("restore Xray on original port: %v", err)
	}
	requireRotationEcho(t, addr, user.UUID, target)
}

// Observe EOF on one real VLESS transport. Closing the listener on accept
// prevents Xray's mux client from silently reconnecting on a different socket.
func observeSingleMuxConnection(t *testing.T, server string) (string, <-chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		client, err := ln.Accept()
		if err != nil {
			return
		}
		ln.Close()
		defer client.Close()
		upstream, err := net.DialTimeout("tcp", server, time.Second)
		if err != nil {
			return
		}
		defer upstream.Close()
		go func() {
			io.Copy(upstream, client)
			upstream.(*net.TCPConn).CloseWrite()
		}()
		io.Copy(client, upstream)
	}()
	return ln.Addr().String(), closed
}

// startMuxClient runs an Xray client whose local tunnel inbound forwards to
// target through a mux-enabled VLESS outbound, so every local connection is a
// sub-stream of one authenticated VLESS connection. It returns the local
// address.
func startMuxClient(t *testing.T, server, uuid, target string) string {
	t.Helper()
	reservation, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	local := reservation.Addr().(*net.TCPAddr)
	reservation.Close()
	serverHost, serverPort, _ := net.SplitHostPort(server)
	targetHost, targetPort, _ := net.SplitHostPort(target)

	cfg := fmt.Sprintf(`{
		"log": {"loglevel": "error"},
		"inbounds": [{"listen": "127.0.0.1", "port": %d, "protocol": "dokodemo-door",
			"settings": {"address": %q, "port": %s, "network": "tcp"}}],
		"outbounds": [{"protocol": "vless",
			"settings": {"vnext": [{"address": %q, "port": %s, "users": [{"id": %q, "encryption": "none"}]}]},
			"mux": {"enabled": true, "concurrency": 8}}]
	}`, local.Port, targetHost, targetPort, serverHost, serverPort, uuid)
	pb, err := serial.LoadJSONConfig(strings.NewReader(cfg))
	if err != nil {
		t.Fatalf("parse client config: %v", err)
	}
	// Instance creation swaps the global dispatcher hook; keep it serialised
	// with the kernel's own captures.
	xrayCreationMu.Lock()
	client, err := xrayCore.New(pb)
	xrayCreationMu.Unlock()
	if err != nil {
		t.Fatalf("create client: %v", err)
	}
	if err := client.Start(); err != nil {
		t.Fatalf("start client: %v", err)
	}
	t.Cleanup(func() { client.Close() })
	return local.String()
}

// dialThrough opens a sub-stream through the mux client and requires it to relay.
func dialThrough(t *testing.T, local string) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", local, time.Second)
	if err != nil {
		t.Fatalf("dial mux client: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	if !connEchoes(c) {
		t.Fatal("sub-stream did not relay traffic")
	}
	return c
}

// connEchoes reports whether a round trip through c reaches the echo server.
func connEchoes(c net.Conn) bool {
	payload := []byte("revoke-probe")
	c.SetDeadline(time.Now().Add(2 * time.Second))
	defer c.SetDeadline(time.Time{})
	if _, err := c.Write(payload); err != nil {
		return false
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(c, got); err != nil {
		return false
	}
	return bytes.Equal(got, payload)
}
