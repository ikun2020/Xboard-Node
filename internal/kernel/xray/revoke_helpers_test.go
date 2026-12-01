package xray

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/proxy/vless/encoding"
)

const rotationOldUUID = "11111111-1111-4111-8111-111111111111"
const rotationNewUUID = "33333333-3333-4333-8333-333333333333"
const rotationOtherUUID = "22222222-2222-4222-8222-222222222222"

func newRotationXray(t *testing.T, users []model.UserSpec) (*Xray, string) {
	t.Helper()
	reservation, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := reservation.Addr().String()
	port := reservation.Addr().(*net.TCPAddr).Port
	reservation.Close()
	x := New(config.KernelConfig{Type: "xray", LogLevel: "error", CustomRoute: []map[string]any{{"type": "field", "ip": []string{"127.0.0.1/32"}, "outboundTag": "direct"}}})
	nc := &model.NodeSpec{Protocol: "vless", ListenIP: "127.0.0.1", ServerPort: port, Network: "tcp"}
	if err := x.Start(nc, users, kernel.TLSCert{}); err != nil {
		t.Fatalf("start VLESS: %v", err)
	}
	t.Cleanup(x.Stop)
	return x, addr
}

func rotationEchoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); c.SetDeadline(time.Now().Add(5 * time.Second)); io.Copy(c, c) }()
		}
	}()
	return ln.Addr().String()
}

func openRotationEcho(addr, credential, target string) (net.Conn, error) {
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (net.Conn, error) { c.Close(); return nil, err }
	c.SetDeadline(time.Now().Add(2 * time.Second))
	host, portString, err := net.SplitHostPort(target)
	if err != nil {
		return fail(err)
	}
	port, err := strconv.Atoi(portString)
	if err != nil {
		return fail(err)
	}
	u, err := toMemoryUser("vless", &model.NodeSpec{Protocol: "vless"}, model.UserSpec{ID: 1, UUID: credential})
	if err != nil {
		return fail(err)
	}
	request := &protocol.RequestHeader{Version: 0, Command: protocol.RequestCommandTCP, Address: xnet.ParseAddress(host), Port: xnet.Port(port), User: u}
	if err := encoding.EncodeRequestHeader(c, request, &encoding.Addons{}); err != nil {
		return fail(err)
	}
	payload := []byte("uuid-rotation-probe")
	if _, err := c.Write(payload); err != nil {
		return fail(err)
	}
	if _, err := encoding.DecodeResponseHeader(c, request); err != nil {
		return fail(err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(c, got); err != nil {
		return fail(err)
	}
	if !bytes.Equal(got, payload) {
		return fail(fmt.Errorf("unexpected echo %q", got))
	}
	return c, nil
}

func requireRotationEcho(t *testing.T, addr, credential, target string) net.Conn {
	t.Helper()
	c, err := openRotationEcho(addr, credential, target)
	if err != nil {
		t.Fatalf("VLESS credential should work: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}
