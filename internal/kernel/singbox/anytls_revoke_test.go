package singbox

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/anytls/sing-anytls/padding"
	"github.com/anytls/sing-anytls/session"
	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	singLog "github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/atomic"
	singM "github.com/sagernet/sing/common/metadata"
)

// Use an explicit AnyTLS session, not a reconnecting client pool: opening a
// stream after revocation must exercise the very same authenticated session.
func TestAnyTLSRemovedUserCannotReuseSession(t *testing.T) {
	for _, mode := range []string{"delta", "full", "empty", "rotate"} {
		t.Run(mode, func(t *testing.T) {
			removed := model.UserSpec{ID: 1, UUID: "11111111-1111-1111-1111-111111111111"}
			kept := model.UserSpec{ID: 2, UUID: "22222222-2222-2222-2222-222222222222"}
			s, addr, target := startAnyTLSRevokeNode(t, []model.UserSpec{removed, kept})
			instance := s.box
			oldSession := newAnyTLSRevokeSession(t, addr, removed.UUID)
			keptSession := newAnyTLSRevokeSession(t, addr, kept.UUID)
			old := requireAnyTLSRevokeStream(t, oldSession, target)
			other := requireAnyTLSRevokeStream(t, keptSession, target)
			// Complete a TLS handshake without opening a single mux stream.
			// Clearing the entire list must retire even this transport.
			var idle net.Conn
			if mode == "empty" {
				idle = dialAnyTLSRevoke(t, addr, removed.UUID)
			}

			var err error
			switch mode {
			case "delta":
				_, err = s.RemoveUsers([]model.UserSpec{{ID: removed.ID}})
			case "full":
				_, _, err = s.UpdateUsers([]model.UserSpec{kept})
			case "empty":
				_, _, err = s.UpdateUsers([]model.UserSpec{})
			case "rotate":
				_, err = s.AddUsers([]model.UserSpec{{ID: removed.ID, UUID: "33333333-3333-3333-3333-333333333333"}})
			}
			if err != nil {
				t.Fatal(err)
			}
			requireAnyTLSRevokeClose(t, old, "removed user's existing stream")
			if stream, err := openAnyTLSRevokeStream(oldSession, target); err == nil {
				defer stream.Close()
				requireAnyTLSRevokeClose(t, stream, "new stream on the removed user's old session")
			} else if !oldSession.IsClosed() || !isAnyTLSRevokeClose(err) {
				t.Fatalf("old session did not explicitly reject the new stream: %v", err)
			}
			// An invalid credential is rejected before the mux protocol starts.
			// Read the close directly over TLS, without racing a client stream
			// write against the AnyTLS receive loop shutting that session down.
			fresh := dialAnyTLSRevoke(t, addr, removed.UUID)
			requireAnyTLSRevokeClose(t, fresh, "connection using a revoked credential")
			if mode != "empty" {
				if err := echoUUIDHotSync(other); err != nil {
					t.Fatalf("remaining user's stream was interrupted: %v", err)
				}
				requireAnyTLSRevokeStream(t, keptSession, target)
			} else {
				requireAnyTLSRevokeClose(t, other, "other user's stream after clearing the user list")
				requireAnyTLSRevokeClose(t, idle, "idle transport after clearing the user list")
			}

			// Restoring eligibility must work without restarting the node.
			if _, err := s.AddUsers([]model.UserSpec{removed, kept}); err != nil {
				t.Fatal(err)
			}
			requireAnyTLSRevokeStream(t, newAnyTLSRevokeSession(t, addr, removed.UUID), target)
			if !oldSession.IsClosed() {
				t.Fatal("restoring the same credential left the old authenticated session open")
			}
			if stream, err := oldSession.OpenStream(); err == nil {
				stream.Close()
				t.Fatal("renewed user opened a stream without reauthenticating")
			}
			if s.box != instance {
				t.Fatal("user update restarted the kernel")
			}
		})
	}
}

func startAnyTLSRevokeNode(t *testing.T, users []model.UserSpec) (*SingBox, string, singM.Socksaddr) {
	t.Helper()
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { echo.Close() })
	go func() {
		for {
			conn, err := echo.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(30 * time.Second))
				io.Copy(conn, conn)
			}()
		}
	}()
	reserved, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := reserved.Addr().(*net.TCPAddr).Port
	reserved.Close()
	s := New(config.KernelConfig{Type: "singbox", LogLevel: "error"})
	nc := &model.NodeSpec{Protocol: "anytls", ListenIP: "127.0.0.1", ServerPort: port, TLS: 1,
		CustomRoutes: []map[string]any{{"ip_cidr": []string{"127.0.0.0/8"}, "outbound": "direct"}}}
	if err := s.Start(nc, users, anyTLSRevokeCert(t)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Stop)
	return s, fmt.Sprintf("127.0.0.1:%d", port), singM.ParseSocksaddr(echo.Addr().String())
}

func anyTLSRevokeCert(t *testing.T) kernel.TLSCert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return kernel.TLSCert{CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		KeyPEM: pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})}
}

func dialAnyTLSRevoke(t *testing.T, addr, password string) net.Conn {
	t.Helper()
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", addr,
		&tls.Config{InsecureSkipVerify: true}) // Local test certificate only.
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	hash := sha256.Sum256([]byte(password))
	if _, err := conn.Write(append(hash[:], 0, 0)); err != nil {
		t.Fatal(err)
	}
	return conn
}

type anyTLSRevokeSession struct {
	*session.Session
	transport *anyTLSRevokeTransport
}

// sing-anytls v0.0.11 can update a client's stream close state concurrently
// with Write. Hold a rejection response until the destination write that
// caused it has finished. A blocked socket read does not hold the mutex.
type anyTLSRevokeTransport struct {
	net.Conn
	replyMu sync.Mutex
}

func (c *anyTLSRevokeTransport) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.replyMu.Lock()
	c.replyMu.Unlock()
	return n, err
}

func newAnyTLSRevokeSession(t *testing.T, addr, password string) *anyTLSRevokeSession {
	t.Helper()
	transport := &anyTLSRevokeTransport{Conn: dialAnyTLSRevoke(t, addr, password)}
	var scheme atomic.TypedValue[*padding.PaddingFactory]
	padding.UpdatePaddingScheme(padding.DefaultPaddingScheme, &scheme)
	s := session.NewClientSession(transport, &scheme, singLog.NewNOPFactory().Logger())
	s.Run()
	t.Cleanup(func() { s.Close() })
	return &anyTLSRevokeSession{Session: s, transport: transport}
}

func openAnyTLSRevokeStream(s *anyTLSRevokeSession, target singM.Socksaddr) (net.Conn, error) {
	s.transport.replyMu.Lock()
	defer s.transport.replyMu.Unlock()
	stream, err := s.OpenStream()
	if err != nil {
		return nil, err
	}
	stream.SetDeadline(time.Now().Add(3 * time.Second))
	if err := singM.SocksaddrSerializer.WriteAddrPort(stream, target); err != nil {
		stream.Close()
		return nil, err
	}
	return stream, nil
}

func requireAnyTLSRevokeStream(t *testing.T, s *anyTLSRevokeSession, target singM.Socksaddr) net.Conn {
	t.Helper()
	stream, err := openAnyTLSRevokeStream(s, target)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stream.Close() })
	if err := echoUUIDHotSync(stream); err != nil {
		t.Fatalf("AnyTLS echo failed: %v", err)
	}
	return stream
}

func requireAnyTLSRevokeClose(t *testing.T, conn net.Conn, subject string) {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		if isAnyTLSRevokeClose(err) {
			return // The receive loop has already observed the close.
		}
		t.Fatalf("set read deadline for %s: %v", subject, err)
	}
	var data [1]byte
	if n, err := conn.Read(data[:]); n != 0 || !isAnyTLSRevokeClose(err) {
		t.Fatalf("%s did not close: read %d byte(s), error %v", subject, n, err)
	}
}

func isAnyTLSRevokeClose(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe) || errors.Is(err, net.ErrClosed)
}
