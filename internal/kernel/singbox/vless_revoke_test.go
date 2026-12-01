package singbox

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/gofrs/uuid/v5"
	"github.com/sagernet/sing-box/transport/v2raygrpc"
	"github.com/sagernet/sing-vmess"
	"github.com/sagernet/sing-vmess/vless"
	"github.com/sagernet/sing/common/logger"
	singM "github.com/sagernet/sing/common/metadata"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/mux"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

func TestVLESSRevocationOnSharedGRPCTransport(t *testing.T) {
	users := []model.UserSpec{
		{ID: 1, UUID: "11111111-1111-1111-1111-111111111111"},
		{ID: 2, UUID: "22222222-2222-2222-2222-222222222222"},
	}
	s, port, target := startVLESSTransportNode(t, users, "grpc")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var sockets atomic.Int32
	client, err := grpc.NewClient(fmt.Sprintf("passthrough:///127.0.0.1:%d", port),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, address string) (net.Conn, error) {
			sockets.Add(1)
			return (&net.Dialer{}).DialContext(ctx, "tcp", address)
		}))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	gun := v2raygrpc.NewGunServiceClient(client).(v2raygrpc.GunServiceCustomNameClient)
	dial := func(user string) net.Conn {
		t.Helper()
		streamCtx, stop := context.WithCancelCause(ctx)
		t.Cleanup(func() { stop(nil) })
		rpc, err := gun.TunCustomName(streamCtx, "")
		if err != nil {
			t.Fatal(err)
		}
		raw := v2raygrpc.NewGRPCConn(rpc, stop)
		vc, err := vless.NewClient(user, "", logger.NOP())
		if err != nil {
			t.Fatal(err)
		}
		conn, err := vc.DialConn(raw, singM.ParseSocksaddr(target.String()))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		if err := echoUUIDHotSync(conn); err != nil {
			t.Fatal(err)
		}
		return conn
	}
	old, kept := dial(users[0].UUID), dial(users[1].UUID)
	if _, _, err := s.UpdateUsers(users[1:]); err != nil {
		t.Fatal(err)
	}
	var one [1]byte
	if _, err := old.Read(one[:]); !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
		t.Fatalf("gRPC stream did not close: %v", err)
	}
	if err := echoUUIDHotSync(kept); err != nil {
		t.Fatalf("other gRPC stream was disrupted: %v", err)
	}
	if _, _, err := s.UpdateUsers(users); err != nil {
		t.Fatal(err)
	}
	dial(users[0].UUID)
	if got := sockets.Load(); got != 1 {
		t.Fatalf("opened %d TCP connections, want one shared HTTP/2 connection", got)
	}
}

func TestVLESSRevocationClosesMuxTransport(t *testing.T) {
	user := model.UserSpec{ID: 1, UUID: "11111111-1111-1111-1111-111111111111"}
	other := model.UserSpec{ID: 2, UUID: "22222222-2222-2222-2222-222222222222"}
	for _, remaining := range [][]model.UserSpec{{}, {other}} {
		t.Run(fmt.Sprintf("remaining=%d", len(remaining)), func(t *testing.T) {
			users := append([]model.UserSpec{user}, remaining...)
			s, port, target := startUUIDHotSyncNode(t, users)
			socket, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer socket.Close()
			socket.SetDeadline(time.Now().Add(3 * time.Second))
			// Keep the actual Mux.Cool transport, without any reconnecting client pool.
			session := vless.NewConn(socket, uuid.Must(uuid.FromString(user.UUID)), vmess.CommandMux, singM.Socksaddr{}, "")
			dest := xnet.TCPDestination(xnet.IPAddress(target.IP), xnet.Port(target.Port))
			stream := mux.NewWriter(1, dest, buf.NewWriter(session), protocol.TransferTypeStream, [8]byte{}, nil)
			payload := buf.New()
			payload.WriteString("ping")
			if err := stream.WriteMultiBuffer(buf.MultiBuffer{payload}); err != nil {
				t.Fatal(err)
			}
			var reply mux.FrameMetadata
			if err := reply.Unmarshal(session, false); err != nil || reply.SessionID != 1 || !reply.Option.Has(mux.OptionData) {
				t.Fatalf("unexpected mux response %+v, %v", reply, err)
			}
			var n uint16
			if err := binary.Read(session, binary.BigEndian, &n); err != nil || n != 4 {
				t.Fatalf("unexpected echo size %d, %v", n, err)
			}
			if err := readUUIDHotSyncEcho(session); err != nil {
				t.Fatal(err)
			}
			if _, _, err := s.UpdateUsers(remaining); err != nil {
				t.Fatal(err)
			}
			// Require EOF on the authenticated transport itself. A timeout
			// or an isolated stream-close frame would allow session reuse.
			if err := reply.Unmarshal(session, false); !errors.Is(err, io.EOF) {
				t.Fatalf("old VLESS mux transport still open after revocation: %v", err)
			}
			if _, _, err := s.UpdateUsers(users); err != nil {
				t.Fatal(err)
			}
			second := mux.NewWriter(2, dest, buf.NewWriter(session), protocol.TransferTypeStream, [8]byte{}, nil)
			if err := second.WriteMultiBuffer(nil); err == nil {
				// Some TCP stacks reset a socket written after its peer's FIN.
				if err := reply.Unmarshal(session, false); err == nil {
					t.Fatal("old VLESS mux transport accepted a stream after renewal")
				}
			}
			fresh, err := dialUUIDHotSync(port, user.UUID, target)
			if err != nil {
				t.Fatalf("renewed VLESS user cannot authenticate: %v", err)
			}
			fresh.Close()
		})
	}
}
