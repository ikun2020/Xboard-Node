package singbox

import (
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
)

// Reproduce subscription resets through the actual VLESS authenticator, not
// just the wrapper's user slice. Keep another user's connection open throughout.
func TestUUIDHotSync(t *testing.T) {
	const oldUUID = "11111111-1111-1111-1111-111111111111"
	const newUUID = "22222222-2222-2222-2222-222222222222"
	const stableUUID = "33333333-3333-3333-3333-333333333333"
	const freshUUID = "44444444-4444-4444-4444-444444444444"
	for _, mode := range []string{"delta", "full", "bookkeeping-ahead", "remove-add"} {
		t.Run(mode, func(t *testing.T) {
			initial := []model.UserSpec{{ID: 1, UUID: oldUUID}, {ID: 2, UUID: stableUUID}}
			s, port, dest := startUUIDHotSyncNode(t, initial)
			instance := s.box
			stable, err := dialUUIDHotSync(port, stableUUID, dest)
			if err != nil {
				t.Fatal(err)
			}
			defer stable.Close()
			old, err := dialUUIDHotSync(port, oldUUID, dest)
			if err != nil {
				t.Fatal(err)
			}
			// Successful handshakes register under the tracker lock before
			// sending their echo. Observe that registration before hot sync.
			if n := s.connTracker.ActiveCount(); n != 2 {
				t.Fatalf("expected two tracked connections before hot sync, got %d", n)
			}
			old.Close()

			rotated := model.UserSpec{ID: 1, UUID: newUUID, SpeedLimit: 12, DeviceLimit: 3}
			fresh := model.UserSpec{ID: 3, UUID: freshUUID}
			switch mode {
			case "full":
				added, removed, err := s.UpdateUsers([]model.UserSpec{rotated, initial[1], fresh})
				if err != nil || added != 2 || removed != 1 {
					t.Fatalf("UpdateUsers = (%d, %d, %v), want (2, 1, nil)", added, removed, err)
				}
			default:
				wantAdded := 2
				if mode == "bookkeeping-ahead" {
					s.mu.Lock()
					s.users = []model.UserSpec{rotated, initial[1]}
					s.mu.Unlock()
					wantAdded = 1 // Reapplying the same identity isn't a new user.
					if _, err := s.AddUsers([]model.UserSpec{rotated}); err != nil {
						t.Fatal(err)
					}
					conn, err := dialUUIDHotSync(port, newUUID, dest)
					if err != nil {
						t.Fatalf("bookkeeping ahead: inbound still has the old UUID: %v", err)
					}
					if n := s.connTracker.ActiveCount(); n != 2 {
						t.Fatalf("expected two tracked connections before the next update, got %d", n)
					}
					conn.Close()
				}
				if mode == "remove-add" {
					if n, err := s.RemoveUsers(initial[:1]); err != nil || n != 1 {
						t.Fatalf("remove = %d, %v", n, err)
					}
				}
				added, err := s.AddUsers([]model.UserSpec{rotated, fresh})
				if err != nil || added != wantAdded {
					t.Fatalf("AddUsers = (%d, %v), want (%d, nil)", added, err, wantAdded)
				}
			}
			if s.box != instance {
				t.Fatal("user update restarted the kernel")
			}
			if len(s.users) != 3 {
				t.Fatalf("duplicate user IDs: %v", s.users)
			}
			for _, id := range []string{newUUID, freshUUID, stableUUID} {
				conn, err := dialUUIDHotSync(port, id, dest)
				if err != nil {
					t.Fatalf("updated user cannot connect: %v", err)
				}
				conn.Close()
			}
			if err := echoUUIDHotSync(stable); err != nil {
				t.Fatalf("unrelated live connection interrupted: %v", err)
			}
			s.connTracker.usersMu.RLock()
			gotMap := make(map[string]int)
			for k, v := range s.connTracker.uuidMap {
				gotMap[k] = v
			}
			s.connTracker.usersMu.RUnlock()
			if !reflect.DeepEqual(gotMap, map[string]int{newUUID: 1, stableUUID: 2, freshUUID: 3, "1": 1, "2": 2, "3": 3}) {
				t.Fatalf("stale traffic attribution: %v", gotMap)
			}
			// A rejected handshake never reaches the tracker, so do not
			// mutate the authenticator again after this probe.
			if conn, err := dialUUIDHotSync(port, oldUUID, dest); err == nil {
				conn.Close()
				t.Fatal("revoked UUID can still establish a new connection")
			}
		})
	}
}

func TestAddUsersIgnoresDuplicateAndEmptyDelta(t *testing.T) {
	users := []model.UserSpec{{ID: 1, UUID: "11111111-1111-1111-1111-111111111111"}}
	s, _, _ := startUUIDHotSyncNode(t, users)
	for _, delta := range [][]model.UserSpec{users, nil} {
		if n, err := s.AddUsers(delta); n != 0 || err != nil {
			t.Fatalf("AddUsers(%v) = %d, %v, want 0, nil", delta, n, err)
		}
	}
	if !reflect.DeepEqual(s.users, users) {
		t.Fatalf("repeated update changed user bookkeeping: %v", s.users)
	}
}

func TestAddUsersFailedHotSyncKeepsBookkeeping(t *testing.T) {
	initial := []model.UserSpec{{ID: 1, UUID: "11111111-1111-1111-1111-111111111111"}}
	s, _, _ := startUUIDHotSyncNode(t, initial)
	// Make config decoding fail before any inbound update is applied.
	s.nodeConfig.Network = "invalid-transport"
	if n, err := s.AddUsers([]model.UserSpec{{ID: 2, UUID: "22222222-2222-2222-2222-222222222222"}}); err == nil || n != 0 {
		t.Fatalf("expected a failed update, got %d, %v", n, err)
	}
	if !reflect.DeepEqual(s.users, initial) {
		t.Fatalf("failed update changed bookkeeping: %v", s.users)
	}
}

func TestMergeUsersByIDDeduplicatesWithoutMutatingInputs(t *testing.T) {
	base := []model.UserSpec{{ID: 1, UUID: "old"}, {ID: 2, UUID: "stable"}}
	delta := []model.UserSpec{{ID: 1, UUID: "intermediate"}, {ID: 3, UUID: "new"}, {ID: 1, UUID: "final", SpeedLimit: 8}}
	got := mergeUsersByID(base, delta)
	want := []model.UserSpec{delta[2], base[1], delta[1]}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("merged = %v, want %v", got, want)
	}
	got[0].UUID = "changed"
	if base[0].UUID != "old" || delta[2].UUID != "final" {
		t.Fatal("merge aliases its inputs")
	}
}

func startUUIDHotSyncNode(t *testing.T, users []model.UserSpec) (*SingBox, int, *net.TCPAddr) {
	t.Helper()
	return startVLESSTransportNode(t, users, "tcp")
}

func startVLESSTransportNode(t *testing.T, users []model.UserSpec, transport string) (*SingBox, int, *net.TCPAddr) {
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
			go func() { defer conn.Close(); conn.SetDeadline(time.Now().Add(20 * time.Second)); io.Copy(conn, conn) }()
		}
	}()
	reserved, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := reserved.Addr().(*net.TCPAddr).Port
	reserved.Close()
	s := New(config.KernelConfig{Type: "singbox", LogLevel: "error"})
	nc := &model.NodeSpec{Protocol: "vless", ListenIP: "127.0.0.1", ServerPort: port, Network: transport,
		CustomRoutes: []map[string]any{{"ip_cidr": []string{"127.0.0.0/8"}, "outbound": "direct"}}}
	if err := s.Start(nc, users, kernel.TLSCert{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Stop)
	return s, port, echo.Addr().(*net.TCPAddr)
}

func dialUUIDHotSync(port int, uuid string, dest *net.TCPAddr) (net.Conn, error) {
	id, err := hex.DecodeString(strings.ReplaceAll(uuid, "-", ""))
	if err != nil {
		return nil, err
	}
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
	if err != nil {
		return nil, err
	}
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	header := append([]byte{0}, id...)
	header = append(header, 0, 1, byte(dest.Port>>8), byte(dest.Port), 1)
	header = append(header, dest.IP.To4()...)
	header = append(header, []byte("ping")...)
	if _, err = conn.Write(header); err == nil {
		var response [2]byte
		_, err = io.ReadFull(conn, response[:])
		if err == nil {
			_, err = io.CopyN(io.Discard, conn, int64(response[1]))
		}
		if err == nil {
			err = readUUIDHotSyncEcho(conn)
		}
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

func readUUIDHotSyncEcho(conn net.Conn) error {
	var got [4]byte
	if _, err := io.ReadFull(conn, got[:]); err != nil {
		return err
	}
	if string(got[:]) != "ping" {
		return fmt.Errorf("unexpected echo: %q", got)
	}
	return nil
}

func echoUUIDHotSync(conn net.Conn) error {
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte("ping")); err != nil {
		return err
	}
	return readUUIDHotSyncEcho(conn)
}
