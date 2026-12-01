package controlplane

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/cedar2025/xboard-node/internal/config"
	panelapi "github.com/cedar2025/xboard-node/internal/panel"
)

func TestMachineUserPollKeepsETagAfterMalformedSnapshot(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v2/server/user" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		n := requests.Add(1)
		if n > 1 && r.Header.Get("If-None-Match") != `"empty"` {
			t.Errorf("request %d lost valid ETag", n)
		}
		switch n {
		case 1:
			w.Header().Set("ETag", `"empty"`)
			_, _ = w.Write([]byte(`{"users":[]}`))
		case 2, 3, 4, 5:
			w.Header().Set("ETag", `"bad"`)
			_, _ = w.Write([]byte([]string{`{}`, `{"users":null}`, `{"users":{}}`, `{"users":[{}]}`}[n-2]))
		default:
			w.WriteHeader(http.StatusNotModified)
		}
	}))
	defer server.Close()
	client := panelapi.NewClient(config.PanelConfig{URL: server.URL, MachineID: 1, NodeID: 9})
	cp := NewMachinePanelControlPlane(client, config.KernelConfig{}, nil, nil)
	for n := 1; n <= 6; n++ {
		users, err := cp.pollUsers()
		if n >= 2 && n <= 5 {
			if err == nil {
				t.Fatalf("request %d accepted malformed response", n)
			}
			continue
		}
		if err != nil || len(users) != 0 || (users == nil) != (n == 6) {
			t.Fatalf("request %d: got %#v, %v", n, users, err)
		}
	}
}

func TestMachineUserPollValidatesAfterWSPush(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := requests.Add(1)
		etag := r.Header.Get("If-None-Match")
		if n <= 4 && etag != "" {
			t.Errorf("request %d reused pre-push ETag %s", n, etag)
		}
		if n > 4 && etag != `"empty"` {
			t.Errorf("request %d should be conditional, got ETag %q", n, etag)
		}
		switch n {
		case 1, 3, 6:
			w.Header().Set("ETag", `"active"`)
			_, _ = w.Write([]byte(`{"users":[{"id":1,"uuid":"one"}]}`))
		case 4:
			w.Header().Set("ETag", `"empty"`)
			_, _ = w.Write([]byte(`{"users":[]}`))
		default:
			w.WriteHeader(http.StatusNotModified)
		}
	}))
	defer server.Close()
	client := panelapi.NewClient(config.PanelConfig{URL: server.URL, MachineID: 1, NodeID: 9})
	cp := NewMachinePanelControlPlane(client, config.KernelConfig{}, nil, nil)
	mb := NewNodeMailbox()
	cp.mailbox = mb
	users, err := cp.pollUsers()
	if err != nil || len(users) != 1 {
		t.Fatalf("baseline: %+v, %v", users, err)
	}
	mb.SeedBaseline(users, nil)
	mb.MarkReady()
	remove := Event{Type: EventSyncUserDelta, DeltaAction: "remove", DeltaUsers: users}
	mb.Apply(remove)
	if users, err := cp.pollUsers(); err == nil || users != nil {
		t.Fatalf("unsolicited 304 returned cached users: %+v, %v", users, err)
	}
	revision := mb.UserRevision()
	stale, err := cp.pollUsers()
	if err != nil || len(stale) != 1 {
		t.Fatalf("stale response: %+v, %v", stale, err)
	}
	mb.Apply(remove)
	if mb.ApplyPolledUsers(revision, stale) {
		t.Fatal("accepted response older than latest push")
	}
	empty, err := cp.pollUsers()
	if err != nil || empty == nil || len(empty) != 0 || !mb.ApplyPolledUsers(mb.UserRevision(), empty) {
		t.Fatalf("failed to confirm empty baseline: %+v, %v", empty, err)
	}
	if users, err := cp.pollUsers(); users != nil || err != nil {
		t.Fatalf("ordinary 304 produced an update: %+v, %v", users, err)
	}
	if active, err := cp.pollUsers(); err != nil || len(active) != 1 || !mb.ApplyPolledUsers(mb.UserRevision(), active) {
		t.Fatalf("REST-only renewal failed: %+v, %v", active, err)
	}
}

func TestPanelControlPlaneInitialRejectsInvalidCustomOutbounds(t *testing.T) {
	server := newPanelTestServer(`{"protocol":"shadowsocks","server_port":8388,"custom_outbounds":[{"tag":"proxy","protocol":"socks","proxy_tag":"missing","settings":{"server":"2.2.2.2","server_port":1080}}]}`)
	defer server.Close()

	cp := NewPanelControlPlane(config.PanelConfig{URL: server.URL, Token: "token", NodeID: 1}, config.WSConfig{}, config.KernelConfig{Type: "singbox"})
	_, err := cp.Initial(context.Background(), nil, nil, nil)
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !strings.Contains(err.Error(), `initial config normalize: validate custom outbounds: custom_outbounds[0].proxy_tag references unknown outbound "missing"`) {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestPanelControlPlanePollRejectsInvalidCustomOutbounds(t *testing.T) {
	server := newPanelTestServer(`{"protocol":"shadowsocks","server_port":8388,"custom_outbounds":[{"tag":"proxy","protocol":"socks","proxy_tag":"missing","settings":{"server":"2.2.2.2","server_port":1080}}]}`)
	defer server.Close()

	cp := NewPanelControlPlane(config.PanelConfig{URL: server.URL, Token: "token", NodeID: 1}, config.WSConfig{}, config.KernelConfig{Type: "singbox"})
	_, err := cp.Poll(context.Background())
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !strings.Contains(err.Error(), `poll config normalize: validate custom outbounds: custom_outbounds[0].proxy_tag references unknown outbound "missing"`) {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestTranslateWSEventRejectsInvalidCustomOutbounds(t *testing.T) {
	_, err := TranslateWSEvent(panelapi.WSEvent{
		Type: panelapi.WSEventSyncConfig,
		Config: &panelapi.NodeConfig{
			Protocol:   "shadowsocks",
			ServerPort: 8388,
			CustomOutbounds: []panelapi.OutboundConfig{
				{Tag: "proxy", Protocol: "socks", ProxyTag: "missing", Settings: map[string]any{"server": "2.2.2.2", "server_port": 1080}},
			},
		},
	}, config.KernelConfig{Type: "singbox"})
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !strings.Contains(err.Error(), `translate node config: validate custom outbounds: custom_outbounds[0].proxy_tag references unknown outbound "missing"`) {
		t.Fatalf("unexpected error: %v", err)
	}
}

func newPanelTestServer(configBody string) *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v2/server/handshake", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"websocket":{"enabled":false},"settings":{"push_interval":60,"pull_interval":60}}`))
	})
	mux.HandleFunc("/api/v1/server/UniProxy/config", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(configBody))
	})
	mux.HandleFunc("/api/v1/server/UniProxy/user", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"users":[{"id":1,"uuid":"11111111-1111-1111-1111-111111111111"}]}`))
	})
	return httptest.NewServer(mux)
}

func TestTranslateWSEventRejectsUnsupportedProtocolForKernel(t *testing.T) {
	_, err := TranslateWSEvent(panelapi.WSEvent{
		Type: panelapi.WSEventSyncConfig,
		Config: &panelapi.NodeConfig{
			Protocol:   "shadowsocks",
			ServerPort: 8388,
			CustomOutbounds: []panelapi.OutboundConfig{
				{Tag: "hy2", Protocol: "hysteria2", Settings: map[string]any{"server": "2.2.2.2", "server_port": 8443}},
			},
		},
	}, config.KernelConfig{Type: "xray"})
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !strings.Contains(err.Error(), `translate node config: validate custom outbounds: custom_outbounds[0].protocol "hysteria2" is not supported by kernel "xray"`) {
		t.Fatalf("unexpected error: %v", err)
	}
}
