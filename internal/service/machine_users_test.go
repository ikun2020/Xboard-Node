package service

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/controlplane"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/panel"
)

func TestMachineLastUserRevocationAndRenewal(t *testing.T) {
	user := model.UserSpec{ID: 7, UUID: "user-7", DeviceLimit: 2}
	users := []model.UserSpec{user}
	for _, mode := range []string{"snapshot", "delta", "poll", "coalesced"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			k := &fakeKernel{running: true}
			s := newTestService(k)
			s.cfg.Panel.MachineID = 1
			s.lastConfig = &model.NodeSpec{Protocol: "vless"}
			s.machineMailbox = controlplane.NewNodeMailbox()
			s.updateUserState(users)
			s.markMailboxReadyAndDrain(ctx)
			var updates [][]model.UserSpec
			k.onUpdateUsers = func(v []model.UserSpec) { updates = append(updates, slices.Clone(v)) }
			s.kernel = &recordingStartKernel{fakeKernel: k, onStart: k.onUpdateUsers}
			beforeRemoval := s.machineMailbox.UserRevision()
			switch mode {
			case "snapshot":
				s.machineMailbox.Apply(controlplane.Event{Type: controlplane.EventSyncUsers, Users: []model.UserSpec{}})
			case "delta", "coalesced":
				s.machineMailbox.Apply(controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: "remove", DeltaUsers: []model.UserSpec{{ID: user.ID}}})
			case "poll":
				s.applyPullResult(ctx, pullResult{userRevision: beforeRemoval, users: []model.UserSpec{}})
			}
			if mode != "coalesced" {
				s.drainMachineMailbox(ctx)
				if k.IsRunning() {
					t.Fatal("empty machine node kept listening")
				}
				if limit, ok := k.deviceLimitFunc(user.UUID); ok && limit > 0 {
					t.Fatal("removed user retained its device limit entry")
				}
			}
			if mode == "poll" {
				s.applyPullResult(ctx, pullResult{userRevision: s.machineMailbox.UserRevision(), users: users})
			} else {
				if mode != "coalesced" {
					// An HTTP response started before the removal cannot undo it.
					s.applyPullResult(ctx, pullResult{userRevision: beforeRemoval, users: users})
					if len(s.lastUsers) != 0 {
						t.Fatalf("older HTTP response restored users: %v", s.lastUsers)
					}
				}
				s.machineMailbox.Apply(controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: "add", DeltaUsers: users})
				s.drainMachineMailbox(ctx)
			}
			if k.startCalls != 1 || len(updates) != 2 || updates[0] == nil || len(updates[0]) != 0 || !slices.Equal(updates[1], users) {
				t.Fatalf("kernel updates = %#v, want explicit empty list then renewed user", updates)
			}
			if limit, ok := k.deviceLimitFunc(user.UUID); !ok || limit != user.DeviceLimit {
				t.Fatalf("renewed user device limit = %d, %v", limit, ok)
			}
		})
	}
}

type connectedMachinePush struct{ ready chan struct{} }

func (p connectedMachinePush) Run(ctx context.Context) {
	close(p.ready)
	<-ctx.Done()
}
func (connectedMachinePush) IsConnected() bool                 { return true }
func (connectedMachinePush) SendDeviceReport(map[int][]string) {}

func TestMachinePollsEligibilityWhilePushStaysConnected(t *testing.T) {
	var eligible atomic.Bool
	eligible.Store(true)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v2/server/config":
			io.WriteString(w, `{"protocol":"vless","server_port":12345}`)
		case "/api/v2/server/user":
			if eligible.Load() {
				io.WriteString(w, `{"users":[{"id":7,"uuid":"user-7"}]}`)
			} else {
				io.WriteString(w, `{"users":[]}`)
			}
		default:
			io.WriteString(w, `{}`)
		}
	}))
	defer server.Close()
	cfg := &config.Config{
		Panel:  config.PanelConfig{URL: server.URL, MachineID: 1, NodeID: 9},
		Kernel: config.KernelConfig{Type: "singbox"},
		Node:   config.NodeConfig{PullInterval: 1, PushInterval: 60, TrackInterval: 60, DeviceReportInterval: 60},
		WS:     config.WSConfig{DiscoveryInterval: 60},
	}
	push := connectedMachinePush{ready: make(chan struct{})}
	cp := controlplane.NewMachinePanelControlPlane(panel.NewClient(cfg.Panel), cfg.Kernel, push,
		func(chan<- controlplane.StatusChange) *controlplane.NodeMailbox { return controlplane.NewNodeMailbox() })
	s := NewWithControlPlane(cfg, cp)
	updates := make(chan []model.UserSpec, 2)
	record := func(users []model.UserSpec) { updates <- slices.Clone(users) }
	s.kernel = &recordingStartKernel{fakeKernel: &fakeKernel{onUpdateUsers: record}, onStart: record}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	done := make(chan struct{})
	var runErr error
	go func() {
		defer close(done)
		runErr = s.Run(ctx)
	}()
	defer func() {
		cancel()
		<-done
		if runErr != nil {
			t.Errorf("machine service: %v", runErr)
		}
	}()
	select {
	case <-push.ready:
	case <-done:
		t.Fatal("machine service exited during startup")
	case <-ctx.Done():
		t.Fatal("machine service failed to start")
	}
	<-updates // bootstrap starts the kernel with the initial eligible user
	for _, restored := range []bool{false, true} {
		eligible.Store(restored)
		select {
		case users := <-updates:
			if users == nil || (restored && (len(users) != 1 || users[0].ID != 7)) || (!restored && len(users) != 0) {
				t.Fatalf("eligibility = %v, kernel users = %#v", restored, users)
			}
		case <-ctx.Done():
			t.Fatalf("eligibility = %v did not reach the kernel with WebSocket connected", restored)
		}
	}
}

type recordingStartKernel struct {
	*fakeKernel
	startUsers []model.UserSpec
	onStart    func([]model.UserSpec)
}

func (k *recordingStartKernel) Start(nc *model.NodeSpec, users []model.UserSpec, cert kernel.TLSCert) error {
	k.startUsers = slices.Clone(users)
	if k.onStart != nil {
		k.onStart(users)
	}
	return k.fakeKernel.Start(nc, users, cert)
}

func TestMachineStartsWithFirstRenewedUser(t *testing.T) {
	for _, initiallyRunning := range []bool{false, true} {
		k := &recordingStartKernel{fakeKernel: &fakeKernel{running: initiallyRunning}}
		s := newTestService(k.fakeKernel)
		s.kernel = k
		s.cfg.Panel.MachineID = 1
		s.lastConfig = &model.NodeSpec{Protocol: "vless"}
		s.machineMailbox = controlplane.NewNodeMailbox()
		renewed := []model.UserSpec{{ID: 1, UUID: "restored"}}
		if initiallyRunning {
			s.updateUserState(renewed)
			k.updateErr = errors.New("hot update failed")
		} else {
			s.updateUserState([]model.UserSpec{})
		}
		ctx := context.Background()
		s.markMailboxReadyAndDrain(ctx)
		s.machineMailbox.Apply(controlplane.Event{Type: controlplane.EventSyncUsers, Users: []model.UserSpec{}})
		s.drainMachineMailbox(ctx)
		if k.IsRunning() {
			t.Fatal("kernel still running after failing to apply empty list")
		}
		s.machineMailbox.Apply(controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: "add", DeltaUsers: renewed})
		wantStarts := 1
		if initiallyRunning {
			k.startErr = errors.New("temporarily unable to bind listener")
			wantStarts++
		}
		s.drainMachineMailbox(ctx)
		if initiallyRunning {
			k.startErr = nil
			s.applyPullResult(ctx, pullResult{}) // eligibility has not changed (304)
		}
		if !k.IsRunning() || k.startCalls != wantStarts || !slices.Equal(k.startUsers, renewed) {
			t.Fatalf("running before removal = %v: starts = %d with %v", initiallyRunning, k.startCalls, k.startUsers)
		}
	}
}
