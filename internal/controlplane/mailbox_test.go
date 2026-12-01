package controlplane

import (
	"slices"
	"testing"

	"github.com/cedar2025/xboard-node/internal/model"
)

func TestNodeMailboxRevokeLastUserAndRestore(t *testing.T) {
	users := []model.UserSpec{{ID: 7, UUID: "seven"}}
	remove := Event{Type: EventSyncUserDelta, DeltaAction: "remove", DeltaUsers: users}
	add := Event{Type: EventSyncUserDelta, DeltaAction: "add", DeltaUsers: users}
	empty := Event{Type: EventSyncUsers, Users: []model.UserSpec{}}
	for _, revoke := range []Event{remove, empty} {
		t.Run(string(revoke.Type), func(t *testing.T) {
			mb := NewNodeMailbox()
			mb.SeedBaseline(users, nil)
			mb.MarkReady()
			mb.Apply(revoke)
			state := mb.DrainIfReady()
			if !state.HasUsers || state.Users == nil || len(state.Users) != 0 || state.NeedsReconcile {
				t.Fatalf("expected empty authoritative snapshot, got %+v", state)
			}
			mb.Apply(add)
			if state := mb.DrainIfReady(); !slices.Equal(state.Users, users) || len(state.RevokedUsers) != 0 {
				t.Fatalf("unexpected restored users: %+v", state)
			}

			mb.Apply(revoke)
			mb.Apply(add)
			if state := mb.DrainIfReady(); !slices.Equal(state.Users, users) || !slices.Equal(state.RevokedUsers, users) {
				t.Fatalf("revoke and restore before drain lost the revocation: %+v", state)
			}
			mb.Apply(add)
			if state := mb.DrainIfReady(); len(state.RevokedUsers) != 0 {
				t.Fatalf("duplicate revocation after drain: %+v", state)
			}
		})
	}
}

func TestNodeMailboxPollCannotOverwriteNewerWSOrLeaveStaleDeltaBaseline(t *testing.T) {
	users := []model.UserSpec{{ID: 1, UUID: "one"}, {ID: 2, UUID: "two"}}
	mb := NewNodeMailbox()
	mb.SeedBaseline(users, nil)
	mb.MarkReady()
	revision := mb.UserRevision()
	mb.Apply(Event{Type: EventSyncUserDelta, DeltaAction: "remove", DeltaUsers: users[:1]})
	if mb.ApplyPolledUsers(revision, users) {
		t.Fatal("accepted a snapshot requested before the WS removal")
	}
	if state := mb.DrainIfReady(); !slices.Equal(state.Users, users[1:]) {
		t.Fatalf("WS removal lost: %+v", state)
	}
	if !mb.ApplyPolledUsers(mb.UserRevision(), []model.UserSpec{}) {
		t.Fatal("rejected current empty REST snapshot")
	}
	mb.Apply(Event{Type: EventSyncUserDelta, DeltaAction: "add", DeltaUsers: users[:1]})
	if state := mb.DrainIfReady(); !slices.Equal(state.Users, users[:1]) {
		t.Fatalf("delta used stale baseline: %+v", state)
	}
}

func TestNodeMailboxBootstrapKeepsPushedRevocations(t *testing.T) {
	users := []model.UserSpec{{ID: 7, UUID: "seven"}}
	empty := Event{Type: EventSyncUsers, Users: []model.UserSpec{}}
	full := Event{Type: EventSyncUsers, Users: users}
	remove := Event{Type: EventSyncUserDelta, DeltaAction: "remove", DeltaUsers: users}
	add := Event{Type: EventSyncUserDelta, DeltaAction: "add", DeltaUsers: users}
	for _, tt := range []struct {
		name  string
		push  []Event
		final []model.UserSpec
	}{
		{"delta remove", []Event{remove}, []model.UserSpec{}},
		{"delta remove and add", []Event{remove, add}, users},
		{"empty and full snapshots", []Event{empty, full}, users},
		{"remove and full snapshot", []Event{remove, full}, users},
	} {
		t.Run(tt.name, func(t *testing.T) {
			mb := NewNodeMailbox()
			for _, push := range tt.push {
				mb.Apply(push)
			}
			mb.SeedBaseline(users, nil)
			mb.MarkReady()
			state := mb.DrainIfReady()
			if state.NeedsReconcile || !state.HasUsers || state.Users == nil || !slices.Equal(state.Users, tt.final) {
				t.Fatalf("pushes received during bootstrap did not reach drain: %+v", state)
			}
			if len(tt.final) != 0 && !slices.Equal(state.RevokedUsers, users) {
				t.Fatalf("discarded revocation before renewal: %+v", state)
			}
		})
	}
}

func TestNodeMailboxBoundsDeltasBeforeBootstrap(t *testing.T) {
	users := []model.UserSpec{{ID: 7, UUID: "seven"}}
	mb := NewNodeMailbox()
	mb.Apply(Event{Type: EventSyncUserDelta, DeltaAction: "remove", DeltaUsers: users})
	mb.Apply(Event{Type: EventSyncUserDelta, DeltaAction: "add", DeltaUsers: make([]model.UserSpec, maxBootstrapDeltaUsers)})
	mb.SeedBaseline(users, nil)
	mb.MarkReady()
	state := mb.DrainIfReady()
	if len(mb.pendingDeltas) != 0 || !state.NeedsReconcile || state.Users == nil || len(state.Users) != 0 {
		t.Fatalf("expected empty snapshot and full reconciliation after overflow: %+v", state)
	}
	if !mb.ApplyPolledUsers(mb.UserRevision(), users) || !slices.Equal(mb.DrainIfReady().Users, users) {
		t.Fatal("could not restore authoritative state after overflow")
	}
}

func TestNodeMailboxLatestStateAndNotifyCollapse(t *testing.T) {
	mb := NewNodeMailbox()
	cfg1 := &model.NodeSpec{Protocol: "vmess", ServerPort: 10010}
	cfg2 := &model.NodeSpec{Protocol: "vless", ServerPort: 10020}

	mb.Apply(Event{Type: EventSyncConfig, Config: cfg1})
	mb.Apply(Event{Type: EventSyncConfig, Config: cfg2})

	select {
	case <-mb.NotifyCh():
	default:
		t.Fatal("expected collapsed notify signal")
	}

	mb.MarkReady()
	state := mb.DrainIfReady()
	if !state.HasConfig || state.Config == nil {
		t.Fatal("expected config state")
	}
	if state.Config.Protocol != "vless" || state.Config.ServerPort != 10020 {
		t.Fatalf("unexpected config: %+v", state.Config)
	}
}

func TestNodeMailboxFullUsersOverwriteAndDeltaBeforeBaseline(t *testing.T) {
	mb := NewNodeMailbox()
	mb.Apply(Event{
		Type:        EventSyncUserDelta,
		DeltaAction: "add",
		DeltaUsers:  []model.UserSpec{{ID: 1, UUID: "u1"}},
	})
	mb.MarkReady()
	state := mb.DrainIfReady()
	if !state.NeedsReconcile {
		t.Fatal("expected reconcile when delta arrives before baseline")
	}

	mb.Apply(Event{Type: EventSyncUsers, Users: []model.UserSpec{{ID: 1, UUID: "u1"}}})
	mb.Apply(Event{Type: EventSyncUsers, Users: []model.UserSpec{{ID: 2, UUID: "u2"}}})
	state = mb.DrainIfReady()
	if !state.HasUsers {
		t.Fatal("expected users snapshot")
	}
	if len(state.Users) != 1 || state.Users[0].ID != 2 {
		t.Fatalf("unexpected users: %+v", state.Users)
	}
}

func TestNodeMailboxDevicesLatestWins(t *testing.T) {
	mb := NewNodeMailbox()
	mb.Apply(Event{Type: EventSyncDevices, DeviceUsers: map[int][]string{1: {"1.1.1.1"}}})
	mb.Apply(Event{Type: EventSyncDevices, DeviceUsers: map[int][]string{1: {"2.2.2.2"}}})
	mb.MarkReady()
	state := mb.DrainIfReady()
	if !state.HasDevices {
		t.Fatal("expected devices state")
	}
	if got := state.DeviceUsers[1][0]; got != "2.2.2.2" {
		t.Fatalf("unexpected device state: %v", state.DeviceUsers)
	}
}

func TestNodeMailboxReconcileNotifies(t *testing.T) {
	mb := NewNodeMailbox()
	mb.MarkReady()

	// Drain the MarkReady notification
	select {
	case <-mb.NotifyCh():
	default:
	}

	// Delta without baseline should trigger reconcile AND notify
	mb.Apply(Event{
		Type:        EventSyncUserDelta,
		DeltaAction: "add",
		DeltaUsers:  []model.UserSpec{{ID: 1, UUID: "u1"}},
	})

	select {
	case <-mb.NotifyCh():
	default:
		t.Fatal("expected notify on reconcile path")
	}

	state := mb.DrainIfReady()
	if !state.NeedsReconcile {
		t.Fatal("expected NeedsReconcile")
	}
}

func TestNodeMailboxSeedBaselineEnablesDelta(t *testing.T) {
	mb := NewNodeMailbox()
	mb.SeedBaseline([]model.UserSpec{{ID: 1, UUID: "u1"}, {ID: 2, UUID: "u2"}}, nil)
	mb.MarkReady()

	// Drain MarkReady notify
	select {
	case <-mb.NotifyCh():
	default:
	}

	// Delta should now apply incrementally, not trigger reconcile
	mb.Apply(Event{
		Type:        EventSyncUserDelta,
		DeltaAction: "add",
		DeltaUsers:  []model.UserSpec{{ID: 3, UUID: "u3"}},
	})

	select {
	case <-mb.NotifyCh():
	default:
		t.Fatal("expected notify after delta")
	}

	state := mb.DrainIfReady()
	if state.NeedsReconcile {
		t.Fatal("should not need reconcile after seeded baseline")
	}
	if !state.HasUsers {
		t.Fatal("expected users")
	}
	if len(state.Users) != 3 {
		t.Fatalf("expected 3 users, got %d: %+v", len(state.Users), state.Users)
	}
}

func TestNodeMailboxDeltaFailedApplyNotifies(t *testing.T) {
	mb := NewNodeMailbox()
	mb.SeedBaseline([]model.UserSpec{{ID: 1, UUID: "u1"}}, nil)
	mb.MarkReady()

	// Drain MarkReady notify
	select {
	case <-mb.NotifyCh():
	default:
	}

	// Invalid action should trigger reconcile and still notify
	mb.Apply(Event{
		Type:        EventSyncUserDelta,
		DeltaAction: "invalid_action",
		DeltaUsers:  []model.UserSpec{{ID: 2, UUID: "u2"}},
	})

	select {
	case <-mb.NotifyCh():
	default:
		t.Fatal("expected notify on failed delta apply")
	}

	state := mb.DrainIfReady()
	if !state.NeedsReconcile {
		t.Fatal("expected NeedsReconcile for invalid delta action")
	}
}
