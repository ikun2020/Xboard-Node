package controlplane

import (
	"slices"
	"sync"

	"github.com/cedar2025/xboard-node/internal/model"
)

// Bound queued entries while a machine node waits for its first REST baseline.
const maxBootstrapDeltaUsers = 16 * 1024

// MailboxState is the coalesced snapshot drained from a NodeMailbox.
type MailboxState struct {
	Config         *model.NodeSpec
	Users          []model.UserSpec
	RevokedUsers   []model.UserSpec // removed and re-added between drains
	DeviceUsers    map[int][]string
	HasConfig      bool
	HasUsers       bool
	HasDevices     bool
	NeedsReconcile bool
}

// NodeMailbox buffers WS events for a machine-mode node service that is not
// yet ready to process them. Events are coalesced (latest-wins) and drained
// as a single snapshot once the service marks the mailbox as ready.
type NodeMailbox struct {
	mu                sync.Mutex
	ready             bool
	config            *model.NodeSpec
	users             []model.UserSpec
	deviceUsers       map[int][]string
	dirtyConfig       bool
	dirtyUsers        bool
	dirtyDevices      bool
	needsReconcile    bool
	hasFullUserState  bool
	userRevision      uint64
	restRevision      uint64
	removedUsers      map[int]model.UserSpec
	firstFullIDs      map[int]struct{}
	pendingDeltas     []Event
	pendingDeltaUsers int
	notifyCh          chan struct{}
}

func NewNodeMailbox() *NodeMailbox {
	return &NodeMailbox{notifyCh: make(chan struct{}, 1)}
}

func (m *NodeMailbox) MarkReady() {
	m.mu.Lock()
	m.ready = true
	if len(m.pendingDeltas) != 0 {
		// No REST baseline was available to replay these deltas against.
		m.needsReconcile = true
		m.pendingDeltas = nil
		m.pendingDeltaUsers = 0
	}
	m.firstFullIDs = nil
	m.mu.Unlock()
	m.notify()
}

// SeedBaseline initializes the mailbox with the REST-derived baseline so that
// subsequent delta events can be applied incrementally instead of triggering
// a full REST reconciliation.
func (m *NodeMailbox) SeedBaseline(users []model.UserSpec, config *model.NodeSpec) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if users != nil && !m.hasFullUserState {
		m.users = cloneUsers(users)
		m.hasFullUserState = true
		for _, event := range m.pendingDeltas {
			if m.applyUserDelta(event.DeltaAction, event.DeltaUsers) {
				m.dirtyUsers = true
			} else {
				m.needsReconcile = true
			}
		}
		m.pendingDeltas = nil
		m.pendingDeltaUsers = 0
	} else if m.firstFullIDs != nil {
		// WS snapshots can arrive while the bootstrapping REST request is
		// in flight. Compare its baseline to the first push for revocations
		// that were already followed by a renewal in a later push.
		for _, old := range users {
			if _, removed := m.removedUsers[old.ID]; removed {
				m.removedUsers[old.ID] = old
			} else if _, kept := m.firstFullIDs[old.ID]; !kept {
				m.recordRemoval(old)
			}
		}
		m.firstFullIDs = nil
	}
	if config != nil && m.config == nil {
		m.config = cloneNodeSpec(config)
	}
}

// UserRevision identifies the WS user state at the beginning of a REST poll.
func (m *NodeMailbox) UserRevision() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.userRevision
}

func (m *NodeMailbox) needsFreshUserPoll() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.restRevision != m.userRevision
}

// ApplyPolledUsers accepts a REST snapshot only if no user push arrived since
// the poll started. Later deltas are applied to this accepted baseline.
func (m *NodeMailbox) ApplyPolledUsers(revision uint64, users []model.UserSpec) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if users == nil || revision != m.userRevision {
		return false
	}
	m.replaceUsers(users)
	m.restRevision = revision
	m.notify()
	return true
}

func (m *NodeMailbox) recordRemoval(user model.UserSpec) {
	if m.removedUsers == nil {
		m.removedUsers = make(map[int]model.UserSpec)
	}
	if _, recorded := m.removedUsers[user.ID]; !recorded {
		m.removedUsers[user.ID] = user
	}
}

func (m *NodeMailbox) replaceUsers(users []model.UserSpec) {
	if !m.hasFullUserState || !slices.Equal(m.users, users) {
		ids := make(map[int]struct{}, len(users))
		for _, user := range users {
			ids[user.ID] = struct{}{}
		}
		if !m.hasFullUserState && !m.ready {
			m.firstFullIDs = ids
			for _, event := range m.pendingDeltas {
				if event.DeltaAction == "remove" {
					for _, removed := range event.DeltaUsers {
						m.recordRemoval(removed)
					}
				}
			}
			m.pendingDeltas = nil
			m.pendingDeltaUsers = 0
		}
		for _, old := range m.users {
			if _, ok := ids[old.ID]; !ok {
				m.recordRemoval(old)
			}
		}
		m.users = cloneUsers(users)
	}
	m.dirtyUsers = true
	m.hasFullUserState = true
}

func (m *NodeMailbox) Apply(event Event) {
	m.mu.Lock()
	changed := false

	switch event.Type {
	case EventSyncConfig:
		if event.Config != nil {
			m.config = cloneNodeSpec(event.Config)
			m.dirtyConfig = true
			changed = true
		}
	case EventSyncUsers:
		if event.Users != nil {
			m.userRevision++
			m.replaceUsers(event.Users)
			changed = true
		}
	case EventSyncDevices:
		if event.DeviceUsers != nil {
			m.deviceUsers = cloneDeviceUsers(event.DeviceUsers)
			m.dirtyDevices = true
			changed = true
		}
	case EventSyncUserDelta:
		if len(event.DeltaUsers) > 0 {
			m.userRevision++
			if !m.hasFullUserState && !m.ready {
				if len(event.DeltaUsers) > maxBootstrapDeltaUsers-m.pendingDeltaUsers {
					// An incomplete history cannot safely authorize users. Start
					// empty until a full snapshot or subsequent grant arrives.
					m.pendingDeltas = nil
					m.pendingDeltaUsers = 0
					m.replaceUsers([]model.UserSpec{})
					m.needsReconcile = true
				} else {
					event.DeltaUsers = cloneUsers(event.DeltaUsers)
					m.pendingDeltas = append(m.pendingDeltas, event)
					m.pendingDeltaUsers += len(event.DeltaUsers)
				}
			} else if !m.hasFullUserState || !m.applyUserDelta(event.DeltaAction, event.DeltaUsers) {
				m.needsReconcile = true
			} else {
				m.dirtyUsers = true
			}
			changed = true
		}
	}
	m.mu.Unlock()

	if changed {
		m.notify()
	}
}

func (m *NodeMailbox) notify() {
	select {
	case m.notifyCh <- struct{}{}:
	default:
	}
}

func (m *NodeMailbox) NotifyCh() <-chan struct{} { return m.notifyCh }

func (m *NodeMailbox) DrainIfReady() MailboxState {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.ready {
		return MailboxState{}
	}
	state := MailboxState{NeedsReconcile: m.needsReconcile}
	if m.dirtyConfig && m.config != nil {
		state.Config = cloneNodeSpec(m.config)
		state.HasConfig = true
		m.dirtyConfig = false
	}
	if m.dirtyUsers {
		state.Users = cloneUsers(m.users)
		if len(m.removedUsers) != 0 {
			for _, user := range m.users {
				if old, ok := m.removedUsers[user.ID]; ok {
					state.RevokedUsers = append(state.RevokedUsers, old)
				}
			}
			m.removedUsers = nil
		}
		state.HasUsers = true
		m.dirtyUsers = false
	}
	if m.dirtyDevices && m.deviceUsers != nil {
		state.DeviceUsers = cloneDeviceUsers(m.deviceUsers)
		state.HasDevices = true
		m.dirtyDevices = false
	}
	m.needsReconcile = false
	return state
}

func cloneNodeSpec(spec *model.NodeSpec) *model.NodeSpec {
	if spec == nil {
		return nil
	}
	clone := *spec
	if spec.NetworkSettings != nil {
		clone.NetworkSettings = make(map[string]interface{}, len(spec.NetworkSettings))
		for k, v := range spec.NetworkSettings {
			clone.NetworkSettings[k] = v
		}
	}
	if spec.TLSSettings != nil {
		clone.TLSSettings = make(map[string]interface{}, len(spec.TLSSettings))
		for k, v := range spec.TLSSettings {
			clone.TLSSettings[k] = v
		}
	}
	if spec.Routes != nil {
		clone.Routes = append([]model.RouteRule(nil), spec.Routes...)
	}
	if spec.CustomOutbounds != nil {
		clone.CustomOutbounds = append([]model.OutboundConfig(nil), spec.CustomOutbounds...)
	}
	if spec.CustomRoutes != nil {
		clone.CustomRoutes = make([]map[string]any, len(spec.CustomRoutes))
		for i, route := range spec.CustomRoutes {
			if route == nil {
				continue
			}
			copied := make(map[string]any, len(route))
			for k, v := range route {
				copied[k] = v
			}
			clone.CustomRoutes[i] = copied
		}
	}
	if spec.CustomRouteRules != nil {
		clone.CustomRouteRules = append([]model.CustomRouteRule(nil), spec.CustomRouteRules...)
	}
	if spec.CertConfig != nil {
		certCopy := *spec.CertConfig
		if spec.CertConfig.DNSEnv != nil {
			certCopy.DNSEnv = make(map[string]string, len(spec.CertConfig.DNSEnv))
			for k, v := range spec.CertConfig.DNSEnv {
				certCopy.DNSEnv[k] = v
			}
		}
		clone.CertConfig = &certCopy
	}
	if spec.Multiplex != nil {
		muxCopy := *spec.Multiplex
		if spec.Multiplex.Brutal != nil {
			brutalCopy := *spec.Multiplex.Brutal
			muxCopy.Brutal = &brutalCopy
		}
		clone.Multiplex = &muxCopy
	}
	return &clone
}

func cloneUsers(users []model.UserSpec) []model.UserSpec {
	if users == nil {
		return nil
	}
	cloned := make([]model.UserSpec, len(users))
	copy(cloned, users)
	return cloned
}

func cloneDeviceUsers(devices map[int][]string) map[int][]string {
	if devices == nil {
		return nil
	}
	cloned := make(map[int][]string, len(devices))
	for uid, ips := range devices {
		dup := make([]string, len(ips))
		copy(dup, ips)
		cloned[uid] = dup
	}
	return cloned
}

func (m *NodeMailbox) applyUserDelta(action string, delta []model.UserSpec) bool {
	switch action {
	case "add":
		index := make(map[int]int, len(m.users))
		for i, user := range m.users {
			index[user.ID] = i
		}
		for _, user := range delta {
			if idx, ok := index[user.ID]; ok {
				m.users[idx] = user
				continue
			}
			index[user.ID] = len(m.users)
			m.users = append(m.users, user)
		}
	case "remove":
		removeIDs := make(map[int]struct{}, len(delta))
		for _, user := range delta {
			removeIDs[user.ID] = struct{}{}
		}
		m.users = slices.DeleteFunc(m.users, func(user model.UserSpec) bool {
			_, remove := removeIDs[user.ID]
			if remove {
				m.recordRemoval(user)
			}
			return remove
		})
	default:
		return false
	}

	return true
}
