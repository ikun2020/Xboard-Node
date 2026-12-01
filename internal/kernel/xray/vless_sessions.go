package xray

import (
	"context"
	"reflect"
	"sync"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/routing"
	vlessInbound "github.com/xtls/xray-core/proxy/vless/inbound"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// Xray's mux server sits between the VLESS inbound and LimitDispatcher. Only
// the inbound sees the authenticated parent connection while it has no streams.
func init() {
	configType := reflect.TypeOf((*vlessInbound.Config)(nil))
	create := typeCreatorRegistry[configType]
	typeCreatorRegistry[configType] = func(ctx context.Context, cfg interface{}) (interface{}, error) {
		raw, err := create(ctx, cfg)
		if err != nil {
			return nil, err
		}
		return &vlessSessions{
			Handler: raw.(*vlessInbound.Handler),
			active:  make(map[*protocol.MemoryUser]map[*vlessSession]struct{}),
		}, nil
	}
}

type vlessSessions struct {
	*vlessInbound.Handler
	mu     sync.Mutex
	active map[*protocol.MemoryUser]map[*vlessSession]struct{}
}

func (h *vlessSessions) Process(ctx context.Context, network net.Network, conn stat.Connection, dispatch routing.Dispatcher) error {
	s := &vlessSession{Dispatcher: dispatch, inbound: h, conn: conn}
	return h.Handler.Process(ctx, network, conn, s)
}

func (h *vlessSessions) RemoveUser(ctx context.Context, email string) error {
	h.mu.Lock()
	u := h.GetUser(ctx, email)
	if err := h.Handler.RemoveUser(ctx, email); err != nil {
		h.mu.Unlock()
		return err
	}
	closed := h.active[u]
	delete(h.active, u)
	h.mu.Unlock()
	for s := range closed {
		s.conn.Close()
	}
	return nil
}

type vlessSession struct {
	routing.Dispatcher
	inbound *vlessSessions
	conn    stat.Connection
}

func (s *vlessSession) DispatchLink(ctx context.Context, dest net.Destination, link *transport.Link) error {
	u := session.InboundFromContext(ctx).User
	if u == nil || u.Email == "" {
		return s.Dispatcher.DispatchLink(ctx, dest, link)
	}
	h := s.inbound
	h.mu.Lock()
	// A renewed subscription can have the very same email and UUID. Only the
	// MemoryUser returned by the current VLESS validator is a fresh login.
	if h.GetUser(ctx, u.Email) != u {
		h.mu.Unlock()
		return errUserRemoved
	}
	if h.active[u] == nil {
		h.active[u] = make(map[*vlessSession]struct{})
	}
	h.active[u][s] = struct{}{}
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		delete(h.active[u], s)
		if len(h.active[u]) == 0 {
			delete(h.active, u)
		}
		h.mu.Unlock()
	}()
	return s.Dispatcher.DispatchLink(ctx, dest, link)
}
