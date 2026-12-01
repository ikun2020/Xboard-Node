package singbox

import (
	"context"
	"io"
	"maps"
	"net"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/anytls"
	"github.com/sagernet/sing-box/protocol/vless"
	"github.com/sagernet/sing-box/transport/v2ray"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	singM "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// AnyTLS and VLESS authenticate once per transport. VLESS Mux.Cool also
// resolves the authenticated index in its user slice on every new stream.
// Give each transport an immutable protocol handler while sharing one listener,
// TLS configuration and V2Ray transport across user updates.
type sessionInbound[T comparable] struct {
	inbound.Adapter
	authSessions
	logger     log.ContextLogger
	listener   *listener.Listener
	tls        tls.ServerConfig
	transport  adapter.V2RayServerTransport
	newHandler func([]T) (adapter.Inbound, error)
	name       func(T) string
	users      map[T]uint64
	handler    adapter.TCPInjectableInbound
}

type authSessions struct {
	mu       sync.Mutex
	closed   bool
	epoch    uint64
	current  map[string]uint64
	sessions map[*authSession]struct{}
}

type authSessionKey struct{}

// Authorize before routing rules, including hijack-dns and detours that
// complete without passing through the router's traffic tracker.
type sessionRouter struct{ adapter.Router }

func allowSession(ctx context.Context, conn io.Closer, user string, onClose N.CloseHandlerFunc) bool {
	session, _ := ctx.Value(authSessionKey{}).(*authSession)
	if session != nil {
		if session.authorize(user) {
			return true
		}
		session.revoke()
	}
	N.CloseOnHandshakeFailure(conn, onClose, net.ErrClosed)
	return false
}

func (r sessionRouter) RouteConnectionEx(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	if allowSession(ctx, conn, metadata.User, onClose) {
		r.Router.RouteConnectionEx(ctx, conn, metadata, onClose)
	}
}

func (r sessionRouter) RoutePacketConnectionEx(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	if allowSession(ctx, conn, metadata.User, onClose) {
		r.Router.RoutePacketConnectionEx(ctx, conn, metadata, onClose)
	}
}

type authSession struct {
	net.Conn
	owner     *authSessions
	user      string
	epoch     uint64
	onClose   N.CloseHandlerFunc
	closeOnce sync.Once
	closeErr  error
}

func (s *authSession) authorize(user string) bool {
	s.owner.mu.Lock()
	defer s.owner.mu.Unlock()
	// The immutable handler supplies the authenticated name. A credential
	// added after this transport was accepted cannot belong to it.
	firstEpoch := s.owner.current[user]
	if firstEpoch == 0 || firstEpoch > s.epoch || s.owner.closed || (s.user != "" && s.user != user) {
		return false
	}
	s.user = user
	return true
}

func (s *authSession) Close() error {
	s.closeOnce.Do(func() {
		s.owner.mu.Lock()
		delete(s.owner.sessions, s)
		s.owner.mu.Unlock()
		s.closeErr = s.Conn.Close()
	})
	return s.closeErr
}

func (s *authSession) revoke() {
	// gRPC's server-side connection releases its RPC through this callback.
	if s.onClose != nil {
		s.onClose(net.ErrClosed)
	}
	s.Close()
}

func (s *authSession) Upstream() any           { return s.Conn }
func (s *authSession) ReaderReplaceable() bool { return true }
func (s *authSession) WriterReplaceable() bool { return true }

func newAnyTLSInbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, opts option.AnyTLSInboundOptions) (adapter.Inbound, error) {
	if tag != "anytls-in" {
		return anytls.NewInbound(ctx, router, logger, tag, opts)
	}
	tlsOptions := opts.TLS
	opts.TLS = nil
	users := opts.Users
	opts.Users = nil
	return newSessionInbound(ctx, logger, tag, "anytls", opts.ListenOptions, tlsOptions, nil, false, users,
		func(u option.AnyTLSUser) string { return u.Name },
		func(users []option.AnyTLSUser) (adapter.Inbound, error) {
			options := opts
			options.Users = users
			return anytls.NewInbound(ctx, sessionRouter{router}, logger, tag, options)
		})
}

func newVLESSInbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, opts option.VLESSInboundOptions) (adapter.Inbound, error) {
	if tag != "vless-in" {
		return vless.NewInbound(ctx, router, logger, tag, opts)
	}
	tlsOptions, transport := opts.TLS, opts.Transport
	opts.TLS, opts.Transport = nil, nil
	users := opts.Users
	opts.Users = nil
	ktls := common.PtrValueOrDefault(transport).Type == "" && !common.PtrValueOrDefault(opts.Multiplex).Enabled &&
		common.All(users, func(u option.VLESSUser) bool { return u.Flow == "" })
	return newSessionInbound(ctx, logger, tag, "vless", opts.ListenOptions, tlsOptions, transport, ktls, users,
		func(u option.VLESSUser) string { return u.Name },
		func(users []option.VLESSUser) (adapter.Inbound, error) {
			options := opts
			options.Users = users
			return vless.NewInbound(ctx, sessionRouter{router}, logger, tag, options)
		})
}

func newSessionInbound[T comparable](ctx context.Context, logger log.ContextLogger, tag, protocol string, listen option.ListenOptions,
	tlsOpts *option.InboundTLSOptions, transportOpts *option.V2RayTransportOptions, ktls bool, users []T,
	name func(T) string, newHandler func([]T) (adapter.Inbound, error)) (adapter.Inbound, error) {
	h := &sessionInbound[T]{Adapter: inbound.NewAdapter(protocol, tag), logger: logger, name: name, newHandler: newHandler}
	h.sessions = make(map[*authSession]struct{})
	if err := h.UpdateUsers(users); err != nil {
		return nil, err
	}
	var err error
	if tlsOpts != nil && tlsOpts.Enabled {
		h.tls, err = tls.NewServerWithOptions(tls.ServerOptions{Context: ctx, Logger: logger, Options: *tlsOpts, KTLSCompatible: ktls})
		if err != nil {
			return nil, err
		}
	}
	if transportOpts != nil {
		h.transport, err = v2ray.NewServerTransport(ctx, logger, *transportOpts, h.tls, &sessionTransportHandler[T]{h})
		if err != nil {
			common.Close(h.tls)
			return nil, err
		}
	}
	h.listener = listener.New(listener.Options{Context: ctx, Logger: logger, Network: []string{N.NetworkTCP}, Listen: listen, ConnectionHandler: h})
	return h, nil
}

type sessionTransportHandler[T comparable] struct{ inbound *sessionInbound[T] }

func (h *sessionTransportHandler[T]) NewConnectionEx(ctx context.Context, conn net.Conn, source, dest singM.Socksaddr, onClose N.CloseHandlerFunc) {
	h.inbound.NewConnectionEx(ctx, conn, adapter.InboundContext{Source: source, Destination: dest, InboundDetour: h.inbound.listener.ListenOptions().Detour}, onClose)
}

func (h *sessionInbound[T]) Start(stage adapter.StartStage) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	if h.tls != nil {
		if err := h.tls.Start(); err != nil {
			return err
		}
	}
	if h.transport == nil {
		return h.listener.Start()
	}
	serve := func(f func() error) {
		go func() {
			if err := f(); err != nil && !E.IsClosed(err) {
				h.logger.Error("transport serve error: ", err)
			}
		}()
	}
	if common.Contains(h.transport.Network(), N.NetworkTCP) {
		ln, err := h.listener.ListenTCP()
		if err != nil {
			return err
		}
		serve(func() error { return h.transport.Serve(ln) })
	}
	if common.Contains(h.transport.Network(), N.NetworkUDP) {
		pc, err := h.listener.ListenUDP()
		if err != nil {
			return err
		}
		serve(func() error { return h.transport.ServePacket(pc) })
	}
	return nil
}

func (h *sessionInbound[T]) NewConnectionEx(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		N.CloseOnHandshakeFailure(conn, onClose, net.ErrClosed)
		return
	}
	if onClose != nil {
		onClose = N.OnceClose(onClose)
	}
	session := &authSession{Conn: conn, owner: &h.authSessions, epoch: h.epoch, onClose: onClose}
	h.sessions[session] = struct{}{}
	handler := h.handler
	h.mu.Unlock()
	conn = session
	if h.tls != nil && h.transport == nil {
		tlsConn, err := tls.ServerHandshake(ctx, session, h.tls)
		if err != nil {
			N.CloseOnHandshakeFailure(session, onClose, err)
			return
		}
		conn = tlsConn
	}
	handler.NewConnectionEx(context.WithValue(ctx, authSessionKey{}, session), conn, metadata, onClose)
}

func (h *sessionInbound[T]) UpdateUsers(users []T) error {
	h.mu.Lock()
	nextEpoch := h.epoch + 1
	names := make(map[string]uint64, len(users))
	credentials := make(map[T]uint64, len(users))
	for _, u := range users {
		epoch, ok := h.users[u]
		if !ok {
			epoch = nextEpoch
		}
		names[h.name(u)] = epoch
		credentials[u] = epoch
	}
	if h.handler != nil && maps.Equal(credentials, h.users) && maps.Equal(names, h.current) {
		h.mu.Unlock()
		return nil
	}
	handler, err := h.newHandler(users)
	if err != nil {
		h.mu.Unlock()
		return err
	}
	h.epoch = nextEpoch
	h.current, h.users, h.handler = names, credentials, handler.(adapter.TCPInjectableInbound)
	var revoked []*authSession
	for session := range h.sessions {
		firstEpoch := names[session.user]
		if len(names) == 0 || (session.user != "" && (firstEpoch == 0 || firstEpoch > session.epoch)) {
			revoked = append(revoked, session)
		}
	}
	h.mu.Unlock()
	for _, session := range revoked {
		session.revoke()
	}
	return nil
}

func (h *sessionInbound[T]) Close() error {
	h.mu.Lock()
	h.closed = true
	var sessions []*authSession
	for session := range h.sessions {
		sessions = append(sessions, session)
	}
	h.mu.Unlock()
	for _, session := range sessions {
		session.revoke()
	}
	return common.Close(h.listener, h.transport, h.tls)
}
