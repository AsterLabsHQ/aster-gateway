package gateway

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"sync"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/AsterLabsHQ/aster-gateway/kratos/pkg/tlsidentity"
)

// Keep the raw socket below *tls.Conn so net/http can still negotiate h2,
// and a deadline can interrupt I/O without waiting for TLS close_notify.
type connections struct {
	ctx        context.Context
	cancel     context.CancelFunc
	mu         sync.Mutex
	open       map[*socket]struct{} // nil once revoked
	active     metric.Int64UpDownCounter
	handshakes metric.Int64Counter
}

func newConnections(active metric.Int64UpDownCounter, handshakes metric.Int64Counter) connections {
	ctx, cancel := context.WithCancel(context.Background())
	return connections{ctx: ctx, cancel: cancel, open: make(map[*socket]struct{}),
		active: active, handshakes: handshakes}
}

type socket struct {
	net.Conn
	owner     *connections
	labels    metric.MeasurementOption
	closeOnce sync.Once
	closeErr  error
}

func (s *socket) Close() error {
	s.closeOnce.Do(func() {
		c := s.owner
		c.mu.Lock()
		if s.labels != nil {
			c.active.Add(context.Background(), -1, s.labels)
		}
		delete(c.open, s)
		c.mu.Unlock()
		s.closeErr = s.Conn.Close()
	})
	return s.closeErr
}

func (c *connections) close() {
	c.cancel()
	c.mu.Lock()
	open := c.open
	c.open = nil
	c.mu.Unlock()
	for s := range open {
		_ = s.Close()
	}
}

func (g *generation) configure(tr *http.Transport) {
	tr.TLSClientConfig = g.identity.ClientConfig()
	tr.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		// net/http derives addr from the rewritten URL, independently of
		// the original Host header preserved for the application.
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		// net/http may detach a pending dial from the request's cancellation.
		// Retirement must also interrupt DNS and TCP connection establishment.
		if g.ctx.Err() != nil {
			return nil, errUnavailable
		}
		dial, cancelDial := context.WithCancel(ctx)
		stop := context.AfterFunc(g.ctx, cancelDial)
		raw, err := tr.DialContext(dial, network, addr)
		stop()
		cancelDial()
		if err != nil {
			return nil, err
		}
		c := &g.connections
		s := &socket{Conn: raw, owner: c}
		c.mu.Lock()
		if c.open == nil || g.identity.Check() != nil {
			c.mu.Unlock()
			_ = raw.Close()
			return nil, errUnavailable
		}
		c.open[s] = struct{}{}
		c.mu.Unlock()

		cfg := tr.TLSClientConfig.Clone()
		cfg.ServerName = host
		conn := tls.Client(s, cfg)
		// DialTLSContext takes over the default transport's handshake timeout.
		handshake, cancel := context.WithTimeout(ctx, tr.TLSHandshakeTimeout)
		defer cancel()
		if err := conn.HandshakeContext(handshake); err != nil {
			_ = s.Close()
			return nil, err
		}
		chain := conn.ConnectionState().VerifiedChains[0]
		labels := metric.WithAttributes(
			attribute.String("direction", "client"), attribute.String("transport", "https"),
			attribute.String("local_root", g.identity.LocalRoot()),
			attribute.String("peer_root", tlsidentity.Fingerprint(chain[len(chain)-1])))
		// The handshake succeeded even if retirement now prevents admission.
		c.handshakes.Add(context.Background(), 1, labels)
		c.mu.Lock()
		if c.open == nil || g.identity.Check() != nil {
			c.mu.Unlock()
			_ = s.Close()
			return nil, errUnavailable
		}
		s.labels = labels
		c.active.Add(context.Background(), 1, labels)
		c.mu.Unlock()
		return conn, nil
	}
}
