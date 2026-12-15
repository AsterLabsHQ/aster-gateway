package gateway

import (
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"net/url"
	"sync"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/AsterLabsHQ/aster-gateway/kratos/internal/conf"
	"github.com/AsterLabsHQ/aster-gateway/kratos/pkg/telemetry"
	"github.com/AsterLabsHQ/aster-gateway/kratos/pkg/tlsidentity"
)

// Transports owns one identity and publishes all k8s backend pairs together.
// A nil receiver denotes a static or discovery-based gateway.
type Transports struct {
	origins    map[conf.Role]*url.URL
	grace      time.Duration
	interval   func() time.Duration
	active     metric.Int64UpDownCounter
	handshakes metric.Int64Counter
	rotations  metric.Int64Counter
	loader     *tlsidentity.Loader

	mu      sync.Mutex
	current *generation
	retired map[*generation]*time.Timer
	timer   *time.Timer
}

type generation struct {
	identity *tlsidentity.Snapshot
	backends map[conf.Role]*backend
	busy     int // protected by Transports.mu, includes streaming response bodies
	connections
}

func connectionAge() time.Duration {
	return 18*time.Minute + rand.N(4*time.Minute)
}

func NewTransports(cfg conf.Config, logger *slog.Logger, p *telemetry.Provider) (*Transports, func(), error) {
	if cfg.Discovery.Mode != conf.DiscoveryK8s {
		return nil, func() {}, nil
	}
	d := cfg.Discovery
	return newTransports(cfg, logger, p, tlsidentity.Config{CA: d.CA, Cert: d.Cert, Key: d.Key}, connectionAge)
}

func newTransports(cfg conf.Config, logger *slog.Logger, p *telemetry.Provider, files tlsidentity.Config, interval func() time.Duration) (*Transports, func(), error) {
	t := &Transports{origins: cfg.Upstreams, grace: cfg.HTTP.Timeout + 5*time.Second, interval: interval,
		retired: make(map[*generation]*time.Timer)}
	meter := p.MeterProvider().Meter("github.com/AsterLabsHQ/aster-gateway/kratos/internal/server/gateway")
	var err error
	t.active, err = meter.Int64UpDownCounter("ones.tls.connections.active", metric.WithUnit("{connection}"))
	if err != nil {
		return nil, nil, err
	}
	// Short-lived writes can open and close between active-count samples.
	t.handshakes, err = meter.Int64Counter("ones.tls.handshakes", metric.WithUnit("{handshake}"))
	if err != nil {
		return nil, nil, err
	}
	t.rotations, err = meter.Int64Counter("ones.tls.transport.rotations")
	if err != nil {
		return nil, nil, err
	}
	loader, stop, err := tlsidentity.New(files, logger, p, t.update)
	if err != nil {
		return nil, nil, err
	}
	t.loader = loader
	return t, sync.OnceFunc(func() {
		stop()
		t.update(nil)
	}), nil
}

var errUnavailable = errors.New("no valid upstream identity")

func (t *Transports) check() error {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.current == nil {
		return errUnavailable
	}
	return t.current.identity.Check()
}

func (t *Transports) acquire(role conf.Role) (*backend, func(), bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	g := t.current
	if g == nil || g.backends[role] == nil || g.identity.Check() != nil {
		return nil, nil, false
	}
	g.busy++
	return g.backends[role], func() {
		t.mu.Lock()
		g.busy--
		closeNow := g.busy == 0 && t.retired[g] != nil
		t.mu.Unlock()
		if closeNow {
			t.discard(g)
		}
	}, true
}

// Reload and expiry callbacks are serialized by the loader. A stale age timer
// must never swap an obsolete certificate back into use.
func (t *Transports) update(s *tlsidentity.Snapshot) {
	t.rotate(nil, s)
}

func (t *Transports) rotate(expected *generation, s *tlsidentity.Snapshot) {
	t.mu.Lock()
	old := t.current
	if expected != nil && (expected != old || s.Check() != nil) {
		t.mu.Unlock()
		return
	}
	if t.timer != nil {
		t.timer.Stop()
	}
	if s == nil {
		// Expiry and Wire cleanup revoke even previously retired generations.
		t.current = nil
		retired := t.retired
		t.retired = make(map[*generation]*time.Timer)
		t.mu.Unlock()
		if old != nil {
			old.close()
		}
		for g, timer := range retired {
			timer.Stop()
			g.close()
		}
		return
	}
	g := &generation{identity: s, backends: make(map[conf.Role]*backend),
		connections: newConnections(t.active, t.handshakes)}
	for role, origin := range t.origins {
		g.backends[role] = transportPair(origin, g)
	}
	t.current = g
	t.timer = time.AfterFunc(t.interval(), func() { t.rotate(g, s) })
	draining := old != nil && old.busy != 0
	if draining {
		t.retired[old] = time.AfterFunc(t.grace, func() { t.discard(old) })
	}
	t.mu.Unlock()

	if old == nil {
		return
	}
	reason := "reload"
	if expected != nil {
		reason = "age"
	}
	t.rotations.Add(context.Background(), 1, metric.WithAttributes(attribute.String("reason", reason)))
	if draining {
		old.closeIdle()
	} else {
		old.close()
	}
}

func (t *Transports) discard(g *generation) {
	t.mu.Lock()
	timer := t.retired[g]
	delete(t.retired, g)
	t.mu.Unlock()
	if timer != nil {
		timer.Stop()
		g.close()
	}
}

func (g *generation) closeIdle() {
	for _, b := range g.backends {
		b.closeIdle()
	}
}

func (g *generation) close() {
	g.connections.close()
	g.closeIdle()
}
