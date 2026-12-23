// Package tlsidentity watches the gateway's outbound mTLS identity.
package tlsidentity

import (
	"crypto/sha256"
	"errors"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AsterLabsHQ/aster-gateway/kratos/pkg/telemetry"
)

const pollInterval = 30 * time.Second

type Config struct {
	CA, Cert, Key string
	Now           func() time.Time
}

type Loader struct {
	cfg      Config
	logger   *slog.Logger
	onChange func(*Snapshot)
	metrics  instruments
	current  atomic.Pointer[Snapshot]

	reloadMu sync.Mutex
	hashes   [3][sha256.Size]byte
	// Expiry must not wait on file I/O. Only publication and invalidation
	// share this lock, serializing callbacks across timer and reload events.
	mu      sync.Mutex
	expiry  *time.Timer
	stopped bool
}

// New publishes the initial identity synchronously. onChange receives nil at
// expiry. It must not call Reload or cleanup from inside the callback.
func New(cfg Config, logger *slog.Logger, p *telemetry.Provider, onChange func(*Snapshot)) (*Loader, func(), error) {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if logger == nil {
		logger = slog.Default()
	}
	l := &Loader{cfg: cfg, logger: logger, onChange: onChange}
	if err := l.registerMetrics(p.MeterProvider()); err != nil {
		return nil, nil, err
	}
	if err := l.Reload(); err != nil {
		_ = l.metrics.registration.Unregister()
		return nil, nil, err
	}
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(pollInterval)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				_ = l.Reload()
			}
		}
	}()
	return l, sync.OnceFunc(func() {
		close(stop)
		<-done
		l.mu.Lock()
		l.stopped = true
		if l.expiry != nil {
			l.expiry.Stop()
		}
		l.mu.Unlock()
		_ = l.metrics.registration.Unregister()
	}), nil
}

// Reload rejects a bad replacement without disturbing a still-valid identity.
func (l *Loader) Reload() error {
	l.reloadMu.Lock()
	defer l.reloadMu.Unlock()
	s, err := l.load()
	if err != nil {
		l.expire()
		l.metrics.reload("failed", err.Error())
		l.logger.Warn("TLS identity reload failed", "reason", err.Error())
		return err
	}
	if s != nil {
		l.metrics.reload("ok", "")
		leaf := s.pair.Leaf
		l.logger.Info("TLS identity loaded", "not_after", s.notAfter,
			"uri_san", leaf.URIs[0].String(), "roots", s.fingerprints)
	}
	return nil
}

func (l *Loader) load() (*Snapshot, error) {
	var files [3][]byte
	var hashes [3][sha256.Size]byte
	for i, path := range [...]string{l.cfg.CA, l.cfg.Cert, l.cfg.Key} {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, errors.New("read")
		}
		files[i], hashes[i] = data, sha256.Sum256(data)
	}
	if hashes == l.hashes && l.current.Load() != nil {
		// A revoked snapshot is retained for metrics only. Revalidate and
		// republish even identical files when the wall clock recovers.
		// While still active, follow a clock that has moved forward.
		l.mu.Lock()
		active := l.expiry != nil
		remaining := l.current.Load().remaining()
		if active && remaining > 0 && !l.stopped {
			l.expiry.Reset(remaining)
		}
		l.mu.Unlock()
		if active {
			return nil, l.current.Load().Check()
		}
	}
	s, err := parse(files[0], files[1], files[2], l.cfg.Now)
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	remaining := s.remaining()
	if remaining <= 0 || l.stopped {
		return nil, errExpired
	}
	if l.expiry != nil {
		l.expiry.Stop()
	}
	l.hashes = hashes
	l.current.Store(s)
	l.expiry = time.AfterFunc(remaining, l.expire)
	l.onChange(s)
	return s, nil
}

func (l *Loader) expire() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.stopped || l.expiry == nil {
		return
	}
	// The wall clock may have moved back or a new snapshot may have
	// replaced the one that scheduled this callback.
	if remaining := l.current.Load().remaining(); remaining > 0 {
		l.expiry.Reset(remaining)
		return
	}
	l.expiry.Stop()
	l.expiry = nil
	// Retain the expired snapshot for reporting its remaining lifetime.
	l.onChange(nil)
}
