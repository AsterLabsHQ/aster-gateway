// Package lifecycle connects the process's management listener to the gateway.
package lifecycle

import (
	"context"
	"errors"
	"os"
	"sync/atomic"
	"time"

	"github.com/go-kratos/kratos/v2"
	kratoshttp "github.com/go-kratos/kratos/v2/transport/http"
)

type State struct {
	wait, shutdown time.Duration
	check          func() error
	started        atomic.Bool
	draining       atomic.Bool
	failed         atomic.Bool
	drained        chan struct{}
}

func New(wait time.Duration) *State {
	return &State{wait: wait, drained: make(chan struct{})}
}

// Options runs once during injection. AfterStart publishes the readiness
// check to the admin listener, which may already have received a preStop.
func (s *State) Options(shutdown time.Duration, check func() error) []kratos.Option {
	s.shutdown, s.check = shutdown, check
	return []kratos.Option{
		// The outer process handles signals even during initialization. An
		// empty signal list would subscribe Kratos v2 to every signal.
		kratos.Signal(os.Kill),
		kratos.StopTimeout(shutdown),
		kratos.AfterStart(func(context.Context) error {
			s.started.Store(true)
			return nil
		}),
		kratos.BeforeStop(func(context.Context) error {
			<-s.Drain()
			return nil
		}),
	}
}

func (s *State) ShutdownTimeout() time.Duration { return s.shutdown }
func (s *State) Started() bool                  { return s.started.Load() }
func (s *State) DrainFailed() bool              { return s.failed.Load() }

func (s *State) Ready() bool {
	if !s.Started() || s.draining.Load() {
		return false
	}
	return (s.check == nil || s.check() == nil) && !s.draining.Load()
}

// Drain withdraws readiness immediately. preStop, SIGTERM and concurrent
// callers share one propagation window, even if the first client disconnects.
func (s *State) Drain() <-chan struct{} {
	if s.draining.CompareAndSwap(false, true) {
		if s.wait == 0 {
			close(s.drained)
		} else {
			time.AfterFunc(s.wait, func() { close(s.drained) })
		}
	}
	return s.drained
}

// Server preserves the HTTP endpoint used by Kratos to bind before AfterStart.
func (s *State) Server(server *kratoshttp.Server) kratos.Option {
	return kratos.Server(&businessServer{server, s})
}

type businessServer struct {
	*kratoshttp.Server
	state *State
}

func (b *businessServer) Stop(ctx context.Context) error {
	b.state.Drain()
	// Kratos v2 can return nil after a forced Close with live handlers.
	// Keep the timeout visible so the owner skips unsafe Wire cleanup.
	err := b.Server.Stop(ctx)
	if err = errors.Join(err, ctx.Err()); err != nil {
		b.state.failed.Store(true)
	}
	return err
}
