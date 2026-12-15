package process

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/go-kratos/kratos/v2"

	"github.com/AsterLabsHQ/aster-gateway/kratos/internal/server/lifecycle"
	"github.com/AsterLabsHQ/aster-gateway/kratos/pkg/telemetry"
)

const (
	startupBudget = 30 * time.Second
	adminBudget   = 3 * time.Second
	wireBudget    = 4 * time.Second
	flushBudget   = 5 * time.Second
)

var errAppTimeout = errors.New("gateway shutdown timed out")

// Neither registry construction nor Wire rollback takes a context. Allow
// one second to unwind after a signal or the independent startup deadline.
func buildApp(ctx context.Context, build AppBuilder, rt *Runtime) (*kratos.App, func(), error) {
	if ctx.Err() != nil {
		return nil, nil, ctx.Err()
	}
	var app *kratos.App
	var cleanup func()
	var err error
	done := make(chan struct{})
	go func() {
		app, cleanup, err = build(rt)
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		rt.Lifecycle.Drain()
		select {
		case <-done:
		case <-time.After(time.Second):
			return nil, nil, fmt.Errorf("gateway initialization did not stop: %w", ctx.Err())
		}
	}
	if ctx.Err() == context.DeadlineExceeded {
		return nil, cleanup, errors.Join(err, ctx.Err())
	}
	return app, cleanup, err
}

type shutdownPlan struct {
	transportBy time.Time
}

func runApp(ctx context.Context, logger *slog.Logger, app *kratos.App, state *lifecycle.State) (shutdownPlan, error) {
	if ctx.Err() != nil {
		state.Drain()
		return shutdownPlan{}, nil
	}
	appRun := startPhase(logger, "gateway shutdown", app.Run)
	select {
	case err := <-appRun.done:
		state.Drain()
		return shutdownPlan{}, err
	case <-ctx.Done():
	}
	<-state.Drain()
	plan := shutdownPlan{time.Now().Add(state.ShutdownTimeout())}
	stopErr := app.Stop()
	join, cancel := context.WithDeadlineCause(context.Background(), plan.transportBy, errAppTimeout)
	defer cancel()
	return plan, errors.Join(stopErr, appRun.wait(join))
}

// Reserve each phase's window and leave the final 3s safety margin unused.
func (p shutdownPlan) cleanup(logger *slog.Logger, admin func(context.Context) error, release, flush func()) error {
	if p.transportBy.IsZero() {
		p.transportBy = time.Now()
	}
	adminBy := p.transportBy.Add(adminBudget)
	wireBy := adminBy.Add(wireBudget)
	err := finishBy(logger, "management shutdown", admin, adminBudget, adminBy)
	// A readiness check may still be using Wire resources.
	if err == nil && release != nil {
		err = finishBy(logger, "Wire cleanup", func(context.Context) error { release(); return nil }, wireBudget, wireBy)
	}
	if flush != nil {
		err = errors.Join(err, finishBy(logger, "telemetry flush", func(context.Context) error { flush(); return nil }, flushBudget, wireBy.Add(flushBudget)))
	}
	return err
}

func finishBy(logger *slog.Logger, name string, run func(context.Context) error, budget time.Duration, deadline time.Time) error {
	ctx, cancel := context.WithTimeout(context.Background(), min(budget, time.Until(deadline)))
	defer cancel()
	p := startPhase(logger, name, func() error { return run(ctx) })
	if err := p.wait(ctx); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

type phase struct {
	done     chan error
	timedOut chan struct{}
}

// An unbuffered handoff gives the error to exactly one owner, even when
// management Close fails after Shutdown has exhausted its budget.
func startPhase(logger *slog.Logger, name string, run func() error) phase {
	p := phase{make(chan error), make(chan struct{})}
	go func() {
		err := run()
		select {
		case p.done <- err:
		case <-p.timedOut:
			if err != nil {
				logger.LogAttrs(context.Background(), slog.LevelError, name+" failed after deadline", telemetry.ErrorLogAttrs(err)...)
			}
		}
	}()
	return p
}

func (p phase) wait(ctx context.Context) error {
	select {
	case err := <-p.done:
		return err
	case <-ctx.Done():
		// Prefer a completed phase if both cases are ready.
		select {
		case err := <-p.done:
			return err
		default:
			close(p.timedOut)
			return context.Cause(ctx)
		}
	}
}
