package process

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/go-kratos/kratos/v2"

	"github.com/AsterLabsHQ/aster-gateway/kratos/internal/server/lifecycle"
)

const (
	adminBudget = 3 * time.Second
	wireBudget  = 4 * time.Second
	flushBudget = 5 * time.Second
)

var errAppTimeout = errors.New("gateway shutdown timed out")

// Registry constructors can block without a context. Bound their unwind on
// termination before any business listener has been advertised.
func buildApp(ctx context.Context, build AppBuilder, rt *Runtime) (*kratos.App, func(), error) {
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
			return nil, nil, errors.New("gateway initialization did not stop")
		}
	}
	return app, cleanup, err
}

type shutdownPlan struct {
	transportBy time.Time
}

func runApp(ctx context.Context, app *kratos.App, state *lifecycle.State) (shutdownPlan, error) {
	if ctx.Err() != nil {
		state.Drain()
		return shutdownPlan{}, nil
	}
	done := make(chan error, 1)
	go func() { done <- app.Run() }()
	select {
	case err := <-done:
		state.Drain()
		return shutdownPlan{}, err
	case <-ctx.Done():
	}
	<-state.Drain()
	plan := shutdownPlan{time.Now().Add(state.ShutdownTimeout())}
	stopErr := app.Stop()
	select {
	case err := <-done:
		return plan, errors.Join(stopErr, err)
	case <-time.After(time.Until(plan.transportBy)):
		return plan, errors.Join(stopErr, errAppTimeout)
	}
}

// Reserve each phase's window and leave the final 3s safety margin unused.
func (p shutdownPlan) cleanup(admin func(context.Context) error, release, flush func()) error {
	if p.transportBy.IsZero() {
		p.transportBy = time.Now()
	}
	adminBy := p.transportBy.Add(adminBudget)
	wireBy := adminBy.Add(wireBudget)
	err := finishBy("management shutdown", admin, adminBudget, adminBy)
	// A readiness check may still be using Wire resources.
	if err == nil && release != nil {
		err = finishBy("Wire cleanup", func(context.Context) error { release(); return nil }, wireBudget, wireBy)
	}
	if flush != nil {
		err = errors.Join(err, finishBy("telemetry flush", func(context.Context) error { flush(); return nil }, flushBudget, wireBy.Add(flushBudget)))
	}
	return err
}

func finishBy(name string, run func(context.Context) error, budget time.Duration, deadline time.Time) error {
	ctx, cancel := context.WithTimeout(context.Background(), min(budget, time.Until(deadline)))
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- run(ctx) }()
	var err error
	select {
	case err = <-done:
	case <-ctx.Done():
		err = ctx.Err()
	}
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}
