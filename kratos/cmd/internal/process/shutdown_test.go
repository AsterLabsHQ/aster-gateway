package process

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/go-kratos/kratos/v2"

	"github.com/AsterLabsHQ/aster-gateway/kratos/internal/conf"
	"github.com/AsterLabsHQ/aster-gateway/kratos/internal/server/lifecycle"
	"github.com/AsterLabsHQ/aster-gateway/kratos/pkg/telemetry"
)

// Allow the real admin server to run on the synthetic clock without network I/O.
type idleListener chan struct{}

func (l idleListener) Accept() (net.Conn, error) { <-l; return nil, net.ErrClosed }
func (l idleListener) Close() error              { close(l); return nil }
func (l idleListener) Addr() net.Addr            { return &net.TCPAddr{} }

func TestBlockedWireStartup(t *testing.T) {
	t.Setenv("ONES_DISCOVERY_MODE", "static")
	t.Setenv("ONES_OTEL_ENABLED", "false")
	for _, name := range []string{"constructor", "rollback"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				unblock := make(chan struct{})
				defer close(unblock)
				build := func(*Runtime) (*kratos.App, func(), error) {
					if name == "rollback" {
						// Wire invokes earlier providers' cleanup before returning an error.
						defer func() { <-unblock }()
						return nil, nil, errors.New("provider failed")
					}
					<-unblock
					return nil, nil, nil
				}
				start := time.Now()
				err := serve(context.Background(), NewLogger(io.Discard), conf.RoleBusinessGateway,
					build, make(idleListener), lifecycle.New(0), telemetry.WithSetGlobal(false))
				if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != startupBudget+time.Second {
					t.Fatalf("startup returned after %s with %v", time.Since(start), err)
				}
			})
		})
	}
}

func TestCompletionAtDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 0)
		defer cancel()
		want := errors.New("completed")
		p := startPhase(NewLogger(io.Discard), "shutdown", func() error { return want })
		synctest.Wait()
		if err := p.wait(ctx); err != want {
			t.Fatalf("lost completion at deadline: %v", err)
		}
	})
}

func TestManagementShutdownFailure(t *testing.T) {
	for _, name := range []string{"immediate", "late"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var output bytes.Buffer
				var cleaned, flushed bool
				release := make(chan struct{})
				failure := &net.OpError{Op: "close", Err: errors.New("private-address")}
				err := (shutdownPlan{}).cleanup(NewLogger(&output), func(ctx context.Context) error {
					if name == "late" {
						<-release
					}
					return errors.Join(ctx.Err(), failure)
				}, func() { cleaned = true }, func() { flushed = true })
				close(release)
				synctest.Wait()
				if cleaned || !flushed {
					t.Fatalf("Wire cleanup=%v, telemetry flushed=%v", cleaned, flushed)
				}
				if name == "immediate" {
					if !errors.Is(err, failure) {
						t.Fatalf("management error lost: %v", err)
					}
					return
				}
				log := output.String()
				if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(log, "management shutdown failed after deadline") ||
					!strings.Contains(log, "*net.OpError") || strings.Contains(log, "private-address") {
					t.Fatalf("late error: %v, log=%s", err, log)
				}
			})
		})
	}
}
