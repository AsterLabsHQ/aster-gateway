package process

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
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

// Simulate a transport whose Stop ignores cancellation until the child exits.
type stuckTransport struct{}

func (stuckTransport) Start(context.Context) error { return nil }
func (stuckTransport) Stop(context.Context) error  { select {} }

func TestTerminationExitCode(t *testing.T) {
	const child = "ASTER_GATEWAY_TERMINATION_TEST"
	mode := os.Getenv(child)
	if mode == "" {
		for _, tc := range []struct {
			mode string
			code int
		}{{"normal", 0}, {"timeout", 1}} {
			t.Run(tc.mode, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
				defer cancel()
				cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestTerminationExitCode$")
				cmd.Env = append(os.Environ(), child+"="+tc.mode)
				out, err := cmd.CombinedOutput()
				log := string(out)
				t.Log(log)
				if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != tc.code ||
					!strings.Contains(log, "readiness withdrawn") ||
					strings.Contains(log, "released Wire") != (tc.code == 0) ||
					strings.Contains(log, "skipping Wire cleanup") != (tc.code == 1) {
					t.Fatalf("unexpected exit: %v, output=%s", err, log)
				}
			})
		}
		return
	}

	// Isolate process-global signal handlers, logging and telemetry in the child.
	l := loopback(t)
	t.Setenv("ONES_ADMIN_ADDR", l.Addr().String())
	t.Setenv("ONES_DISCOVERY_MODE", "static")
	t.Setenv("ONES_OTEL_ENABLED", "false")
	t.Setenv("ONES_DRAIN_WAIT", "10ms")
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	terminate := func() error {
		self, err := os.FindProcess(os.Getpid())
		if err != nil {
			return err
		}
		return self.Signal(syscall.SIGTERM)
	}
	var fallback context.Context
	if runtime.GOOS == "windows" {
		// Windows cannot send SIGTERM. Cancel the same context instead.
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		fallback = ctx
		terminate = func() error { cancel(); return nil }
	}
	build := func(rt *Runtime) (*kratos.App, func(), error) {
		opts := rt.Lifecycle.Options(100*time.Millisecond, nil)
		if mode == "timeout" {
			opts = append(opts, kratos.Server(stuckTransport{}))
		}
		opts = append(opts, kratos.AfterStart(func(context.Context) error {
			return terminate()
		}), kratos.BeforeStop(func(context.Context) error {
			if !rt.Lifecycle.Ready() {
				fmt.Println("readiness withdrawn")
			}
			return nil
		}))
		return kratos.New(opts...), func() { fmt.Println("released Wire") }, nil
	}
	if fallback != nil {
		os.Exit(httpExitCode(fallback, NewLogger(os.Stderr), conf.RoleBusinessGateway, build, nil))
	}
	os.Args = []string{"gateway", "serve"}
	os.Exit(RunHTTP(conf.RoleBusinessGateway, build))
}
