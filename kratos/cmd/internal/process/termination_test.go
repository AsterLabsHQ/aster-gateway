package process

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/go-kratos/kratos/v2"

	"github.com/AsterLabsHQ/aster-gateway/kratos/internal/conf"
)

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
				prepareSignalTest(cmd)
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
	terminate := terminationSignal()
	var fallback context.Context
	if terminate == nil {
		// A headless Windows runner has no console for Ctrl+Break.
		fmt.Println("no console, simulating cancellation")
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
