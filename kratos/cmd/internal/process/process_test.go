package process

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"reflect"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/go-kratos/kratos/v2"
	kratoshttp "github.com/go-kratos/kratos/v2/transport/http"
	"go.opentelemetry.io/otel"

	"github.com/AsterLabsHQ/aster-gateway/kratos/internal/conf"
	"github.com/AsterLabsHQ/aster-gateway/kratos/internal/server/httpbase"
	"github.com/AsterLabsHQ/aster-gateway/kratos/internal/server/lifecycle"
	"github.com/AsterLabsHQ/aster-gateway/kratos/pkg/telemetry"
)

func TestManagementConfiguration(t *testing.T) {
	t.Setenv("ONES_ADMIN_ADDR", "")
	t.Setenv("ONES_DRAIN_WAIT", "")
	if addr, err := adminAddress(); err != nil || addr != "127.0.0.1:18080" {
		t.Fatalf("default admin address %q: %v", addr, err)
	}
	if wait, err := drainWait(); err != nil || wait != 10*time.Second {
		t.Fatalf("default drain window %s: %v", wait, err)
	}
	for _, bad := range []string{"localhost:80", ":80", "0.0.0.0:80", "127.0.0.1:0", "[::1%eth0]:80", "192.0.2.1:80"} {
		t.Setenv("ONES_ADMIN_ADDR", bad)
		if _, err := adminAddress(); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	t.Setenv("ONES_ADMIN_ADDR", "[::1]:18080")
	if _, err := adminAddress(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"-1s", "invalid"} {
		t.Setenv("ONES_DRAIN_WAIT", bad)
		if _, err := drainWait(); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func loopback(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

func TestHTTPCommandExitCodes(t *testing.T) {
	l := loopback(t)
	t.Setenv("ONES_ADMIN_ADDR", l.Addr().String())
	t.Setenv("ONES_DRAIN_WAIT", "0s")
	t.Setenv("ONES_DISCOVERY_MODE", "invalid")
	state := lifecycle.New(0)
	stop := startAdmin(l, state)
	command := func(args ...string) int {
		return httpExitCode(t.Context(), NewLogger(io.Discard), conf.RoleBusinessGateway, nil, args)
	}
	for _, args := range [][]string{{"serve", "extra"}, {"worker"}, {"probe"}, {"probe", "unknown"}, {"probe", "live", "extra"}, {"drain", "extra"}, {"probe", "ready"}, {"probe", "startup"}} {
		if command(args...) != 1 {
			t.Errorf("unexpected success for %q", args)
		}
	}
	if command("probe", "live") != 0 || command("drain") != 0 || command("drain") != 0 {
		t.Fatal("management commands required business configuration")
	}
	if err := stop(t.Context()); err != nil {
		t.Fatal(err)
	}
	if command("probe", "live") != 1 || command("drain") != 1 {
		t.Fatal("management commands succeeded after shutdown")
	}
}

func TestServeAndDrain(t *testing.T) {
	tracer, meter, prop := otel.GetTracerProvider(), otel.GetMeterProvider(), otel.GetTextMapPropagator()
	t.Run("preStop", func(t *testing.T) { exerciseDrain(t, true) })
	t.Run("signal", func(t *testing.T) { exerciseDrain(t, false) })
	if tracer != otel.GetTracerProvider() || meter != otel.GetMeterProvider() || !reflect.DeepEqual(prop, otel.GetTextMapPropagator()) {
		t.Fatal("serve changed the global telemetry providers or propagator")
	}
}

func exerciseDrain(t *testing.T, preStop bool) {
	const wait = 50 * time.Millisecond
	admin, business := loopback(t), loopback(t)
	t.Setenv("ONES_ADMIN_ADDR", admin.Addr().String())
	t.Setenv("ONES_DRAIN_WAIT", wait.String())
	t.Setenv("ONES_GATEWAY_TIMEOUT", "40s")
	t.Setenv("ONES_DISCOVERY_MODE", "static")
	t.Setenv("ONES_OTEL_ENABLED", "false")
	logger := NewLogger(io.Discard)
	ctx, signal := context.WithCancel(t.Context())
	defer signal()
	state := lifecycle.New(wait)
	command := func(args ...string) int {
		return httpExitCode(t.Context(), logger, conf.RoleBusinessGateway, nil, args)
	}
	var invalid, cleaned atomic.Bool
	started, handling, stopping := make(chan struct{}), make(chan struct{}), make(chan struct{})
	finish := make(chan struct{})
	build := func(rt *Runtime) (*kratos.App, func(), error) {
		if command("probe", "live") != 0 || command("probe", "startup") != 1 || command("probe", "ready") != 1 {
			return nil, nil, errors.New("incorrect probe state during Wire initialization")
		}
		srv := kratoshttp.NewServer(kratoshttp.Listener(business), kratoshttp.Address(business.Addr().String()))
		srv.RegisterOnShutdown(func() { close(stopping) })
		srv.HandleFunc("/long", func(w http.ResponseWriter, r *http.Request) {
			close(handling)
			select {
			case <-finish:
				_, _ = io.WriteString(w, "complete")
			case <-r.Context().Done():
				t.Error("in-flight request canceled")
			}
		})
		opts := rt.Lifecycle.Options(httpbase.GracefulStopTimeout(rt.Config.HTTP.Timeout), func() error {
			if invalid.Load() {
				return errors.New("expired")
			}
			return nil
		})
		opts = append(opts, rt.Lifecycle.Server(srv), kratos.AfterStart(func(context.Context) error {
			close(started)
			return nil
		}))
		return kratos.New(opts...), func() {
			if command("probe", "live") != 1 {
				t.Error("management listener outlived Wire resources")
			}
			cleaned.Store(true)
		}, nil
	}
	done := make(chan error, 1)
	go func() {
		done <- serve(ctx, logger, conf.RoleBusinessGateway, build, admin, state, telemetry.WithSetGlobal(false))
	}()
	await := func(event <-chan struct{}) {
		t.Helper()
		select {
		case <-event:
		case err := <-done:
			t.Fatalf("early shutdown: %v", err)
		case <-time.After(5 * time.Second):
			t.Fatal("gateway did not reach expected state")
		}
	}
	await(started)
	if command("probe", "startup") != 0 || command("probe", "ready") != 0 {
		t.Fatal("startup did not publish readiness")
	}
	invalid.Store(true)
	if command("probe", "ready") != 1 || command("probe", "live") != 0 {
		t.Fatal("invalid identity must affect only readiness")
	}
	invalid.Store(false)
	if state.ShutdownTimeout() != 45*time.Second || !state.Ready() {
		t.Fatal("incorrect shutdown budget or identity did not recover")
	}
	response := make(chan string, 1)
	go func() {
		client := http.Client{Timeout: 5 * time.Second}
		resp, err := client.Get("http://" + business.Addr().String() + "/long")
		if err != nil {
			response <- err.Error()
			return
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		response <- string(body)
	}()
	await(handling)
	begin := time.Now()
	if preStop {
		if command("drain") != 0 || time.Since(begin) < wait || command("probe", "ready") != 1 {
			t.Fatal("drain command did not wait for withdrawal")
		}
	}
	signal()
	await(stopping)
	if time.Since(begin) < wait || command("probe", "live") != 0 || command("probe", "ready") != 1 || cleaned.Load() {
		t.Fatal("incorrect management state during HTTP shutdown")
	}
	close(finish)
	if got := <-response; got != "complete" {
		t.Fatalf("in-flight response %q", got)
	}
	select {
	case err := <-done:
		if err != nil || !cleaned.Load() {
			t.Fatalf("shutdown failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown did not finish")
	}
}

func TestCleanupOrder(t *testing.T) {
	var order string
	err := (shutdownPlan{}).cleanup(NewLogger(io.Discard),
		func(context.Context) error { order += "admin"; return nil },
		func() { order += " wire" }, func() { order += " flush" })
	if err != nil || order != "admin wire flush" {
		t.Fatalf("cleanup order %q: %v", order, err)
	}
}

// Simulate a transport finishing its last request under Kratos's actual
// Stop context. No real network operations are allowed on the fake clock.
type slowTransport struct{}

func (slowTransport) Start(context.Context) error { return nil }
func (slowTransport) Stop(ctx context.Context) error {
	select {
	case <-time.After(25 * time.Second):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestConfiguredLongShutdown(t *testing.T) {
	// Initialize the process-wide signal dispatcher outside the test clock.
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Kill)
	defer signal.Stop(signals)
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithCancel(context.Background())
		defer stop()
		state := lifecycle.New(10 * time.Second)
		opts := state.Options(httpbase.GracefulStopTimeout(30*time.Second), nil)
		app := kratos.New(append(opts, kratos.Server(slowTransport{}), kratos.AfterStart(func(context.Context) error {
			if !state.Ready() {
				t.Error("gateway never ready")
			}
			drained := state.Drain()
			if state.Ready() {
				t.Error("gateway still ready during propagation")
			}
			select {
			case <-drained:
				t.Error("propagation wait skipped")
			default:
			}
			time.Sleep(3 * time.Second)
			stop()
			return nil
		}))...)
		start := time.Now()
		if _, err := runApp(ctx, NewLogger(io.Discard), app, state); err != nil {
			t.Fatal(err)
		}
		if elapsed := time.Since(start); elapsed != 35*time.Second {
			t.Fatalf("drain plus transport stop took %s", elapsed)
		}
	})
}
