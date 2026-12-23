// Package process provides startup utilities that require no application storage.
package process

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/go-kratos/kratos/v2"
	"github.com/go-kratos/kratos/v2/log"

	"github.com/AsterLabsHQ/aster-gateway/kratos/internal/conf"
	"github.com/AsterLabsHQ/aster-gateway/kratos/internal/server/lifecycle"
	"github.com/AsterLabsHQ/aster-gateway/kratos/pkg/telemetry"
)

// Route diagnostics and request metadata through structured, filtered logs.
func NewLogger(output io.Writer) *slog.Logger {
	return slog.New(slog.NewJSONHandler(output, &slog.HandlerOptions{ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
		switch a.Key {
		case "password", "token", "authorization", "secret", "dsn":
			return slog.Attr{}
		}
		return a
	}})).With("service", "ones")
}

type frameworkLogger struct{ logger *slog.Logger }

func (l frameworkLogger) Log(level log.Level, keyvals ...any) error {
	// v2 middleware errors can contain full URLs. Only allow the severity across.
	if level >= log.LevelWarn {
		l.logger.Warn("gateway framework event", "severity", level.String())
	}
	return nil
}

func telemetryConfigFromPlatform(role conf.Role, cfg conf.TelemetryConfig) telemetry.Config {
	return telemetry.Config{
		Enabled:             cfg.Enabled,
		ServiceName:         cfg.ServiceName,
		ServiceRole:         string(role),
		OTLPEndpoint:        cfg.OTLPEndpoint,
		OTLPTracesEndpoint:  cfg.OTLPTracesEndpoint,
		OTLPMetricsEndpoint: cfg.OTLPMetricsEndpoint,
		Headers:             cfg.Headers.Value(),
		Insecure:            cfg.Insecure,
		MetricInterval:      cfg.MetricInterval,
		SampleRatio:         cfg.SampleRatio,
		SlowQueryThreshold:  cfg.SlowQueryThreshold,
	}
}

func StartTelemetry(processContext context.Context, cfg conf.Config, opts ...telemetry.Option) (*telemetry.Provider, func(), error) {
	tel, err := telemetry.Init(processContext, telemetryConfigFromPlatform(cfg.Role, cfg.Telemetry), opts...)
	if err != nil {
		return nil, nil, err
	}
	return tel, telemetryCleanup(tel.Shutdown), nil
}

func telemetryCleanup(shutdown func(context.Context) error) func() {
	return func() {
		shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), flushBudget)
		defer cancelShutdown()
		if err := shutdown(shutdownCtx); err != nil {
			attrs := []slog.Attr{slog.String("event", "telemetry.shutdown_failed")}
			attrs = append(attrs, telemetry.ErrorLogAttrs(err)...)
			slog.LogAttrs(shutdownCtx, slog.LevelWarn, "telemetry shutdown failed", attrs...)
		}
	}
}

// Runtime contains the common process dependencies. Each listener has its own Wire
// injector.
type Runtime struct {
	Config    conf.Config
	Logger    *slog.Logger
	Telemetry *telemetry.Provider
	Lifecycle *lifecycle.State
}

type AppBuilder func(*Runtime) (*kratos.App, func(), error)

func logHTTPFailure(logger *slog.Logger, role conf.Role, message string, err error) {
	attrs := []slog.Attr{slog.String("role", string(role))}
	attrs = append(attrs, telemetry.ErrorLogAttrs(err)...)
	logger.LogAttrs(context.Background(), slog.LevelError, message, attrs...)
}

// RunHTTP owns configuration, process logs and telemetry. The executable's
// injector supplies its listener, resources and shutdown function.
func RunHTTP(role conf.Role, build AppBuilder) int {
	logger := NewLogger(os.Stderr)
	slog.SetDefault(logger)
	log.SetLogger(frameworkLogger{logger})
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGQUIT)
	defer stop()
	return httpExitCode(ctx, logger, role, build, os.Args[1:])
}

func httpExitCode(ctx context.Context, logger *slog.Logger, role conf.Role, build AppBuilder, args []string) int {
	if err := runHTTP(ctx, logger, role, build, args); err != nil {
		logHTTPFailure(logger, role, "HTTP command failed", err)
		return 1
	}
	return 0
}

func runHTTP(ctx context.Context, logger *slog.Logger, role conf.Role, build AppBuilder, args []string) error {
	address, err := adminAddress()
	if err != nil {
		return err
	}
	if len(args) != 0 && (len(args) != 1 || args[0] != "serve") {
		return adminCommand(ctx, address, args)
	}
	wait, err := drainWait()
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	return serve(ctx, logger, role, build, listener, lifecycle.New(wait))
}

func serve(ctx context.Context, logger *slog.Logger, role conf.Role, build AppBuilder, listener net.Listener, state *lifecycle.State, opts ...telemetry.Option) (result error) {
	closeAdmin := startAdmin(listener, state)
	var cleanup, flush func()
	var plan shutdownPlan
	defer func() {
		if state.DrainFailed() || errors.Is(result, errAppTimeout) {
			logger.Error("business transport drain failed, skipping Wire cleanup", "role", role)
			cleanup = nil
		}
		result = errors.Join(result, plan.cleanup(logger, closeAdmin, cleanup, flush))
	}()
	cfg, err := conf.Load(role, os.Getenv)
	if err != nil {
		logger.Error("invalid HTTP configuration", "role", role, "detail", err.Error())
		return err
	}
	startup, cancel := context.WithTimeout(ctx, startupBudget)
	defer cancel()
	tel, stop, err := StartTelemetry(startup, cfg, opts...)
	if err != nil {
		return err
	}
	flush = stop
	app, release, err := buildApp(startup, build, &Runtime{Config: cfg, Logger: logger, Telemetry: tel, Lifecycle: state})
	cleanup = release
	cancel()
	if ctx.Err() == context.Canceled && (err == nil || err == context.Canceled) {
		state.Drain()
		return nil
	}
	if err != nil {
		return err
	}
	logger.Info("HTTP service configured", "role", role, "http_addr", cfg.HTTP.Addr,
		"http_timeout", cfg.HTTP.Timeout, "admin_addr", listener.Addr().String())
	plan, err = runApp(ctx, logger, app, state)
	return err
}
