// Package process provides startup utilities that require no application storage.
package process

import (
	"context"
	"io"
	"log/slog"
	"os"
	"time"

	"github.com/go-kratos/kratos/v2"
	"github.com/go-kratos/kratos/v2/log"

	"github.com/AsterLabsHQ/aster-gateway/kratos/internal/conf"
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

func StartTelemetry(processContext context.Context, cfg conf.Config) (*telemetry.Provider, func(), error) {
	tel, err := telemetry.Init(processContext, telemetryConfigFromPlatform(cfg.Role, cfg.Telemetry))
	if err != nil {
		return nil, nil, err
	}
	return tel, telemetryCleanup(tel.Shutdown), nil
}

func telemetryCleanup(shutdown func(context.Context) error) func() {
	return func() {
		shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 5*time.Second)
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
	if len(os.Args) > 2 || len(os.Args) == 2 && os.Args[1] != "serve" {
		logger.Error("expected no arguments or serve", "role", role)
		return 1
	}
	cfg, err := conf.Load(role, os.Getenv)
	if err != nil {
		logger.Error("invalid HTTP configuration", "role", role, "detail", err.Error())
		return 1
	}
	tel, stop, err := StartTelemetry(context.Background(), cfg)
	if err != nil {
		logHTTPFailure(logger, role, "telemetry initialization failed", err)
		return 1
	}
	defer stop()
	app, cleanup, err := build(&Runtime{Config: cfg, Logger: logger, Telemetry: tel})
	if err != nil {
		logHTTPFailure(logger, role, "HTTP service initialization failed", err)
		return 1
	}
	defer cleanup()
	logger.Info("HTTP service configured", "role", role, "http_addr", cfg.HTTP.Addr, "http_timeout", cfg.HTTP.Timeout)
	if err := app.Run(); err != nil {
		logHTTPFailure(logger, role, "HTTP service stopped", err)
		return 1
	}
	return 0
}
