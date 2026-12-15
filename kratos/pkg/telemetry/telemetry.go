// Package telemetry provides safe-by-default OpenTelemetry metrics and
// distributed tracing initialization, low-cardinality attribute enforcement,
// and instrumentation helpers for HTTP.
//
// Telemetry has no business-table or domain
// dependencies and executes no SQL statements directly.
package telemetry

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/metric"
	noopmetric "go.opentelemetry.io/otel/metric/noop"
	"go.opentelemetry.io/otel/propagation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.40.0"
	"go.opentelemetry.io/otel/trace"
	nooptrace "go.opentelemetry.io/otel/trace/noop"
)

const (
	defaultServiceName        = "ones"
	defaultMetricInterval     = 30 * time.Second
	defaultSampleRatio        = 1.0
	defaultSlowQueryThreshold = 200 * time.Millisecond
	defaultTracesURLPath      = "/v1/traces"
	defaultMetricsURLPath     = "/v1/metrics"
)

// DefaultConfig returns safe-by-default telemetry settings (disabled / noop).
func DefaultConfig() Config {
	return Config{
		Enabled:            false,
		ServiceName:        defaultServiceName,
		MetricInterval:     defaultMetricInterval,
		SampleRatio:        defaultSampleRatio,
		SlowQueryThreshold: defaultSlowQueryThreshold,
	}
}

// Config controls OpenTelemetry initialization. When Enabled is false or no
// OTLP endpoint is configured (and no test reader/processor is injected), Init
// downgrades cleanly to noop providers without making network calls.
type Config struct {
	Enabled             bool
	ServiceName         string
	ServiceRole         string
	OTLPEndpoint        string
	OTLPTracesEndpoint  string
	OTLPMetricsEndpoint string
	Headers             string
	Insecure            bool
	MetricInterval      time.Duration
	SampleRatio         float64
	SlowQueryThreshold  time.Duration
}

func (c Config) tracesEndpoint() string {
	if s := strings.TrimSpace(c.OTLPTracesEndpoint); s != "" {
		return s
	}
	return strings.TrimSpace(c.OTLPEndpoint)
}

func (c Config) metricsEndpoint() string {
	if s := strings.TrimSpace(c.OTLPMetricsEndpoint); s != "" {
		return s
	}
	return strings.TrimSpace(c.OTLPEndpoint)
}

type initOptions struct {
	metricReader  sdkmetric.Reader
	spanProcessor sdktrace.SpanProcessor
	setGlobal     bool
}

// Option customizes Init behavior (primarily for deterministic unit testing).
type Option func(*initOptions)

// WithMetricReader injects a custom SDK metric reader (for example sdkmetric.NewManualReader)
// instead of creating an OTLP/HTTP metric exporter.
func WithMetricReader(reader sdkmetric.Reader) Option {
	return func(o *initOptions) {
		o.metricReader = reader
	}
}

// WithSpanProcessor injects a custom SDK span processor (for example tracetest.NewSpanRecorder)
// instead of creating an OTLP/HTTP trace exporter.
func WithSpanProcessor(processor sdktrace.SpanProcessor) Option {
	return func(o *initOptions) {
		o.spanProcessor = processor
	}
}

// WithSetGlobal controls whether Init installs global OpenTelemetry providers
// and the W3C TraceContext/Baggage propagator. Defaults to true.
func WithSetGlobal(enable bool) Option {
	return func(o *initOptions) {
		o.setGlobal = enable
	}
}

// Provider manages initialized OpenTelemetry tracer and meter providers plus
// registered observable metric callbacks.
type Provider struct {
	tracesEnabled      bool
	metricsEnabled     bool
	tracerProvider     trace.TracerProvider
	meterProvider      metric.MeterProvider
	sdkTracerProvider  *sdktrace.TracerProvider
	sdkMeterProvider   *sdkmetric.MeterProvider
	propagator         propagation.TextMapPropagator
	slowQueryThreshold time.Duration

	mu           sync.Mutex
	shutdownDone bool
	httpInst     *HTTPInstruments
}

// Init constructs a telemetry Provider from cfg.
//
// When cfg.Enabled is false, or when a signal has no configured endpoint and no
// injected test processor/reader, that signal cleanly falls back to an OTel
// noop provider without failing startup.
func Init(ctx context.Context, cfg Config, opts ...Option) (*Provider, error) {
	options := initOptions{setGlobal: true}
	for _, opt := range opts {
		if opt != nil {
			opt(&options)
		}
	}

	prop := propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	)
	slowThreshold := cfg.SlowQueryThreshold
	if slowThreshold == 0 && !cfg.Enabled {
		slowThreshold = defaultSlowQueryThreshold
	}

	provider := &Provider{
		tracerProvider:     nooptrace.NewTracerProvider(),
		meterProvider:      noopmetric.NewMeterProvider(),
		propagator:         prop,
		slowQueryThreshold: slowThreshold,
	}

	if !cfg.Enabled {
		if options.setGlobal {
			otel.SetTextMapPropagator(prop)
			otel.SetTracerProvider(provider.tracerProvider)
			otel.SetMeterProvider(provider.meterProvider)
		}
		return provider, nil
	}

	serviceName := strings.TrimSpace(cfg.ServiceName)
	if serviceName == "" {
		serviceName = defaultServiceName
	}
	resAttrs := []attribute.KeyValue{semconv.ServiceName(serviceName)}
	if role := strings.TrimSpace(cfg.ServiceRole); role != "" {
		resAttrs = append(resAttrs, attribute.String("ones.role", role))
	}
	res := resource.NewWithAttributes(semconv.SchemaURL, resAttrs...)

	headers, err := parseOTLPHeaders(cfg.Headers)
	if err != nil {
		return nil, err
	}

	// Tracing setup (falls back safely to noop when no processor and no endpoint).
	var spanProcessor sdktrace.SpanProcessor
	if options.spanProcessor != nil {
		spanProcessor = options.spanProcessor
	} else if endpoint := cfg.tracesEndpoint(); endpoint != "" {
		expOpts, err := buildTraceExporterOptions(endpoint, cfg.Insecure, headers)
		if err != nil {
			return nil, fmt.Errorf("configure OTLP trace exporter: %w", err)
		}
		exporter, err := otlptracehttp.New(ctx, expOpts...)
		if err != nil {
			return nil, fmt.Errorf("create OTLP trace exporter: %w", err)
		}
		spanProcessor = sdktrace.NewBatchSpanProcessor(exporter)
	}
	if spanProcessor != nil {
		ratio := cfg.SampleRatio
		if ratio < 0 {
			ratio = 0
		} else if ratio > 1 {
			ratio = 1
		}
		tp := sdktrace.NewTracerProvider(
			sdktrace.WithResource(res),
			sdktrace.WithSampler(sdktrace.ParentBased(sdktrace.TraceIDRatioBased(ratio))),
			sdktrace.WithSpanProcessor(spanProcessor),
		)
		provider.sdkTracerProvider = tp
		provider.tracerProvider = tp
		provider.tracesEnabled = true
	}

	// Metrics setup (falls back safely to noop when no reader and no endpoint).
	var metricReader sdkmetric.Reader
	if options.metricReader != nil {
		metricReader = options.metricReader
	} else if endpoint := cfg.metricsEndpoint(); endpoint != "" {
		expOpts, err := buildMetricExporterOptions(endpoint, cfg.Insecure, headers)
		if err != nil {
			_ = provider.Shutdown(ctx)
			return nil, fmt.Errorf("configure OTLP metric exporter: %w", err)
		}
		exporter, err := otlpmetrichttp.New(ctx, expOpts...)
		if err != nil {
			_ = provider.Shutdown(ctx)
			return nil, fmt.Errorf("create OTLP metric exporter: %w", err)
		}
		interval := cfg.MetricInterval
		if interval <= 0 {
			interval = defaultMetricInterval
		}
		metricReader = sdkmetric.NewPeriodicReader(exporter, sdkmetric.WithInterval(interval))
	}
	if metricReader != nil {
		mp := sdkmetric.NewMeterProvider(
			sdkmetric.WithResource(res),
			sdkmetric.WithReader(metricReader),
		)
		provider.sdkMeterProvider = mp
		provider.meterProvider = mp
		provider.metricsEnabled = true
	}

	if options.setGlobal {
		otel.SetTextMapPropagator(prop)
		otel.SetTracerProvider(provider.tracerProvider)
		otel.SetMeterProvider(provider.meterProvider)
	}
	return provider, nil
}

// Enabled reports whether either tracing or metrics is backed by an active SDK provider.
func (p *Provider) Enabled() bool {
	if p == nil {
		return false
	}
	return p.tracesEnabled || p.metricsEnabled
}

// TracesEnabled reports whether an active SDK TracerProvider is configured.
func (p *Provider) TracesEnabled() bool {
	return p != nil && p.tracesEnabled
}

// MetricsEnabled reports whether an active SDK MeterProvider is configured.
func (p *Provider) MetricsEnabled() bool {
	return p != nil && p.metricsEnabled
}

// TracerProvider returns the initialized TracerProvider (noop when disabled).
func (p *Provider) TracerProvider() trace.TracerProvider {
	if p == nil || p.tracerProvider == nil {
		return nooptrace.NewTracerProvider()
	}
	return p.tracerProvider
}

// MeterProvider returns the initialized MeterProvider (noop when disabled).
func (p *Provider) MeterProvider() metric.MeterProvider {
	if p == nil || p.meterProvider == nil {
		return noopmetric.NewMeterProvider()
	}
	return p.meterProvider
}

// Propagator returns the configured W3C TraceContext + Baggage propagator.
func (p *Provider) Propagator() propagation.TextMapPropagator {
	if p == nil || p.propagator == nil {
		return propagation.NewCompositeTextMapPropagator(propagation.TraceContext{}, propagation.Baggage{})
	}
	return p.propagator
}

// SlowQueryThreshold returns the configured threshold for marking slow DB operations.
func (p *Provider) SlowQueryThreshold() time.Duration {
	if p == nil {
		return defaultSlowQueryThreshold
	}
	return p.slowQueryThreshold
}

// HTTP returns cached HTTP instrumentation bound to this Provider.
func (p *Provider) HTTP() *HTTPInstruments {
	if p == nil {
		return defaultHTTPInstruments()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.httpInst == nil {
		p.httpInst = NewHTTPInstruments(p.MeterProvider(), p.TracerProvider())
	}
	return p.httpInst
}

// It is safe to call on a nil Provider or more than once.
func (p *Provider) Shutdown(ctx context.Context) error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	if p.shutdownDone {
		p.mu.Unlock()
		return nil
	}
	p.shutdownDone = true
	p.mu.Unlock()

	var errs []error
	if p.sdkTracerProvider != nil {
		errs = append(errs, p.sdkTracerProvider.Shutdown(ctx))
	}
	if p.sdkMeterProvider != nil {
		errs = append(errs, p.sdkMeterProvider.Shutdown(ctx))
	}
	return errors.Join(errs...)
}

func parseOTLPHeaders(raw string) (map[string]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	headers := make(map[string]string)
	for _, pair := range strings.Split(trimmed, ",") {
		item := strings.TrimSpace(pair)
		if item == "" {
			continue
		}
		key, val, ok := strings.Cut(item, "=")
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		if !ok || key == "" || val == "" {
			return nil, errors.New("invalid OTLP headers format")
		}
		headers[key] = val
	}
	return headers, nil
}

type parsedOTLPEndpoint struct {
	host     string
	urlPath  string
	insecure bool
}

func parseOTLPEndpoint(raw string, insecureFlag bool, defaultPath string) (parsedOTLPEndpoint, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return parsedOTLPEndpoint{}, errors.New("empty OTLP endpoint")
	}
	if strings.Contains(trimmed, "://") {
		parsed, err := url.Parse(trimmed)
		if err != nil || parsed.Host == "" {
			return parsedOTLPEndpoint{}, errors.New("invalid OTLP endpoint URL")
		}
		scheme := strings.ToLower(parsed.Scheme)
		if scheme != "http" && scheme != "https" {
			return parsedOTLPEndpoint{}, fmt.Errorf("unsupported OTLP endpoint scheme %q", parsed.Scheme)
		}
		path := parsed.Path
		if path == "" || path == "/" {
			path = defaultPath
		}
		return parsedOTLPEndpoint{
			host:     parsed.Host,
			urlPath:  path,
			insecure: scheme == "http" || insecureFlag,
		}, nil
	}
	return parsedOTLPEndpoint{
		host:     trimmed,
		urlPath:  defaultPath,
		insecure: insecureFlag,
	}, nil
}

func buildTraceExporterOptions(raw string, insecureFlag bool, headers map[string]string) ([]otlptracehttp.Option, error) {
	ep, err := parseOTLPEndpoint(raw, insecureFlag, defaultTracesURLPath)
	if err != nil {
		return nil, err
	}
	opts := []otlptracehttp.Option{
		otlptracehttp.WithEndpoint(ep.host),
		otlptracehttp.WithURLPath(ep.urlPath),
	}
	if ep.insecure {
		opts = append(opts, otlptracehttp.WithInsecure())
	}
	if len(headers) > 0 {
		opts = append(opts, otlptracehttp.WithHeaders(headers))
	}
	return opts, nil
}

func buildMetricExporterOptions(raw string, insecureFlag bool, headers map[string]string) ([]otlpmetrichttp.Option, error) {
	ep, err := parseOTLPEndpoint(raw, insecureFlag, defaultMetricsURLPath)
	if err != nil {
		return nil, err
	}
	opts := []otlpmetrichttp.Option{
		otlpmetrichttp.WithEndpoint(ep.host),
		otlpmetrichttp.WithURLPath(ep.urlPath),
	}
	if ep.insecure {
		opts = append(opts, otlpmetrichttp.WithInsecure())
	}
	if len(headers) > 0 {
		opts = append(opts, otlpmetrichttp.WithHeaders(headers))
	}
	return opts, nil
}
