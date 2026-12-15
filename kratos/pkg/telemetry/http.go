package telemetry

import (
	"context"
	"log/slog"
	"net/http"
	"reflect"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

const httpInstrumentationScope = "github.com/AsterLabsHQ/aster-gateway/kratos/pkg/telemetry/http"

var httpDurationBuckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}

// HTTPInstruments holds OTel metrics and tracing handles for the HTTP layer.
type HTTPInstruments struct {
	tracer   trace.Tracer
	requests metric.Int64Counter
	errors   metric.Int64Counter
	duration metric.Float64Histogram
}

type cachedHTTPInstruments struct {
	mp   metric.MeterProvider
	tp   trace.TracerProvider
	inst *HTTPInstruments
}

var globalHTTPInstruments atomic.Pointer[cachedHTTPInstruments]

func sameProvider(a, b any) bool {
	if a == nil || b == nil {
		return a == b
	}
	ta, tb := reflect.TypeOf(a), reflect.TypeOf(b)
	if ta != tb || !ta.Comparable() {
		return false
	}
	return a == b
}

// NewHTTPInstruments builds HTTP OTel instruments for the supplied providers.
func NewHTTPInstruments(mp metric.MeterProvider, tp trace.TracerProvider) *HTTPInstruments {
	if mp == nil {
		mp = otel.GetMeterProvider()
	}
	if tp == nil {
		tp = otel.GetTracerProvider()
	}
	meter := mp.Meter(httpInstrumentationScope)
	requests, _ := meter.Int64Counter(
		"ones.http.server.requests",
		metric.WithDescription("Total HTTP server requests partitioned by route template, method, and status class."),
		metric.WithUnit("{request}"),
	)
	errorsCounter, _ := meter.Int64Counter(
		"ones.http.server.errors",
		metric.WithDescription("HTTP server errors partitioned by route template, method, error code, and status class."),
		metric.WithUnit("{error}"),
	)
	duration, _ := meter.Float64Histogram(
		"ones.http.server.duration",
		metric.WithDescription("HTTP server request duration in seconds partitioned by route template, method, and status class."),
		metric.WithUnit("s"),
		metric.WithExplicitBucketBoundaries(httpDurationBuckets...),
	)
	return &HTTPInstruments{
		tracer:   tp.Tracer(httpInstrumentationScope),
		requests: requests,
		errors:   errorsCounter,
		duration: duration,
	}
}

func defaultHTTPInstruments() *HTTPInstruments {
	mp := otel.GetMeterProvider()
	tp := otel.GetTracerProvider()
	if cached := globalHTTPInstruments.Load(); cached != nil &&
		sameProvider(cached.mp, mp) && sameProvider(cached.tp, tp) {
		return cached.inst
	}
	inst := NewHTTPInstruments(mp, tp)
	globalHTTPInstruments.Store(&cachedHTTPInstruments{
		mp:   mp,
		tp:   tp,
		inst: inst,
	})
	return inst
}

// StartServerSpan starts a locally sampled HTTP trace and links any incoming trace.
func (h *HTTPInstruments) StartServerSpan(ctx context.Context, request *http.Request, requestID string) (context.Context, trace.Span) {
	if h == nil {
		h = defaultHTTPInstruments()
	}
	method := "OTHER"
	options := []trace.SpanStartOption{trace.WithSpanKind(trace.SpanKindServer), trace.WithNewRoot()}
	if request != nil {
		method = NormalizeHTTPMethod(request.Method)
		// Public callers control their trace IDs, sample flags and baggage. Link
		// their trace, leaving sampling and identifier generation to this server.
		incoming := propagation.TraceContext{}.Extract(context.Background(), propagation.HeaderCarrier(request.Header))
		if linked := trace.SpanContextFromContext(incoming); linked.IsValid() {
			options = append(options, trace.WithLinks(trace.Link{SpanContext: linked}))
		}
	}
	attrs := []attribute.KeyValue{
		attribute.String("http.request.method", method),
	}
	if requestID != "" {
		attrs = append(attrs, attribute.String("ones.request_id", requestID))
	}
	return h.tracer.Start(ctx, method+" unmatched", append(options, trace.WithAttributes(attrs...))...)
}

// FinishServerSpan updates the span name with the matched route template,
// attaches response status attributes, and ends the span.
func (h *HTTPInstruments) FinishServerSpan(span trace.Span, route, method string, status int, errorCode string) {
	if span == nil {
		return
	}
	cleanRoute := SanitizeRouteTemplate(route)
	cleanMethod := NormalizeHTTPMethod(method)
	span.SetName(cleanMethod + " " + cleanRoute)
	attrs := []attribute.KeyValue{
		attribute.String("http.route", cleanRoute),
		attribute.Int("http.response.status_code", status),
	}
	if errorCode != "" {
		attrs = append(attrs, attribute.String("ones.error_code", SanitizeLabel(errorCode, "unknown")))
	}
	span.SetAttributes(attrs...)
	if status >= http.StatusInternalServerError {
		span.SetStatus(codes.Error, SanitizeLabel(errorCode, http.StatusText(status)))
	}
	span.End()
}

// RecordRequest records strictly low-cardinality HTTP server metrics.
func (h *HTTPInstruments) RecordRequest(ctx context.Context, route, method string, status int, errorCode string, elapsed time.Duration) {
	if h == nil {
		h = defaultHTTPInstruments()
	}
	cleanRoute := SanitizeRouteTemplate(route)
	cleanMethod := NormalizeHTTPMethod(method)
	statusClass := StatusClass(status)

	baseAttrs := SanitizeMetricAttributes(
		attribute.String(AttrRoute, cleanRoute),
		attribute.String(AttrMethod, cleanMethod),
		attribute.String(AttrStatusClass, statusClass),
	)
	baseOpt := metric.WithAttributes(baseAttrs...)
	if h.requests != nil {
		h.requests.Add(ctx, 1, baseOpt)
	}
	if h.duration != nil {
		h.duration.Record(ctx, elapsed.Seconds(), baseOpt)
	}
	if status >= http.StatusBadRequest || errorCode != "" {
		codeLabel := SanitizeLabel(errorCode, statusClass)
		errAttrs := SanitizeMetricAttributes(
			attribute.String(AttrRoute, cleanRoute),
			attribute.String(AttrMethod, cleanMethod),
			attribute.String(AttrErrorCode, codeLabel),
			attribute.String(AttrStatusClass, statusClass),
		)
		if h.errors != nil {
			h.errors.Add(ctx, 1, metric.WithAttributes(errAttrs...))
		}
	}
}

// StartHTTPServerSpan starts a server span using the global OpenTelemetry provider.
func StartHTTPServerSpan(ctx context.Context, request *http.Request, requestID string) (context.Context, trace.Span) {
	return defaultHTTPInstruments().StartServerSpan(ctx, request, requestID)
}

// FinishHTTPServerSpan finalizes an HTTP server span using the matched route template.
func FinishHTTPServerSpan(span trace.Span, route, method string, status int, errorCode string) {
	defaultHTTPInstruments().FinishServerSpan(span, route, method, status, errorCode)
}

// RecordHTTPRequest records low-cardinality HTTP metrics using the global OpenTelemetry provider.
func RecordHTTPRequest(ctx context.Context, route, method string, status int, errorCode string, elapsed time.Duration) {
	defaultHTTPInstruments().RecordRequest(ctx, route, method, status, errorCode, elapsed)
}

// TraceLogAttrs returns structured trace_id and span_id slog attributes when ctx
// carries a valid OpenTelemetry span context, or nil otherwise.
func TraceLogAttrs(ctx context.Context) []slog.Attr {
	sc := trace.SpanContextFromContext(ctx)
	if !sc.IsValid() {
		return nil
	}
	return []slog.Attr{
		slog.String("trace_id", sc.TraceID().String()),
		slog.String("span_id", sc.SpanID().String()),
	}
}

// TraceIDFromContext returns the active 32-hex trace ID, or "" when tracing is inactive.
func TraceIDFromContext(ctx context.Context) string {
	sc := trace.SpanContextFromContext(ctx)
	if !sc.IsValid() {
		return ""
	}
	return sc.TraceID().String()
}
