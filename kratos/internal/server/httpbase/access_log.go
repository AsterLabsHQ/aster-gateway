// Package httpbase holds the HTTP transport and observability shared by services and gateways.
package httpbase

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"time"

	"github.com/go-kratos/kratos/v2/transport"
	kratoshttp "github.com/go-kratos/kratos/v2/transport/http"

	"github.com/AsterLabsHQ/aster-gateway/kratos/internal/service/httperr"
	"github.com/AsterLabsHQ/aster-gateway/kratos/pkg/telemetry"
)

type accessKey struct{}

type AccessLog struct {
	RequestID  string
	route      string
	ErrorCode  string
	panicked   bool
	ErrorAttrs []slog.Attr
	Actor      []slog.Attr
	Resources  []slog.Attr
}

func Filter(logger *slog.Logger, trusted []netip.Prefix, details ...func(error) []slog.Attr) kratoshttp.FilterFunc {
	if logger == nil {
		logger = slog.Default()
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
			start := time.Now()
			state := &AccessLog{route: "unmatched"}
			if ids := request.Header.Values("X-Request-ID"); len(ids) == 1 && len(ids[0]) == 32 && TrustedPeer(request, trusted) {
				if _, err := hex.DecodeString(ids[0]); err == nil {
					state.RequestID = ids[0]
				}
			}
			if state.RequestID == "" {
				var data [16]byte
				rand.Read(data[:])
				state.RequestID = hex.EncodeToString(data[:])
			}
			response.Header().Set("X-Request-ID", state.RequestID)
			writer := &ResponseWriter{ResponseWriter: response}
			ctx := context.WithValue(request.Context(), accessKey{}, state)
			ctx, span := telemetry.StartHTTPServerSpan(ctx, request, state.RequestID)
			if traceID := telemetry.TraceIDFromContext(ctx); traceID != "" {
				response.Header().Set("X-Trace-ID", traceID)
			}
			defer func() {
				abort := state.handlePanic(ctx, writer, recover(), details...)
				status := writer.status
				if status == 0 && !abort {
					status = http.StatusOK
				}
				elapsed := time.Since(start)
				telemetry.FinishHTTPServerSpan(span, state.route, request.Method, status, state.ErrorCode)
				telemetry.RecordHTTPRequest(ctx, state.route, request.Method, status, state.ErrorCode, elapsed)
				state.log(ctx, logger, request.Method, status, elapsed)
				if abort {
					// net/http closes partial responses without logging the original panic value.
					panic(http.ErrAbortHandler)
				}
			}()
			next.ServeHTTP(writer, request.WithContext(ctx))
		})
	}
}

func (state *AccessLog) handlePanic(ctx context.Context, writer *ResponseWriter, value any, details ...func(error) []slog.Attr) bool {
	if value == nil {
		return false
	}
	if value == http.ErrAbortHandler {
		state.ErrorCode = "request_aborted"
		return true
	}
	state.ErrorCode, state.panicked = "internal", true
	state.ErrorAttrs = telemetry.PanicLogAttrs(value, details...)
	if writer.status != 0 {
		return true
	}
	headers := writer.Header()
	clear(headers)
	headers.Set("X-Request-ID", state.RequestID)
	if traceID := telemetry.TraceIDFromContext(ctx); traceID != "" {
		headers.Set("X-Trace-ID", traceID)
	}
	headers.Set("Content-Type", "application/json")
	headers.Set("Cache-Control", "no-store")
	writer.WriteHeader(http.StatusInternalServerError)
	_ = json.NewEncoder(writer).Encode(httperr.ResponseBody{Code: state.ErrorCode, Message: "an internal error occurred", RequestID: state.RequestID})
	return false
}

func (state *AccessLog) log(ctx context.Context, logger *slog.Logger, method string, status int, elapsed time.Duration) {
	level := slog.LevelInfo
	if status >= http.StatusInternalServerError || state.panicked {
		level = slog.LevelError
	}
	attrs := []slog.Attr{
		slog.String("event", "http.request.completed"), slog.String("method", accessLogMethod(method)),
		slog.String("route", state.route), slog.Int("status", status),
		slog.Float64("duration_ms", float64(elapsed)/float64(time.Millisecond)),
	}
	if state.RequestID != "" {
		attrs = append(attrs, slog.String("request_id", state.RequestID))
	}
	if traceAttrs := telemetry.TraceLogAttrs(ctx); len(traceAttrs) != 0 {
		attrs = append(attrs, traceAttrs...)
	}
	if state.ErrorCode != "" {
		attrs = append(attrs, slog.String("error_code", state.ErrorCode))
	}
	if state.panicked {
		attrs = append(attrs, slog.String("error_type", "panic"))
	}
	attrs = append(attrs, state.ErrorAttrs...)
	attrs = append(attrs, state.Actor...)
	attrs = append(attrs, state.Resources...)
	logger.LogAttrs(ctx, level, "HTTP request completed", attrs...)
}

func accessLogMethod(method string) string {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch,
		http.MethodDelete, http.MethodConnect, http.MethodOptions, http.MethodTrace:
		return method
	default:
		return "OTHER"
	}
}

func CaptureRoute(next http.Handler) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if state := Current(request.Context()); state != nil {
			// This filter runs on registered routes after Gorilla mux has matched one.
			// Kratos sets the static template on that request's transport.
			if server, ok := transport.FromServerContext(request.Context()); ok {
				if httpServer, ok := server.(kratoshttp.Transporter); ok {
					state.route = httpServer.PathTemplate()
				}
			}
		}
		next.ServeHTTP(response, request)
	})
}

func Current(ctx context.Context) *AccessLog {
	state, _ := ctx.Value(accessKey{}).(*AccessLog)
	return state
}

type ResponseWriter struct {
	http.ResponseWriter
	status int
}

func (writer *ResponseWriter) WriteHeader(status int) {
	if writer.status == 0 && (status >= 200 || status == http.StatusSwitchingProtocols) {
		writer.status = status
	}
	writer.ResponseWriter.WriteHeader(status)
}

func (writer *ResponseWriter) Write(data []byte) (int, error) {
	if writer.status == 0 {
		writer.status = http.StatusOK
	}
	return writer.ResponseWriter.Write(data)
}

func (writer *ResponseWriter) Unwrap() http.ResponseWriter {
	return writer.ResponseWriter
}

func (writer *ResponseWriter) FlushError() error {
	err := http.NewResponseController(writer.ResponseWriter).Flush()
	if !errors.Is(err, http.ErrNotSupported) && writer.status == 0 {
		writer.status = http.StatusOK
	}
	return err
}
