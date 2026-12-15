package httpbase

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func panicAccessLogHandler(http.ResponseWriter, *http.Request) {
	panic(errors.New("hidden-panic-message"))
}

func TestAccessLogFilterPanicStack(t *testing.T) {
	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, nil))
	response := httptest.NewRecorder()
	target := Filter(logger, nil)(http.HandlerFunc(panicAccessLogHandler))
	target.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
	entry := decodeSingleAccessLog(t, &output)
	stack, _ := entry["stack"].(string)
	if response.Code != http.StatusInternalServerError || !strings.Contains(response.Body.String(), `"code":"internal"`) ||
		entry["level"] != "ERROR" || entry["error_code"] != "internal" || entry["error_type"] != "panic" || entry["panic_type"] != "*errors.errorString" ||
		entry["error_chain"] != "*errors.errorString" || !strings.Contains(stack, "panicAccessLogHandler") ||
		strings.Contains(output.String(), "hidden-panic-message") || strings.Contains(response.Body.String(), "hidden-panic-message") {
		t.Fatalf("unexpected panic diagnostics: HTTP %d, %s / %s", response.Code, response.Body, &output)
	}
}

func TestAccessLogFilterPanicWithCyclicError(t *testing.T) {
	var output bytes.Buffer
	cycle := &url.Error{Op: "hidden-op", URL: "hidden-url"}
	cycle.Err = cycle
	target := Filter(slog.New(slog.NewJSONHandler(&output, nil)), nil)(http.HandlerFunc(
		func(http.ResponseWriter, *http.Request) { panic(cycle) }))
	response := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		target.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("panic recovery did not finish for a cyclic error")
	}
	entry := decodeSingleAccessLog(t, &output)
	if response.Code != http.StatusInternalServerError || entry["panic_type"] != "*url.Error" ||
		!strings.HasSuffix(fmt.Sprint(entry["error_chain"]), "[truncated]") || strings.Contains(output.String(), "hidden-") {
		t.Fatalf("cyclic panic value was mishandled: HTTP %d, %s", response.Code, &output)
	}
}

func TestAccessLogFilterPanicRedaction(t *testing.T) {
	for _, trial := range []struct {
		name, code             string
		written, explicitAbort bool
		status                 int
	}{
		{name: "before headers", code: "internal", status: http.StatusInternalServerError},
		{name: "partial response", code: "internal", written: true, status: http.StatusAccepted},
		{name: "explicit transport abort", code: "request_aborted", explicitAbort: true},
	} {
		t.Run(trial.name, func(t *testing.T) {
			var output bytes.Buffer
			logger := slog.New(slog.NewJSONHandler(&output, nil))
			response := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodGet, "/panic-path", nil)
			target := Filter(logger, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if trial.explicitAbort {
					panic(http.ErrAbortHandler)
				}
				if trial.written {
					w.WriteHeader(http.StatusAccepted)
					_, _ = w.Write([]byte("partial"))
				} else {
					w.Header().Set("Set-Cookie", "login=sensitive-pending-cookie")
					w.Header().Set("Content-Length", "0")
				}
				panic(map[string]string{"sensitive-panic-value": "internal"})
			}))
			var aborted any
			func() {
				defer func() { aborted = recover() }()
				target.ServeHTTP(response, request)
			}()
			if trial.written || trial.explicitAbort {
				if aborted != http.ErrAbortHandler {
					t.Fatalf("partial or explicit abort was not propagated safely: %v", aborted)
				}
			} else if aborted != nil || response.Code != http.StatusInternalServerError || response.Header().Get("Cache-Control") != "no-store" ||
				response.Header().Get("Content-Length") != "" || len(response.Result().Cookies()) != 0 ||
				!strings.Contains(response.Body.String(), `"code":"internal"`) {
				t.Fatalf("panic before commit left an unsafe response: HTTP %d, headers %v, %s", response.Code, response.Header(), response.Body)
			}
			if trial.written && response.Body.String() != "partial" {
				t.Fatalf("partial response was rewritten: %s", response.Body)
			}
			entry := decodeSingleAccessLog(t, &output)
			if trial.explicitAbort && (entry["stack"] != nil || entry["panic_type"] != nil || entry["error_type"] != nil) {
				t.Fatalf("explicit abort logged as panic: %v", entry)
			}
			if stack, _ := entry["stack"].(string); !trial.explicitAbort && (entry["level"] != "ERROR" ||
				entry["error_type"] != "panic" || entry["panic_type"] != "map[string]string" || stack == "") {
				t.Fatalf("panic lost its diagnostics: %v", entry)
			}
			if entry["status"] != float64(trial.status) || entry["error_code"] != trial.code ||
				strings.Contains(output.String(), "sensitive-") || strings.Contains(response.Body.String(), "sensitive-") {
				t.Fatalf("panic or abort was mishandled: %v / %s", entry, response.Body)
			}
		})
	}
}

func decodeSingleAccessLog(t *testing.T, output *bytes.Buffer) map[string]any {
	t.Helper()
	var entry map[string]any
	if err := json.Unmarshal(output.Bytes(), &entry); err != nil {
		t.Fatalf("expected one JSON log entry: %v: %s", err, output)
	}
	return entry
}
