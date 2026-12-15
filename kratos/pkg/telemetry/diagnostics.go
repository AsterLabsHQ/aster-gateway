package telemetry

import (
	"context"
	"fmt"
	"log/slog"
	"runtime"
	"slices"
	"strings"
)

// ErrorLogAttrs returns diagnostic fields without error messages or query text.
// Each detail function inspects one node without unwrapping it. The first
// non-nil result wins, even when the matched error has no fields to expose.
func ErrorLogAttrs(err error, details ...func(error) []slog.Attr) []slog.Attr {
	if err == nil {
		return nil
	}
	return appendErrorDiagnostics([]slog.Attr{slog.String("error_type", fmt.Sprintf("%T", err))}, err, details)
}

// PanicLogAttrs captures the stack during recovery and leaves error_type to the caller.
func PanicLogAttrs(value any, details ...func(error) []slog.Attr) []slog.Attr {
	attrs := []slog.Attr{
		slog.String("panic_type", fmt.Sprintf("%T", value)),
		slog.String("stack", panicStack(panicStackBytes)),
	}
	if err, ok := value.(error); ok {
		attrs = appendErrorDiagnostics(attrs, err, details)
	}
	return attrs
}

// appendErrorDiagnostics drops the derived fields when a faulty Unwrap, Is or As
// method panics, so that inspecting an error never breaks failure logging.
func appendErrorDiagnostics(attrs []slog.Attr, err error, details []func(error) []slog.Attr) (result []slog.Attr) {
	attrs = slices.Clip(attrs)
	defer func() {
		if recover() != nil {
			result = append(attrs, slog.String("error_chain", "[uninspectable]"))
		}
	}()
	tree := errorTree{details: details}
	tree.visit(err)
	derived := append(attrs, slog.String("error_chain", tree.chain()))
	switch {
	case tree.timeout:
		derived = append(derived, slog.String("error_class", "timeout"))
	case tree.cancelled:
		derived = append(derived, slog.String("error_class", "cancelled"))
	}
	return append(derived, tree.attrs...)
}

const (
	errorChainShown  = 8
	errorChainWalked = 32
)

// errorTree inspects an error once within a fixed node budget. Recovery paths
// may receive errors that no caller has inspected yet, and errors.Is or
// errors.As would never return on a cyclic Unwrap. A cycle spends the whole
// budget, so branches after it go uninspected; the result is then truncated.
type errorTree struct {
	types              []string
	hidden             bool
	walked             int
	timeout, cancelled bool
	details            []func(error) []slog.Attr
	attrs              []slog.Attr
}

// visit applies one step of errors.Is and the detail functions in depth-first order.
func (t *errorTree) visit(err error) bool {
	if err == nil {
		return true
	}
	if t.walked == errorChainWalked {
		t.hidden = true
		return false
	}
	t.walked++
	if len(t.types) < errorChainShown {
		t.types = append(t.types, fmt.Sprintf("%T", err))
	} else {
		t.hidden = true
	}
	t.timeout = t.timeout || isStep(err, context.DeadlineExceeded)
	t.cancelled = t.cancelled || isStep(err, context.Canceled)
	if t.attrs == nil {
		for _, detail := range t.details {
			if detail == nil {
				continue
			}
			if t.attrs = detail(err); t.attrs != nil {
				break
			}
		}
	}
	switch wrapped := err.(type) {
	case interface{ Unwrap() error }:
		return t.visit(wrapped.Unwrap())
	case interface{ Unwrap() []error }:
		for _, child := range wrapped.Unwrap() {
			if !t.visit(child) {
				return false
			}
		}
	}
	return true
}

func (t *errorTree) chain() string {
	if t.hidden {
		return strings.Join(t.types, " -> ") + " -> [truncated]"
	}
	return strings.Join(t.types, " -> ")
}

// isStep compares only against comparable context sentinels, so == cannot panic.
func isStep(err, target error) bool {
	if err == target {
		return true
	}
	is, ok := err.(interface{ Is(error) bool })
	return ok && is.Is(target)
}

const (
	panicStackFrames = 64
	panicStackBytes  = 16 << 10
)

// panicStack skips runtime.Callers, itself and PanicLogAttrs. Called from a
// deferred recover, the frames still include the function that panicked.
func panicStack(maxBytes int) string {
	pcs := make([]uintptr, panicStackFrames+1)
	return formatStack(pcs[:runtime.Callers(3, pcs)], panicStackFrames, maxBytes)
}

// formatStack lists functions and source lines only. Unlike debug.Stack it
// never prints argument words, which may hold request data.
func formatStack(pcs []uintptr, maxFrames, maxBytes int) string {
	const marker = "[truncated]\n"
	if len(pcs) == 0 {
		return ""
	}
	var stack strings.Builder
	frames := runtime.CallersFrames(pcs)
	for count := 0; ; count++ {
		frame, more := frames.Next()
		entry := fmt.Sprintf("%s\n\t%s:%d\n", frame.Function, frame.File, frame.Line)
		// Room for the marker is kept only while more frames may follow.
		room := maxBytes - stack.Len()
		if more {
			room -= len(marker)
		}
		if count == maxFrames || len(entry) > room {
			if stack.Len()+len(marker) <= maxBytes {
				stack.WriteString(marker)
			}
			break
		}
		stack.WriteString(entry)
		if !more {
			break
		}
	}
	return stack.String()
}
