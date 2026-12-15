package conf

import (
	"log/slog"
	"net/url"
	"strings"
)

const redactedMarker = "[REDACTED]"

// SecretString wraps a sensitive string value so formatting, JSON/text
// marshaling, and structured logging never disclose the underlying secret.
type SecretString struct {
	value string
}

// NewSecretString wraps value in a redacted secret container.
func NewSecretString(value string) SecretString {
	return SecretString{value: value}
}

// Value returns the raw secret string for explicit consumption at boundaries.
func (s SecretString) Value() string {
	return s.value
}

// IsEmpty reports whether no secret value is configured.
func (s SecretString) IsEmpty() bool {
	return s.value == ""
}

// String returns a static redaction marker when non-empty.
func (s SecretString) String() string {
	if s.value == "" {
		return ""
	}
	return redactedMarker
}

// GoString prevents %#v formatting from disclosing the secret.
func (s SecretString) GoString() string {
	if s.value == "" {
		return `config.SecretString{}`
	}
	return `config.SecretString{"` + redactedMarker + `"}`
}

// MarshalText masks the secret during text/JSON encoding.
func (s SecretString) MarshalText() ([]byte, error) {
	return []byte(s.String()), nil
}

// LogValue ensures log/slog always logs the redaction marker.
func (s SecretString) LogValue() slog.Value {
	return slog.StringValue(s.String())
}

// RedactEndpoint strips credentials and query strings from an HTTP/OTLP
// endpoint while retaining scheme, host, and path for diagnostics.
func RedactEndpoint(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if !strings.Contains(trimmed, "://") {
		return trimmed
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Host == "" {
		return redactedMarker
	}
	if parsed.User != nil {
		parsed.User = nil
	}
	parsed.RawQuery = ""
	parsed.Fragment = ""
	return parsed.String()
}
