// Package conf loads, validates, and redacts structured per-process-role
// configuration from environment variables.
package conf

import (
	"fmt"
	"math"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Role identifies an independently tunable backend process role.
type Role string
type Issue struct {
	EnvVar  string
	Message string
}

// ValidationError collects one or more static configuration failures for a role.
// Its Error string never echoes raw secret values.
type ValidationError struct {
	Role   Role
	Issues []Issue
}

func (e *ValidationError) Error() string {
	if e == nil || len(e.Issues) == 0 {
		return "invalid configuration"
	}
	if len(e.Issues) == 1 {
		return e.Issues[0].Message
	}
	messages := make([]string, 0, len(e.Issues))
	for _, issue := range e.Issues {
		messages = append(messages, issue.Message)
	}
	return strings.Join(messages, "; ")
}

// HTTPConfig holds HTTP listener settings for the serve role.
type HTTPConfig struct {
	Addr                  string
	Timeout               time.Duration
	PlainHTTP             bool
	TrustedAuthProxyCIDRs []netip.Prefix
	TenantAddresses       TenantAddresses
}

// TelemetryConfig holds optional OpenTelemetry tracing, metrics, and slow-operation settings.
type TelemetryConfig struct {
	Enabled             bool
	ServiceName         string
	OTLPEndpoint        string
	OTLPTracesEndpoint  string
	OTLPMetricsEndpoint string
	Headers             SecretString
	Insecure            bool
	MetricInterval      time.Duration
	SampleRatio         float64
	SlowQueryThreshold  time.Duration
}

// EffectiveTracesEndpoint returns the configured traces endpoint or falls back to the base OTLP endpoint.
func (t TelemetryConfig) EffectiveTracesEndpoint() string {
	if t.OTLPTracesEndpoint != "" {
		return t.OTLPTracesEndpoint
	}
	return t.OTLPEndpoint
}

// EffectiveMetricsEndpoint returns the configured metrics endpoint or falls back to the base OTLP endpoint.
func (t TelemetryConfig) EffectiveMetricsEndpoint() string {
	if t.OTLPMetricsEndpoint != "" {
		return t.OTLPMetricsEndpoint
	}
	return t.OTLPEndpoint
}

// RedactedTracesEndpoint returns a credential-free diagnostic endpoint for traces.
func (t TelemetryConfig) RedactedTracesEndpoint() string {
	return RedactEndpoint(t.EffectiveTracesEndpoint())
}

// RedactedMetricsEndpoint returns a credential-free diagnostic endpoint for metrics.
func (t TelemetryConfig) RedactedMetricsEndpoint() string {
	return RedactEndpoint(t.EffectiveMetricsEndpoint())
}

// DefaultTelemetryConfig returns safe-by-default telemetry settings (disabled / noop).
func DefaultTelemetryConfig() TelemetryConfig {
	return TelemetryConfig{
		Enabled:            false,
		ServiceName:        "ones",
		Insecure:           false,
		MetricInterval:     30 * time.Second,
		SampleRatio:        1.0,
		SlowQueryThreshold: 200 * time.Millisecond,
	}
}

type Config struct {
	Role      Role
	HTTP      HTTPConfig
	Discovery DiscoveryConfig
	Upstreams map[Role]*url.URL
	Telemetry TelemetryConfig
}

// Load parses and validates configuration for role using getenv (defaulting to os.Getenv).
func Load(role Role, getenv func(string) string) (Config, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	if !role.Gateway() {
		return Config{}, &ValidationError{
			Role:   role,
			Issues: []Issue{{EnvVar: "ROLE", Message: fmt.Sprintf("unsupported process role %q", role)}},
		}
	}

	cfg := Config{
		Role:      role,
		Telemetry: DefaultTelemetryConfig(),
	}
	var issues []Issue
	addIssue := func(envVar, message string) {
		issues = append(issues, Issue{EnvVar: envVar, Message: message})
	}
	loadHTTPConfig(&cfg, getenv, addIssue)
	loadUpstreams(&cfg, getenv, addIssue)
	var addressErr error
	cfg.HTTP.TenantAddresses, addressErr = NewTenantAddresses(getenv("ONES_TENANT_ADDRESS_MODE"), getenv("ONES_PRIMARY_DOMAIN"), cfg.HTTP.PlainHTTP)
	if addressErr != nil {
		addIssue("ONES_PRIMARY_DOMAIN", addressErr.Error())
	}
	loadTelemetryConfig(&cfg.Telemetry, getenv, addIssue)

	if len(issues) > 0 {
		return Config{}, &ValidationError{Role: role, Issues: issues}
	}
	return cfg, nil
}

// ParsePlainHTTP validates ONES_PLAIN_HTTP against the parsed listener host.
func ParsePlainHTTP(value, host string) (bool, error) {
	switch value {
	case "":
		return false, nil
	case "1":
		if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
			return false, &ValidationError{
				Role:   "gateway",
				Issues: []Issue{{EnvVar: "ONES_PLAIN_HTTP", Message: "ONES_PLAIN_HTTP=1 requires a loopback IP in ONES_HTTP_ADDR"}},
			}
		}
		return true, nil
	default:
		return false, &ValidationError{
			Role:   "gateway",
			Issues: []Issue{{EnvVar: "ONES_PLAIN_HTTP", Message: "ONES_PLAIN_HTTP must be 1 or unset"}},
		}
	}
}

func loadHTTPConfig(cfg *Config, getenv func(string) string, addIssue func(string, string)) {
	addrKey, addr := cfg.Role.listener(getenv)
	if addr == "" {
		addr = "127.0.0.1:8080"
	}
	host, _, splitErr := net.SplitHostPort(addr)
	if splitErr != nil {
		addIssue(addrKey, "invalid "+addrKey)
	} else {
		cfg.HTTP.Addr = addr
		plainHTTP, err := ParsePlainHTTP(getenv("ONES_PLAIN_HTTP"), host)
		if err != nil {
			addIssue("ONES_PLAIN_HTTP", strings.ReplaceAll(err.Error(), "ONES_HTTP_ADDR", addrKey))
		} else {
			cfg.HTTP.PlainHTTP = plainHTTP
		}
	}

	trustedProxyEnv := "ONES_AUTH_TRUSTED_PROXY_CIDRS"
	if cfg.Role.Gateway() {
		trustedProxyEnv = "ONES_GATEWAY_TRUSTED_PROXY_CIDRS"
	}
	if value := strings.TrimSpace(getenv(trustedProxyEnv)); value != "" {
		for rawPrefix := range strings.SplitSeq(value, ",") {
			prefix, err := netip.ParsePrefix(strings.TrimSpace(rawPrefix))
			if err != nil || prefix.Addr().Is4In6() {
				addIssue(trustedProxyEnv, "expected comma-separated IPv4 or IPv6 CIDRs (use IPv4 CIDRs for mapped addresses)")
				break
			}
			cfg.HTTP.TrustedAuthProxyCIDRs = append(cfg.HTTP.TrustedAuthProxyCIDRs, prefix.Masked())
		}
	}

	cfg.HTTP.Timeout = 10 * time.Second
	if rawTimeout := strings.TrimSpace(getenv("ONES_HTTP_TIMEOUT")); rawTimeout != "" {
		timeout, err := time.ParseDuration(rawTimeout)
		if err != nil || timeout <= 0 {
			addIssue("ONES_HTTP_TIMEOUT", "ONES_HTTP_TIMEOUT must be a positive Go duration")
		} else {
			cfg.HTTP.Timeout = timeout
		}
	}
}
func loadTelemetryConfig(tel *TelemetryConfig, getenv func(string) string, addIssue func(string, string)) {
	if raw := strings.TrimSpace(getenv("ONES_OTEL_ENABLED")); raw != "" {
		enabled, ok := parseConfigBool(raw)
		if !ok {
			addIssue("ONES_OTEL_ENABLED", "ONES_OTEL_ENABLED must be true, false, 1, or 0")
		} else {
			tel.Enabled = enabled
		}
	}

	if raw := strings.TrimSpace(getenv("ONES_OTEL_SERVICE_NAME")); raw != "" {
		if len(raw) > 128 || hasControlRune(raw) {
			addIssue("ONES_OTEL_SERVICE_NAME", "ONES_OTEL_SERVICE_NAME must be a non-empty printable service name up to 128 bytes")
		} else {
			tel.ServiceName = raw
		}
	}

	for _, entry := range []struct {
		envVar string
		target *string
	}{
		{"ONES_OTEL_EXPORTER_OTLP_ENDPOINT", &tel.OTLPEndpoint},
		{"ONES_OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", &tel.OTLPTracesEndpoint},
		{"ONES_OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", &tel.OTLPMetricsEndpoint},
	} {
		raw := strings.TrimSpace(getenv(entry.envVar))
		if raw == "" {
			continue
		}
		if !validOTLPEndpoint(raw) {
			addIssue(entry.envVar, entry.envVar+" must be a valid http/https URL or host:port")
		} else {
			*entry.target = raw
		}
	}

	if raw := strings.TrimSpace(getenv("ONES_OTEL_EXPORTER_OTLP_HEADERS")); raw != "" {
		if !validOTLPHeaders(raw) {
			addIssue("ONES_OTEL_EXPORTER_OTLP_HEADERS", "ONES_OTEL_EXPORTER_OTLP_HEADERS must be comma-separated key=value header pairs")
		} else {
			tel.Headers = NewSecretString(raw)
		}
	}

	if raw := strings.TrimSpace(getenv("ONES_OTEL_INSECURE")); raw != "" {
		insecure, ok := parseConfigBool(raw)
		if !ok {
			addIssue("ONES_OTEL_INSECURE", "ONES_OTEL_INSECURE must be true, false, 1, or 0")
		} else {
			tel.Insecure = insecure
		}
	}

	if raw := strings.TrimSpace(getenv("ONES_OTEL_METRIC_INTERVAL")); raw != "" {
		interval, err := time.ParseDuration(raw)
		if err != nil || interval <= 0 {
			addIssue("ONES_OTEL_METRIC_INTERVAL", "ONES_OTEL_METRIC_INTERVAL must be a positive Go duration")
		} else {
			tel.MetricInterval = interval
		}
	}

	if raw := strings.TrimSpace(getenv("ONES_OTEL_SAMPLE_RATIO")); raw != "" {
		ratio, err := strconv.ParseFloat(raw, 64)
		if err != nil || math.IsNaN(ratio) || math.IsInf(ratio, 0) || ratio < 0 || ratio > 1 {
			addIssue("ONES_OTEL_SAMPLE_RATIO", "ONES_OTEL_SAMPLE_RATIO must be a number between 0 and 1")
		} else {
			tel.SampleRatio = ratio
		}
	}

	if raw := strings.TrimSpace(getenv("ONES_DB_SLOW_QUERY_THRESHOLD")); raw != "" {
		threshold, err := time.ParseDuration(raw)
		if err != nil || threshold < 0 {
			addIssue("ONES_DB_SLOW_QUERY_THRESHOLD", "ONES_DB_SLOW_QUERY_THRESHOLD must be a non-negative Go duration")
		} else {
			tel.SlowQueryThreshold = threshold
		}
	}
}

func parseConfigBool(raw string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true":
		return true, true
	case "0", "false":
		return false, true
	default:
		return false, false
	}
}

func hasControlRune(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func validOTLPEndpoint(raw string) bool {
	if hasControlRune(raw) {
		return false
	}
	if strings.Contains(raw, "://") {
		parsed, err := url.Parse(raw)
		if err != nil || parsed.Host == "" {
			return false
		}
		scheme := strings.ToLower(parsed.Scheme)
		return scheme == "http" || scheme == "https"
	}
	host, port, err := net.SplitHostPort(raw)
	return err == nil && host != "" && port != ""
}

func validOTLPHeaders(raw string) bool {
	if hasControlRune(raw) {
		return false
	}
	pairs := strings.Split(raw, ",")
	count := 0
	for _, pair := range pairs {
		trimmed := strings.TrimSpace(pair)
		if trimmed == "" {
			continue
		}
		key, val, ok := strings.Cut(trimmed, "=")
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		if !ok || key == "" || val == "" || strings.ContainsAny(key, " \t") {
			return false
		}
		count++
	}
	return count > 0
}
