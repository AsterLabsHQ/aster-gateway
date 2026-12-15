package telemetry

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"go.opentelemetry.io/otel/attribute"
)

// ErrHighCardinalityAttribute is returned when a metric attribute key or value
// violates the low-cardinality observability redline.
var ErrHighCardinalityAttribute = errors.New("telemetry: high-cardinality metric attribute forbidden")

// Metric attribute keys allowed across Ones metrics.
const (
	AttrRoute       = "route"
	AttrMethod      = "method"
	AttrStatusClass = "status_class"
	AttrErrorCode   = "error_code"
	AttrPool        = "pool"
	AttrState       = "state"
	AttrOperation   = "operation"
	AttrMode        = "mode"
	AttrOutcome     = "outcome"
	AttrQueue       = "queue"
	AttrWorker      = "worker"
	AttrReason      = "reason"
)

// forbiddenMetricAttributeKeys lists high-cardinality identifiers and raw URL/SQL
// fields that must NEVER appear as metric attributes.
var forbiddenMetricAttributeKeys = map[string]struct{}{
	"tenant_id":       {},
	"tenantid":        {},
	"member_id":       {},
	"memberid":        {},
	"record_id":       {},
	"recordid":        {},
	"project_id":      {},
	"projectid":       {},
	"user_id":         {},
	"userid":          {},
	"space_id":        {},
	"spaceid":         {},
	"request_id":      {},
	"requestid":       {},
	"trace_id":        {},
	"traceid":         {},
	"span_id":         {},
	"spanid":          {},
	"event_id":        {},
	"eventid":         {},
	"application_id":  {},
	"applicationid":   {},
	"installation_id": {},
	"installationid":  {},
	"view_id":         {},
	"viewid":          {},
	"node_id":         {},
	"nodeid":          {},
	"comment_id":      {},
	"commentid":       {},
	"url.full":        {},
	"url.path":        {},
	"url.query":       {},
	"http.target":     {},
	"http.url":        {},
	"raw_path":        {},
	"path":            {},
	"db.statement":    {},
	"db.query.text":   {},
}

var (
	uuidPattern        = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	longHexPattern     = regexp.MustCompile(`(?i)(?:^|/)[0-9a-f]{16,}(?:/|$)`)
	numericSegPattern  = regexp.MustCompile(`(?:^|/)[0-9]+(?:/|$)`)
	safeLabelValueMask = regexp.MustCompile(`^[A-Za-z0-9_.:/{}-]{1,128}$`)
)

// ValidateMetricAttributes enforces the low-cardinality redline on metric attributes.
// Any tenant/member/record/project/user/space/request/raw-path identifier is rejected.
func ValidateMetricAttributes(attrs ...attribute.KeyValue) error {
	for _, kv := range attrs {
		key := strings.TrimSpace(string(kv.Key))
		if key == "" {
			return fmt.Errorf("%w: empty attribute key", ErrHighCardinalityAttribute)
		}
		lower := strings.ToLower(key)
		normalized := strings.ReplaceAll(lower, ".", "_")
		if _, banned := forbiddenMetricAttributeKeys[lower]; banned {
			return fmt.Errorf("%w: key %q is forbidden on metrics", ErrHighCardinalityAttribute, key)
		}
		if _, banned := forbiddenMetricAttributeKeys[normalized]; banned {
			return fmt.Errorf("%w: key %q is forbidden on metrics", ErrHighCardinalityAttribute, key)
		}
		if strings.HasSuffix(normalized, "_id") || strings.HasSuffix(lower, ".id") {
			return fmt.Errorf("%w: identifier key %q is forbidden on metrics", ErrHighCardinalityAttribute, key)
		}
		if kv.Value.Type() == attribute.STRING {
			val := kv.Value.AsString()
			if lower == AttrRoute || lower == "http.route" {
				if !isLowCardinalityRoute(val) {
					return fmt.Errorf("%w: route %q looks like a raw path instead of a route template", ErrHighCardinalityAttribute, val)
				}
			} else if strings.Contains(val, "?") || uuidPattern.MatchString(val) {
				return fmt.Errorf("%w: value for key %q contains high-cardinality token", ErrHighCardinalityAttribute, key)
			}
		}
	}
	return nil
}

// SanitizeMetricAttributes filters out any attribute that violates the
// low-cardinality metric redline so runtime metrics cannot explode cardinality.
func SanitizeMetricAttributes(attrs ...attribute.KeyValue) []attribute.KeyValue {
	clean := make([]attribute.KeyValue, 0, len(attrs))
	for _, kv := range attrs {
		if ValidateMetricAttributes(kv) == nil {
			clean = append(clean, kv)
		}
	}
	return clean
}

// SanitizeRouteTemplate ensures only static matched route templates or
// "unmatched" are recorded in HTTP metrics. Raw paths with query strings,
// UUIDs, long hex tokens, or numeric IDs are collapsed to "unmatched".
func SanitizeRouteTemplate(route string) string {
	trimmed := strings.TrimSpace(route)
	if trimmed == "" || trimmed == "unmatched" {
		return "unmatched"
	}
	if !isLowCardinalityRoute(trimmed) {
		return "unmatched"
	}
	return trimmed
}

func isLowCardinalityRoute(route string) bool {
	if route == "unmatched" {
		return true
	}
	if !strings.HasPrefix(route, "/") || len(route) > 192 {
		return false
	}
	if strings.ContainsAny(route, "?# \t\r\n") {
		return false
	}
	if uuidPattern.MatchString(route) || longHexPattern.MatchString(route) || numericSegPattern.MatchString(route) {
		return false
	}
	return true
}

// NormalizeHTTPMethod returns a bounded RFC HTTP method label.
func NormalizeHTTPMethod(method string) string {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch,
		http.MethodDelete, http.MethodConnect, http.MethodOptions, http.MethodTrace:
		return strings.ToUpper(strings.TrimSpace(method))
	default:
		return "OTHER"
	}
}

// StatusClass collapses HTTP status codes into bounded class buckets.
func StatusClass(status int) string {
	switch {
	case status >= 100 && status < 200:
		return "1xx"
	case status >= 200 && status < 300:
		return "2xx"
	case status >= 300 && status < 400:
		return "3xx"
	case status >= 400 && status < 500:
		return "4xx"
	case status >= 500 && status < 600:
		return "5xx"
	default:
		return "other"
	}
}

// SanitizeLabel normalizes bounded enum-like labels such as error_code, worker, or reason.
func SanitizeLabel(value, fallback string) string {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" || len(trimmed) > 128 || !safeLabelValueMask.MatchString(trimmed) || uuidPattern.MatchString(trimmed) {
		return fallback
	}
	return trimmed
}
