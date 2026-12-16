package conf

import (
	"net/url"
	"strconv"
	"strings"
	"time"
)

// HTTP roles are selected by their executable, never by a request or an environment switch.
const (
	RoleIdentity        Role = "identity"
	RoleProject         Role = "project"
	RoleWorkItem        Role = "workitem"
	RolePlanning        Role = "planning"
	RoleInsights        Role = "insights"
	RoleBusinessGateway Role = "business-gateway"
	RoleOpenAPIGateway  Role = "openapi-gateway"
)

var backends = []Role{RoleIdentity, RoleProject, RoleWorkItem, RolePlanning, RoleInsights}

var loopbackPorts = map[Role]string{
	RoleBusinessGateway: "8080", RoleOpenAPIGateway: "8081",
	RoleIdentity: "8101", RoleProject: "8102", RoleWorkItem: "8103",
	RolePlanning: "8104", RoleInsights: "8105",
}

func (r Role) Gateway() bool { return r == RoleBusinessGateway || r == RoleOpenAPIGateway }

func (r Role) Backend() bool { return !r.Gateway() && loopbackPorts[r] != "" }

func (r Role) envPrefix() string {
	return "ONES_" + strings.ReplaceAll(strings.ToUpper(string(r)), "-", "_")
}

func (r Role) listener(getenv func(string) string) (string, string) {
	key := r.envPrefix() + "_ADDR"
	if addr := getenv(key); addr != "" {
		return key, addr
	}
	if r == RoleBusinessGateway && getenv("ONES_HTTP_ADDR") != "" {
		return "ONES_HTTP_ADDR", getenv("ONES_HTTP_ADDR")
	}
	return key, "127.0.0.1:" + loopbackPorts[r]
}

type DiscoveryMode string

const (
	DiscoveryStatic  DiscoveryMode = "static"
	DiscoveryDynamic DiscoveryMode = "dynamic"
	DiscoveryK8s     DiscoveryMode = "k8s"
)

// DiscoveryConfig is limited to process and transport settings. The registry
// adapter owns its provider configuration and credentials.
type DiscoveryConfig struct {
	Mode          DiscoveryMode
	CA, Cert, Key string // outbound mTLS file paths in k8s mode
}

func (r Role) ServiceName() string { return "aster." + string(r) }

func loadDiscovery(cfg *Config, getenv func(string) string, addIssue func(string, string)) {
	switch mode := DiscoveryMode(getenv("ONES_DISCOVERY_MODE")); mode {
	case "", DiscoveryStatic:
		cfg.Discovery.Mode = DiscoveryStatic
	case DiscoveryDynamic:
		cfg.Discovery.Mode = mode
	case DiscoveryK8s:
		cfg.Discovery.Mode = mode
		required := func(name string) string {
			path := strings.TrimSpace(getenv(name))
			if path == "" {
				addIssue(name, name+" requires a file path in k8s mode")
			}
			return path
		}
		cfg.Discovery.CA = required("ONES_UPSTREAM_CA")
		cfg.Discovery.Cert = required("ONES_UPSTREAM_CERT")
		cfg.Discovery.Key = required("ONES_UPSTREAM_KEY")
	default:
		addIssue("ONES_DISCOVERY_MODE", "ONES_DISCOVERY_MODE must be static, dynamic or k8s")
	}
}

// Static origins are never consulted in dynamic mode. In k8s mode every
// origin is a fixed HTTPS Service URL and never falls back to loopback.
func loadUpstreams(cfg *Config, getenv func(string) string, addIssue func(string, string)) {
	loadDiscovery(cfg, getenv, addIssue)
	cfg.Upstreams = make(map[Role]*url.URL)
	for _, role := range backends {
		if cfg.Discovery.Mode == DiscoveryDynamic {
			continue
		}
		key := role.envPrefix() + "_URL"
		raw := getenv(key)
		k8s := cfg.Discovery.Mode == DiscoveryK8s
		if k8s && raw == "" {
			addIssue(key, key+" must be set to an HTTPS Service URL in k8s mode")
			continue
		}
		if raw == "" {
			raw = "http://127.0.0.1:" + loopbackPorts[role]
		}
		origin, err := url.Parse(raw)
		if err != nil || (origin.Scheme != "http" && origin.Scheme != "https") ||
			origin.User != nil || origin.Hostname() == "" || strings.HasSuffix(origin.Host, ":") ||
			origin.EscapedPath() != "" && origin.EscapedPath() != "/" || strings.ContainsAny(raw, "?#") {
			if k8s {
				addIssue(key, key+" must be an HTTPS Service URL without credentials, path, query or fragment in k8s mode")
			} else {
				addIssue(key, key+" must be an HTTP or HTTPS origin without credentials, path, query or fragment")
			}
			continue
		}
		if k8s && origin.Scheme != "https" {
			addIssue(key, key+" must be an HTTPS Service URL in k8s mode")
			continue
		}
		if port := origin.Port(); port != "" {
			if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
				addIssue(key, key+" has an invalid port")
				continue
			}
		}
		origin.Path = ""
		cfg.Upstreams[role] = origin
	}
	if cfg.Role.Gateway() {
		// Leave time for the service's classified deadline response.
		cfg.HTTP.Timeout += 5 * time.Second
		if raw := getenv("ONES_GATEWAY_TIMEOUT"); raw != "" {
			timeout, err := time.ParseDuration(raw)
			if err != nil || timeout <= 0 {
				addIssue("ONES_GATEWAY_TIMEOUT", "ONES_GATEWAY_TIMEOUT must be a positive Go duration")
			} else {
				cfg.HTTP.Timeout = timeout
			}
		}
	}
}

// MatchesForwardedHost allows a trusted proxy to confirm, never replace, the original authority.
func MatchesForwardedHost(host string, values []string) bool {
	switch len(values) {
	case 0:
		return true
	case 1:
		value := strings.TrimSpace(values[0])
		return value != "" && !strings.Contains(value, ",") && strings.EqualFold(value, host)
	default:
		return false
	}
}
