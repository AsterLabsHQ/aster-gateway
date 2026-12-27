package conf

import (
	"maps"
	"strings"
	"testing"
	"time"
)

func TestHTTPProcessConfiguration(t *testing.T) {
	env := map[string]string{
		"ONES_WORKFLOW_JOBS": "inline", "ONES_WORKER_ATTEMPT_TIMEOUT": "invalid",
		"ONES_IDENTITY_URL": "https://identity.test:9443/", "ONES_PROJECT_ADDR": "127.0.0.1:9382",
		"ONES_BUSINESS_GATEWAY_ADDR": "127.0.0.1:9080", "ONES_OPENAPI_GATEWAY_ADDR": "127.0.0.1:9081",
		"ONES_AUTH_TRUSTED_PROXY_CIDRS": "127.0.0.1/32", "ONES_GATEWAY_TIMEOUT": "3s",
	}
	for _, role := range []Role{RoleBusinessGateway, RoleOpenAPIGateway} {
		cfg, err := Load(role, envFromMap(env))
		if err != nil ||
			len(cfg.Upstreams) != len(backends) || cfg.Upstreams[RoleIdentity].String() != "https://identity.test:9443" ||
			len(cfg.HTTP.TrustedAuthProxyCIDRs) != 0 || cfg.HTTP.Timeout != 3*time.Second {
			t.Fatalf("%s: unexpected gateway configuration: %v", role, err)
		}
		if role == RoleBusinessGateway && cfg.HTTP.Addr != env["ONES_BUSINESS_GATEWAY_ADDR"] ||
			role == RoleOpenAPIGateway && cfg.HTTP.Addr != env["ONES_OPENAPI_GATEWAY_ADDR"] {
			t.Errorf("wrong %s listener: %s", role, cfg.HTTP.Addr)
		}
	}
}

func TestGatewayRejectsInvalidOriginsAndTimeout(t *testing.T) {
	for _, raw := range []string{"file:///tmp", "http://", "http://private:secret@host", "https://host/?secret", "http://host:65536", "http://host:0", "http://host/#fragment", "https://host/path"} {
		_, err := Load(RoleBusinessGateway, envFromMap(map[string]string{"ONES_IDENTITY_URL": raw}))
		if err == nil || !strings.Contains(err.Error(), "ONES_IDENTITY_URL") || strings.Contains(err.Error(), raw) {
			t.Errorf("invalid origin not rejected or redacted: %v", err)
		}
	}
	if _, err := Load(RoleOpenAPIGateway, envFromMap(map[string]string{"ONES_GATEWAY_TIMEOUT": "0"})); err == nil {
		t.Error("gateway accepted zero timeout")
	}
}

func TestDiscoveryConfigIsolation(t *testing.T) {
	env := map[string]string{"ONES_DISCOVERY_MODE": "dynamic", "ONES_IDENTITY_URL": "invalid", "ONES_DATABASE_URL": "postgres://localhost/test"}
	for _, role := range []Role{RoleBusinessGateway, RoleOpenAPIGateway} {
		cfg, err := Load(role, envFromMap(env))
		if err != nil || cfg.Discovery.Mode != DiscoveryDynamic || len(cfg.Upstreams) != 0 {
			t.Fatalf("gateway discovery: %v", err)
		}
	}
	env["ONES_DISCOVERY_MODE"] = "typo"
	if _, err := Load(RoleBusinessGateway, envFromMap(env)); err == nil {
		t.Fatal("invalid mode accepted")
	}
}

func TestK8sModeRequiresHTTPSServiceURLs(t *testing.T) {
	env := map[string]string{"ONES_DISCOVERY_MODE": "k8s",
		"ONES_UPSTREAM_CA": "ca.crt", "ONES_UPSTREAM_CERT": "tls.crt", "ONES_UPSTREAM_KEY": "tls.key"}
	for _, role := range backends {
		env[role.envPrefix()+"_URL"] = "https://" + string(role) + ".aster.svc.cluster.local:8443"
	}
	// Schemes are case-insensitive and the port may default to 443.
	env["ONES_PROJECT_URL"] = "HTTPS://project.aster.svc.cluster.local"
	for _, role := range []Role{RoleBusinessGateway, RoleOpenAPIGateway} {
		cfg, err := Load(role, envFromMap(env))
		if err != nil || cfg.Discovery.Mode != DiscoveryK8s || len(cfg.Upstreams) != len(backends) ||
			cfg.Discovery.CA != "ca.crt" || cfg.Discovery.Cert != "tls.crt" || cfg.Discovery.Key != "tls.key" ||
			cfg.Upstreams[RoleIdentity].String() != "https://identity.aster.svc.cluster.local:8443" ||
			cfg.Upstreams[RoleProject].String() != "https://project.aster.svc.cluster.local" {
			t.Fatalf("%s: k8s configuration rejected: %v", role, err)
		}
		for _, name := range []string{"ONES_UPSTREAM_CA", "ONES_UPSTREAM_CERT", "ONES_UPSTREAM_KEY"} {
			bad := maps.Clone(env)
			bad[name] = " "
			if _, err := Load(role, envFromMap(bad)); err == nil || !strings.Contains(err.Error(), name) {
				t.Errorf("%s: missing %s: %v", role, name, err)
			}
		}
		for _, backend := range backends {
			key := backend.envPrefix() + "_URL"
			for name, raw := range map[string]string{
				"missing": "", "plaintext": "http://secret-host.aster.svc.cluster.local:8080",
				"uppercase plaintext": "HTTP://secret-host.aster.svc.cluster.local", "loopback": "http://127.0.0.1:8102",
				"path": "https://secret-host.aster.svc.cluster.local/base",
			} {
				// The loopback-only plaintext listener switch never relaxes upstream TLS.
				for _, plain := range []string{"", "1"} {
					bad := maps.Clone(env)
					bad[key] = raw
					bad["ONES_PLAIN_HTTP"] = plain
					_, err := Load(role, envFromMap(bad))
					if err == nil || !strings.Contains(err.Error(), key) || raw != "" && strings.Contains(err.Error(), raw) ||
						strings.Contains(err.Error(), "secret-host") || strings.Contains(err.Error(), "127.0.0.1") {
						t.Errorf("%s %s: %s origin (plain=%q) accepted or not redacted: %v", role, key, name, plain, err)
					}
				}
			}
		}
	}
}

func TestDiscoveryModeDefaults(t *testing.T) {
	for _, mode := range []string{"", "static"} {
		cfg, err := Load(RoleBusinessGateway, envFromMap(map[string]string{"ONES_DISCOVERY_MODE": mode}))
		if err != nil || cfg.Discovery.Mode != DiscoveryStatic || cfg.Upstreams[RoleIdentity].String() != "http://127.0.0.1:8101" {
			t.Fatalf("mode %q: %v", mode, err)
		}
	}
}

func TestUpstreamIdentityIgnoredOutsideK8s(t *testing.T) {
	for _, mode := range []string{"static", "dynamic"} {
		cfg, err := Load(RoleBusinessGateway, envFromMap(map[string]string{
			"ONES_DISCOVERY_MODE": mode, "ONES_UPSTREAM_CA": "unused",
			"ONES_UPSTREAM_CERT": "unused", "ONES_UPSTREAM_KEY": "unused",
		}))
		if err != nil || cfg.Discovery.CA != "" || cfg.Discovery.Cert != "" || cfg.Discovery.Key != "" {
			t.Fatalf("mode %s loaded upstream TLS settings: %v", mode, err)
		}
	}
}

func envFromMap(env map[string]string) func(string) string {
	return func(k string) string { return env[k] }
}
