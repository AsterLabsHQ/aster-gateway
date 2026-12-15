package conf

import (
	"strings"
	"testing"
	"time"
)

func TestHTTPProcessConfiguration(t *testing.T) {
	env := map[string]string{
		"ONES_WORKFLOW_JOBS": "inline", "ONES_WORKER_ATTEMPT_TIMEOUT": "invalid",
		"ONES_IDENTITY_URL": "https://identity.test:9443/", "ONES_PROJECT_ADDR": "127.0.0.1:9382",
		"ONES_HTTP_ADDR": "127.0.0.1:9080", "ONES_OPENAPI_GATEWAY_ADDR": "127.0.0.1:9081",
		"ONES_AUTH_TRUSTED_PROXY_CIDRS": "127.0.0.1/32", "ONES_GATEWAY_TIMEOUT": "3s",
	}
	for _, role := range []Role{RoleBusinessGateway, RoleOpenAPIGateway} {
		cfg, err := Load(role, envFromMap(env))
		if err != nil ||
			len(cfg.Upstreams) != len(backends) || cfg.Upstreams[RoleIdentity].String() != "https://identity.test:9443" ||
			len(cfg.HTTP.TrustedAuthProxyCIDRs) != 0 || cfg.HTTP.Timeout != 3*time.Second {
			t.Fatalf("%s: unexpected gateway configuration: %v", role, err)
		}
		if role == RoleBusinessGateway && cfg.HTTP.Addr != env["ONES_HTTP_ADDR"] ||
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
		if err != nil || !cfg.Discovery.Dynamic || len(cfg.Upstreams) != 0 {
			t.Fatalf("gateway discovery: %v", err)
		}
	}
	env["ONES_DISCOVERY_MODE"] = "typo"
	if _, err := Load(RoleBusinessGateway, envFromMap(env)); err == nil {
		t.Fatal("invalid mode accepted")
	}
}
func envFromMap(env map[string]string) func(string) string {
	return func(k string) string { return env[k] }
}
