package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-kratos/kratos/v2/registry"

	"github.com/AsterLabsHQ/aster-gateway/kratos/internal/conf"
	"github.com/AsterLabsHQ/aster-gateway/kratos/internal/infra/discovery"
	"github.com/AsterLabsHQ/aster-gateway/kratos/internal/server/gateway"
	"github.com/AsterLabsHQ/aster-gateway/kratos/internal/server/internal/testcert"
)

var backendRoles = []conf.Role{conf.RoleIdentity, conf.RoleProject, conf.RoleWorkItem, conf.RolePlanning, conf.RoleInsights}

func httpRoleConfig(t *testing.T, role conf.Role) conf.Config {
	t.Helper()
	cfg, err := conf.Load(role, func(key string) string {
		if key == "ONES_DATABASE_URL" {
			return "postgres://localhost/unused"
		}
		return ""
	})
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func gatewayFixture(t *testing.T, cfg conf.Config, upstream string) http.Handler {
	t.Helper()
	if upstream != "" {
		for _, owner := range backendRoles {
			cfg.Upstreams[owner], _ = url.Parse(upstream)
		}
	}
	routes := gateway.BusinessRoutes()
	if cfg.Role == conf.RoleOpenAPIGateway {
		routes = gateway.OpenAPIRoutes()
	}
	srv, cleanup, err := gateway.NewHTTPServer(cfg, slog.New(slog.DiscardHandler), routes, discovery.Discovery{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cleanup)
	return srv
}

func TestGatewayContractIsolation(t *testing.T) {
	template := regexp.MustCompile(`\{[^}]+\}`)
	for _, role := range []conf.Role{conf.RoleBusinessGateway, conf.RoleOpenAPIGateway} {
		cfg := httpRoleConfig(t, role)
		for _, owner := range backendRoles {
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("X-Owner", string(owner))
				w.WriteHeader(http.StatusNoContent)
			}))
			t.Cleanup(upstream.Close)
			cfg.Upstreams[owner], _ = url.Parse(upstream.URL)
		}
		gateway := gatewayFixture(t, cfg, "")
		count := 0
		data, err := os.ReadFile("testdata/authorization.tsv")
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
			cols := strings.Split(line, "\t")
			method, path, owner := cols[0], cols[1], cols[2]
			req := httptest.NewRequest(method, template.ReplaceAllString(path, "test-id"), nil)
			allow := cols[3] == "true"
			if role == conf.RoleOpenAPIGateway {
				allow = cols[4] == "true"
				if path == "/oauth/token" {
					req.SetBasicAuth("client", "fixture")
				} else {
					req.Header.Set("Authorization", "Bearer "+oauthTestAccessToken)
				}
			}
			rec := httptest.NewRecorder()
			gateway.ServeHTTP(rec, req)
			if !allow {
				if rec.Code != 404 || rec.Header().Get("X-Owner") != "" {
					t.Errorf("%s exposed %s %s: status %d, owner %q", role, method, path, rec.Code, rec.Header().Get("X-Owner"))
				}
				continue
			}
			count++
			if rec.Code != 204 || rec.Header().Get("X-Owner") != string(owner) {
				t.Errorf("%s %s %s: got %d %s, expected %s", role, method, path, rec.Code, rec.Header().Get("X-Owner"), owner)
			}
		}
		if (role == conf.RoleBusinessGateway && count != 429) || (role == conf.RoleOpenAPIGateway && count != 109) {
			t.Fatalf("unexpected count %d", count)
		}
		t.Logf("%s: %d operations including health", role, count)
	}
}

func TestGatewayForwarding(t *testing.T) {
	const target = "/open/v1/search?query=a%2Bb&tag=one&tag=two"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Method != "POST" || r.RequestURI != target || r.Host != "studio.example.test" || string(body) != "streamed body" ||
			r.Header.Get("Idempotency-Key") != "operation" || r.Header.Get("Origin") != "https://studio.example.test" ||
			r.Header.Get("X-Forwarded-For") != "192.0.2.1" || r.Header.Get("X-Forwarded-Host") != r.Host ||
			r.Header.Get("X-Forwarded-Proto") != "http" || r.Header.Get("Forwarded") != "" || r.Header.Get("X-Real-IP") != "" ||
			len(r.Header.Get("X-Request-ID")) != 32 || r.Header.Get("Traceparent") == "" {
			t.Error("request context, headers, query or body changed")
		}
		if r.Header.Get("Authorization") == "" {
			if r.Header.Get("Cookie") != "ones_session=fixture" || r.Header.Get("X-CSRF-Token") != "csrf" {
				t.Error("missing session or CSRF token")
			}
		} else if r.Header.Get("Authorization") != "Bearer "+oauthTestAccessToken || r.Header.Get("Cookie") != "" {
			t.Error("unexpected installation credentials")
		}
		w.Header().Set("X-Request-ID", r.Header.Get("X-Request-ID"))
		w.Header().Add("Set-Cookie", "a=1")
		w.Header().Add("Set-Cookie", "b=2")
		w.Header().Set("Location", "/redirect")
		w.WriteHeader(307)
		_, _ = io.WriteString(w, "response")
	}))
	defer upstream.Close()
	for _, role := range []conf.Role{conf.RoleBusinessGateway, conf.RoleOpenAPIGateway} {
		gw := gatewayFixture(t, httpRoleConfig(t, role), upstream.URL)
		req := httptest.NewRequest("POST", target, strings.NewReader("streamed body"))
		req.Host = "studio.example.test"
		for _, header := range []string{"X-Real-IP", "Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Request-ID"} {
			req.Header.Set(header, "forged")
		}
		req.Header.Set("Origin", "https://studio.example.test")
		req.Header.Set("Traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
		req.Header.Set("Idempotency-Key", "operation")
		req.Header.Set("Cookie", "ones_session=fixture")
		req.Header.Set("X-CSRF-Token", "csrf")
		if role == conf.RoleOpenAPIGateway {
			req.Header.Set("Authorization", "Bearer "+oauthTestAccessToken)
		}
		rec := httptest.NewRecorder()
		gw.ServeHTTP(rec, req)
		if rec.Code != 307 || rec.Header().Get("Location") != "/redirect" || len(rec.Header().Values("Set-Cookie")) != 2 ||
			len(rec.Header().Values("X-Request-ID")) != 1 || rec.Body.String() != "response" {
			t.Fatalf("unexpected proxy response: %d, %s", rec.Code, rec.Body)
		}
	}
}

func TestGatewayIsolationAndUpstreamFailures(t *testing.T) {
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer slow.Close()
	cfg := httpRoleConfig(t, conf.RoleOpenAPIGateway)
	cfg.HTTP.Timeout = 60 * time.Millisecond
	open := gatewayFixture(t, cfg, slow.URL)
	business := gatewayFixture(t, httpRoleConfig(t, conf.RoleBusinessGateway), slow.URL)
	check := func(gateway http.Handler, target, auth string, status int, code string) {
		t.Helper()
		req := httptest.NewRequest("GET", target, nil)
		req.Header.Set("Cookie", "ones_session=fixture")
		if auth != "" {
			req.Header.Set("Authorization", "Bearer "+auth)
		}
		rec := httptest.NewRecorder()
		gateway.ServeHTTP(rec, req)
		if rec.Code != status {
			t.Fatalf("%s: %d, want %d", target, rec.Code, status)
		}
		if code != "" {
			var problem struct {
				Code      string
				RequestID string
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &problem); err != nil || problem.Code != code || problem.RequestID == "" ||
				problem.RequestID != rec.Header().Get("X-Request-ID") || strings.Contains(rec.Body.String(), "127.0.0.1") ||
				rec.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("%s: invalid error %s", target, rec.Body)
			}
		}
	}
	check(business, "/open/v1/me", oauthTestAccessToken, 401, "unauthenticated")
	check(open, "/open/v1/me", testToken, 401, "unauthenticated")
	check(open, "/open/v1/me", "", 401, "unauthenticated")
	for _, target := range []string{"/debug/pprof/", "/open/v1/unknown", "/open/v1/%2e%2e/me", "/open/v1%2fme", "/open//v1/me"} {
		check(open, target, oauthTestAccessToken, 404, "")
	}
	check(open, "/open/v1/me", oauthTestAccessToken, 504, "timeout")
	slow.Close()
	check(open, "/open/v1/me", oauthTestAccessToken, 502, "upstream_unavailable")
}

func TestGatewayLogsUpstreamFailure(t *testing.T) {
	cfg := httpRoleConfig(t, conf.RoleOpenAPIGateway)
	cfg.Upstreams[conf.RoleIdentity] = &url.URL{Scheme: "hidden-scheme", Host: "hidden-host"}
	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, nil))
	srv, cleanup, err := gateway.NewHTTPServer(cfg, logger, gateway.OpenAPIRoutes(), discovery.Discovery{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	req := httptest.NewRequest(http.MethodGet, "/open/v1/me", nil)
	req.Header.Set("Authorization", "Bearer "+oauthTestAccessToken)
	response := httptest.NewRecorder()
	srv.ServeHTTP(response, req)
	entry := decodeSingleAccessLog(t, &output)
	if response.Code != http.StatusBadGateway || entry["error_code"] != "upstream_unavailable" ||
		entry["error_type"] == nil || entry["error_chain"] == nil || strings.Count(output.String(), `"error_type"`) != 1 ||
		strings.Contains(output.String(), "hidden-") || strings.Contains(output.String(), oauthTestAccessToken) {
		t.Fatalf("unexpected gateway failure log: %s", &output)
	}
}

func TestGatewayStreamsBeforeCompletion(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "first")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer up.Close()
	gw := httptest.NewServer(gatewayFixture(t, httpRoleConfig(t, conf.RoleBusinessGateway), up.URL))
	defer gw.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", gw.URL+"/open/v1/projects", nil)
	resp, err := gw.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	first := make([]byte, 5)
	if _, err := io.ReadFull(resp.Body, first); err != nil || string(first) != "first" {
		t.Fatalf("stream stalled: %v", err)
	}
}

func TestGatewayAbortsTruncatedResponse(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "partial")
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler) // the connection drops mid-response
	}))
	defer up.Close()
	gw := httptest.NewUnstartedServer(gatewayFixture(t, httpRoleConfig(t, conf.RoleBusinessGateway), up.URL))
	gw.EnableHTTP2 = true
	gw.StartTLS()
	defer gw.Close()
	h2 := gw.Client()
	tr := h2.Transport.(*http.Transport).Clone()
	tr.Protocols = new(http.Protocols)
	tr.Protocols.SetHTTP1(true)
	tr.TLSClientConfig.NextProtos = []string{"http/1.1"}
	h1 := &http.Client{Transport: tr}
	for major, client := range map[int]*http.Client{1: h1, 2: h2} {
		client.Timeout = 5 * time.Second
		resp, err := client.Get(gw.URL + "/open/v1/projects")
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.ProtoMajor != major || resp.StatusCode != 200 || string(body) != "partial" {
			t.Fatalf("%s %d %q", resp.Proto, resp.StatusCode, body)
		}
		if err == nil {
			t.Errorf("%s: a truncated response looked complete", resp.Proto)
		}
	}
}

func TestGatewayTrustedEdge(t *testing.T) {
	cfg := httpRoleConfig(t, conf.RoleBusinessGateway)
	cfg.HTTP.TrustedAuthProxyCIDRs = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Forwarded-For") != "198.51.100.1, 192.0.2.1" ||
			r.Header.Get("X-Forwarded-Proto") != "https" || r.Host != "studio.example.test" {
			t.Error("trusted TLS terminator metadata lost")
		}
		w.WriteHeader(204)
	}))
	defer up.Close()
	gw := gatewayFixture(t, cfg, up.URL)
	for _, tc := range []struct {
		host, connection string
		status           int
	}{
		{"studio.example.test", "keep-alive", 204},
		{"other.example.test", "", 404},
		{"studio.example.test", "keep-alive, Authorization", 400},
	} {
		req := httptest.NewRequest("GET", "/open/v1/me", nil)
		req.Host = "studio.example.test"
		req.Header.Set("X-Forwarded-Host", tc.host)
		req.Header.Set("X-Forwarded-Proto", "https")
		req.Header.Set("X-Forwarded-For", "198.51.100.1")
		req.Header.Set("Connection", tc.connection)
		rec := httptest.NewRecorder()
		gw.ServeHTTP(rec, req)
		if rec.Code != tc.status {
			t.Errorf("unexpected trusted proxy result: %d, want %d", rec.Code, tc.status)
		}
	}
}

func TestGatewayRejectsOppositeCatalog(t *testing.T) {
	cfg := httpRoleConfig(t, conf.RoleBusinessGateway)
	if _, cleanup, err := gateway.NewHTTPServer(cfg, slog.New(slog.DiscardHandler), gateway.OpenAPIRoutes(), discovery.Discovery{}, nil); err == nil {
		cleanup()
		t.Fatal("business gateway accepted the installation catalog")
	}
}

const oauthTestAccessToken = "ones_app_fixture"
const testToken = "member-fixture"

func decodeSingleAccessLog(t *testing.T, output *bytes.Buffer) map[string]any {
	t.Helper()
	var entry map[string]any
	if err := json.Unmarshal(output.Bytes(), &entry); err != nil {
		t.Fatalf("expected one JSON log entry: %v: %s", err, output)
	}
	return entry
}

func TestNoImplicitProxyRoutesOrMutationRetries(t *testing.T) {
	var sent atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent.Add(1)
		if r.RequestURI != "/open/v1/search?bad=%zz&key=1;2&key=3" {
			t.Error("query changed", r.RequestURI)
		}
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		conn.Close()
	}))
	defer upstream.Close()
	gw := gatewayFixture(t, httpRoleConfig(t, conf.RoleBusinessGateway), upstream.URL)
	for _, target := range []string{"GET /metrics", "GET /debug/proxy/router/inspect", "OPTIONS /healthz", "HEAD /healthz", "POST /healthz", "GET /healthz/"} {
		method, path, _ := strings.Cut(target, " ")
		rec := httptest.NewRecorder()
		gw.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
		if rec.Code != 404 {
			t.Errorf("%s exposed: %d", target, rec.Code)
		}
	}
	req := httptest.NewRequest("POST", "/open/v1/search?bad=%zz&key=1;2&key=3", strings.NewReader("test"))
	req.Header.Set("Idempotency-Key", "fixture")
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	if rec.Code != 502 || sent.Load() != 1 {
		t.Fatalf("upstream calls %d status %d", sent.Load(), rec.Code)
	}
}

// refusingDiscovery fails the test if a k8s-mode gateway consults a registry.
type refusingDiscovery struct{ t *testing.T }

func (d refusingDiscovery) GetService(context.Context, string) ([]*registry.ServiceInstance, error) {
	d.t.Error("k8s mode read the registry")
	return nil, errors.New("unexpected registry read")
}

func (d refusingDiscovery) Watch(context.Context, string) (registry.Watcher, error) {
	d.t.Error("k8s mode watched the registry")
	return nil, errors.New("unexpected registry watch")
}

func k8sUpstream(t *testing.T, ca *testcert.CA, pair tls.Certificate, maxVersion uint16, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca.PEM) {
		t.Fatal("invalid client CA")
	}
	upstream := httptest.NewUnstartedServer(handler)
	upstream.EnableHTTP2 = true
	upstream.TLS = &tls.Config{
		Certificates: []tls.Certificate{pair}, MaxVersion: maxVersion,
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool,
		NextProtos: []string{"h2", "http/1.1"},
	}
	upstream.StartTLS()
	t.Cleanup(upstream.Close)
	return upstream
}

func localhostURL(upstream *httptest.Server) string {
	return strings.NewReplacer("127.0.0.1", "localhost", "[::1]", "localhost").Replace(upstream.URL)
}

func k8sGateway(t *testing.T, role conf.Role, ca *testcert.CA, origin string) http.Handler {
	t.Helper()
	cert, key := ca.Client(t, string(role))
	env := map[string]string{"ONES_DISCOVERY_MODE": "k8s"}
	env["ONES_UPSTREAM_CA"], env["ONES_UPSTREAM_CERT"], env["ONES_UPSTREAM_KEY"] = testcert.Write(t, t.TempDir(), ca.PEM, cert, key)
	for _, backend := range backendRoles {
		env["ONES_"+strings.ToUpper(string(backend))+"_URL"] = origin
	}
	cfg, err := conf.Load(role, func(key string) string { return env[key] })
	if err != nil {
		t.Fatal(err)
	}
	routes := gateway.BusinessRoutes()
	if role == conf.RoleOpenAPIGateway {
		routes = gateway.OpenAPIRoutes()
	}
	logger := slog.New(slog.DiscardHandler)
	transports, stop, err := gateway.NewTransports(cfg, logger, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)
	srv, cleanup, err := gateway.NewHTTPServer(cfg, logger, routes, discovery.Discovery{HTTP: refusingDiscovery{t}}, transports)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cleanup)
	return srv
}

func TestGatewayK8sForwardsOverHTTPS(t *testing.T) {
	var reads, writes atomic.Int32
	ca := testcert.NewCA(t)
	upstream := k8sUpstream(t, ca, ca.Server(t), tls.VersionTLS13, func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || r.TLS.ServerName != "localhost" ||
			len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates[0].URIs) != 1 {
			t.Error("expected mutually authenticated TLS 1.3 with upstream DNS and client URI")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/healthz":
			if r.ProtoMajor != 2 || r.TLS.NegotiatedProtocol != "h2" {
				t.Errorf("read used %s with ALPN %q", r.Proto, r.TLS.NegotiatedProtocol)
			}
			reads.Add(1)
		case r.Method == http.MethodPost && r.URL.Path == "/open/v1/search":
			if r.Proto != "HTTP/1.1" || r.TLS.NegotiatedProtocol != "http/1.1" || !r.Close {
				t.Errorf("write used %s with ALPN %q, close=%t", r.Proto, r.TLS.NegotiatedProtocol, r.Close)
			}
			writes.Add(1)
		default:
			t.Errorf("unexpected upstream request: %s %s", r.Method, r.URL.Path)
		}
		w.Header().Set("X-Test-Client", r.TLS.PeerCertificates[0].URIs[0].String())
		w.WriteHeader(http.StatusNoContent)
	})
	for _, role := range []conf.Role{conf.RoleBusinessGateway, conf.RoleOpenAPIGateway} {
		srv := k8sGateway(t, role, ca, localhostURL(upstream))
		read := httptest.NewRecorder()
		srv.ServeHTTP(read, httptest.NewRequest(http.MethodGet, "/healthz", nil))
		req := httptest.NewRequest(http.MethodPost, "/open/v1/search", strings.NewReader("body"))
		req.Host = "studio.example.test"
		req.Header.Set("Origin", "https://studio.example.test")
		req.Header.Set("Idempotency-Key", "operation")
		if role == conf.RoleOpenAPIGateway {
			req.Header.Set("Authorization", "Bearer "+oauthTestAccessToken)
		} else {
			req.Header.Set("Cookie", "ones_session=fixture")
			req.Header.Set("X-CSRF-Token", "csrf")
		}
		write := httptest.NewRecorder()
		srv.ServeHTTP(write, req)
		for _, rec := range []*httptest.ResponseRecorder{read, write} {
			if rec.Code != http.StatusNoContent || rec.Header().Get("X-Test-Client") != "spiffe://aster.test/ns/aster/sa/"+string(role) {
				t.Fatalf("%s: status %d, client %q, body %s", role, rec.Code, rec.Header().Get("X-Test-Client"), rec.Body)
			}
		}
	}
	if reads.Load() != 2 || writes.Load() != 2 {
		t.Fatalf("upstream served %d reads and %d writes over HTTPS", reads.Load(), writes.Load())
	}
}

func TestGatewayK8sRejectsInvalidUpstreamTLS(t *testing.T) {
	ca := testcert.NewCA(t)
	for _, tc := range []struct {
		name       string
		pair       tls.Certificate
		maxVersion uint16
		useIP      bool
	}{
		{"wrong host", ca.Server(t), tls.VersionTLS13, true},
		{"unknown CA", testcert.NewCA(t).Server(t), tls.VersionTLS13, false},
		{"TLS 1.2 only", ca.Server(t), tls.VersionTLS12, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upstream := k8sUpstream(t, ca, tc.pair, tc.maxVersion, func(http.ResponseWriter, *http.Request) {
				t.Error("invalid TLS connection reached upstream handler")
			})
			origin := localhostURL(upstream)
			if tc.useIP {
				origin = upstream.URL
			}
			gw := k8sGateway(t, conf.RoleBusinessGateway, ca, origin)
			rec := httptest.NewRecorder()
			gw.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
			if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "upstream_unavailable") {
				t.Fatalf("unexpected upstream failure: %d %s", rec.Code, rec.Body)
			}
		})
	}
}
