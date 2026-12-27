package gateway

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/AsterLabsHQ/aster-gateway/kratos/internal/conf"
	"github.com/AsterLabsHQ/aster-gateway/kratos/internal/infra/discovery"
	"github.com/AsterLabsHQ/aster-gateway/kratos/internal/server/internal/testcert"
	"github.com/AsterLabsHQ/aster-gateway/kratos/internal/server/lifecycle"
	"github.com/AsterLabsHQ/aster-gateway/kratos/pkg/telemetry"
	"github.com/AsterLabsHQ/aster-gateway/kratos/pkg/tlsidentity"
)

func rotationConfig(t *testing.T, origin string) conf.Config {
	t.Helper()
	cfg, err := conf.Load(conf.RoleBusinessGateway, func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	cfg.Discovery.Mode = conf.DiscoveryK8s
	for role := range cfg.Upstreams {
		cfg.Upstreams[role], err = url.Parse(origin)
		if err != nil {
			t.Fatal(err)
		}
	}
	return cfg
}

type blockingCloseConn struct {
	net.Conn
	calls   atomic.Int32
	unblock chan struct{}
}

func (c *blockingCloseConn) Close() error {
	c.calls.Add(1)
	<-c.unblock
	return nil
}

func TestRotationDeadlines(t *testing.T) {
	cfg := rotationConfig(t, "https://localhost")
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		ca := testcert.NewCA(t)
		cert, key := ca.Client(t, "business-gateway")
		var files tlsidentity.Config
		files.CA, files.Cert, files.Key = testcert.Write(t, dir, ca.PEM, cert, key)
		age := connectionAge()
		if age < 18*time.Minute || age > 22*time.Minute {
			t.Fatalf("unexpected rotation interval %v", age)
		}
		tr, stop, err := newTransports(cfg, slog.New(slog.DiscardHandler), nil, files, func() time.Duration { return age })
		if err != nil {
			t.Fatal(err)
		}
		defer stop()
		first := tr.current
		b, release, ok := tr.acquire(conf.RoleIdentity)
		if !ok {
			t.Fatal("no identity transport")
		}
		raw := &blockingCloseConn{unblock: make(chan struct{})}
		unblock := sync.OnceFunc(func() { close(raw.unblock) })
		defer unblock()
		s := &socket{Conn: raw, owner: &first.connections}
		first.open[s] = struct{}{}
		// A pending dial has no socket for CloseIdleConnections to close.
		var canceled atomic.Bool
		b.reads.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			<-ctx.Done()
			canceled.Store(true)
			return nil, ctx.Err()
		}
		go func() {
			if _, err := b.reads.DialTLSContext(context.Background(), "tcp", "localhost:443"); !errors.Is(err, context.Canceled) {
				t.Errorf("pending dial: %v", err)
			}
		}()
		synctest.Wait()
		time.Sleep(age)
		synctest.Wait()
		if tr.current == first || canceled.Load() {
			t.Fatal("rotation missed or failed to allow in-flight work")
		}
		for role, old := range first.backends {
			next := tr.current.backends[role]
			if next.reads == old.reads || next.writes == old.writes || !next.writes.DisableKeepAlives ||
				next.writes.Protocols.HTTP2() || !next.writes.Protocols.HTTP1() ||
				!slices.Equal(next.writes.TLSClientConfig.NextProtos, []string{"http/1.1"}) {
				t.Errorf("%s: incomplete or unsafe rotation", role)
			}
		}
		time.Sleep(cfg.HTTP.Timeout + 4*time.Second)
		synctest.Wait()
		if canceled.Load() || raw.calls.Load() != 0 {
			t.Fatal("grace period cut short")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		// Hold the grace timer inside the raw Close while the last request
		// releases the generation. TLS cleanup closes the same socket again.
		if got := raw.calls.Load(); got != 1 {
			t.Fatalf("raw closes at grace expiry = %d, want 1", got)
		}
		release()
		unblock()
		_ = s.Close()
		synctest.Wait()
		if got := raw.calls.Load(); got != 1 {
			t.Fatalf("raw closes after cleanup = %d, want 1", got)
		}
		if !canceled.Load() || len(tr.retired) != 0 {
			t.Fatal("pending dial survived grace")
		}
	})
}

func checkRootMetrics(t *testing.T, reader *sdkmetric.ManualReader, root string, handshakes, active int64) {
	t.Helper()
	var data metricdata.ResourceMetrics
	if err := reader.Collect(t.Context(), &data); err != nil {
		t.Fatal(err)
	}
	labels := attribute.NewSet(
		attribute.String("direction", "client"), attribute.String("transport", "https"),
		attribute.String("local_root", root), attribute.String("peer_root", root))
	sums := make(map[string]metricdata.Sum[int64])
	for _, scope := range data.ScopeMetrics {
		for _, m := range scope.Metrics {
			if sum, ok := m.Data.(metricdata.Sum[int64]); ok {
				sums[m.Name] = sum
			}
		}
	}
	for name, want := range map[string]int64{"ones.tls.handshakes": handshakes, "ones.tls.connections.active": active} {
		sum := sums[name]
		points := sum.DataPoints
		if sum.IsMonotonic != (name == "ones.tls.handshakes") || len(points) != 1 ||
			!points[0].Attributes.Equals(&labels) || points[0].Value != want {
			t.Errorf("%s = %v, want %d for root %s", name, sum, want, root)
		}
	}
}

func TestGatewayIdentityRotation(t *testing.T) {
	oldCA, newCA := testcert.NewCA(t), testcert.NewCA(t)
	both := slices.Concat(oldCA.PEM, newCA.PEM)
	clients := x509.NewCertPool()
	if !clients.AppendCertsFromPEM(both) {
		t.Fatal("client CA bundle")
	}
	var serverCert atomic.Pointer[tls.Certificate]
	oldServer, newServer := oldCA.Server(t), newCA.Server(t)
	serverCert.Store(&oldServer)
	started, finish := make(chan struct{}), make(chan struct{})
	var writes atomic.Int32
	var keyedSocket atomic.Value
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peer := r.TLS.PeerCertificates[0]
		w.Header().Set("X-Leaf", tlsidentity.Fingerprint(peer))
		w.Header().Set("X-Socket", r.RemoteAddr)
		if r.Method == http.MethodPost {
			if r.Proto != "HTTP/1.1" || !r.Close || r.TLS.NegotiatedProtocol != "http/1.1" {
				t.Error("write protection lost")
			}
			if r.Header.Get("Idempotency-Key") == "" {
				return
			}
			if r.ContentLength != 0 || r.Header.Get("Idempotency-Key") != "one" {
				t.Error("expected empty keyed write")
			}
			keyedSocket.Store(r.RemoteAddr)
			writes.Add(1)
			// Simulate a disconnect after accepting a keyed mutation.
			panic(http.ErrAbortHandler)
		}
		if r.ProtoMajor != 2 {
			t.Error("expected HTTP/2 read")
		}
		if r.URL.Query().Has("stream") {
			fmt.Fprint(w, "first")
			w.(http.Flusher).Flush()
			close(started)
			select {
			case <-finish:
				fmt.Fprint(w, "-last")
			case <-r.Context().Done():
				t.Error("stream interrupted by rotation")
			}
		}
	}))
	closed := make(chan string, 32)
	up.Config.ConnState = func(conn net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			closed <- conn.RemoteAddr().String()
		}
	}
	up.EnableHTTP2 = true
	up.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clients,
		NextProtos:     []string{"h2", "http/1.1"},
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return serverCert.Load(), nil }}
	up.StartTLS()
	defer up.Close()
	cfg := rotationConfig(t, strings.NewReplacer("127.0.0.1", "localhost", "[::1]", "localhost").Replace(up.URL))
	cfg.HTTP.Addr = "127.0.0.1:0"
	dir := t.TempDir()
	leaf, key := oldCA.Client(t, "business-gateway")
	files := tlsidentity.Config{}
	files.CA, files.Cert, files.Key = testcert.Write(t, dir, oldCA.PEM, leaf, key)
	var offset atomic.Int64
	files.Now = func() time.Time { return time.Now().Add(time.Duration(offset.Load())) }
	logger := slog.New(slog.DiscardHandler)
	reader := sdkmetric.NewManualReader()
	provider, err := telemetry.Init(t.Context(), telemetry.Config{Enabled: true},
		telemetry.WithMetricReader(reader), telemetry.WithSetGlobal(false))
	if err != nil {
		t.Fatal(err)
	}
	defer provider.Shutdown(t.Context())
	tr, stop, err := newTransports(cfg, logger, provider, files, connectionAge)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	srv, cleanup, err := NewHTTPServer(cfg, logger, BusinessRoutes(), discovery.Discovery{}, tr)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	state := lifecycle.New(0)
	app := NewApp(cfg, srv, state, tr)
	done := make(chan error, 1)
	go func() { done <- app.Run() }()
	defer func() {
		if err := app.Stop(); err != nil {
			t.Error(err)
		}
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	deadline := time.Now().Add(3 * time.Second)
	for !state.Ready() {
		if time.Now().After(deadline) {
			t.Fatal("gateway never ready")
		}
		time.Sleep(time.Millisecond)
	}
	read := func(path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		return rec
	}
	unavailable := func(rec *httptest.ResponseRecorder) {
		t.Helper()
		if rec.Code != 502 || !strings.Contains(rec.Body.String(), "upstream_unavailable") {
			t.Fatalf("expected 502, got %d %s", rec.Code, rec.Body)
		}
	}
	checkLeaf := func(rec *httptest.ResponseRecorder, cert, key []byte) string {
		t.Helper()
		pair, err := tls.X509KeyPair(cert, key)
		if err != nil {
			t.Fatal(err)
		}
		if rec.Code != 200 || rec.Header().Get("X-Leaf") != tlsidentity.Fingerprint(pair.Leaf) {
			t.Fatalf("unexpected peer: %d %v %s", rec.Code, rec.Header(), rec.Body)
		}
		return rec.Header().Get("X-Socket")
	}
	waitClosed := func(addr string) {
		t.Helper()
		timeout := time.After(3 * time.Second)
		for {
			select {
			case got := <-closed:
				if got == addr {
					return
				}
			case <-timeout:
				t.Fatalf("socket %s remained open", addr)
			}
		}
	}
	reload := func(roots, cert, key []byte) {
		t.Helper()
		testcert.Write(t, dir, roots, cert, key)
		if err := tr.loader.Reload(); err != nil {
			t.Fatal(err)
		}
	}
	oldRoot := tr.current.identity.LocalRoot()
	idle := checkLeaf(read("/healthz"), leaf, key)
	reload(both, leaf, key)
	waitClosed(idle)
	// The connection closed between collections, but its handshake remains visible.
	checkRootMetrics(t, reader, oldRoot, 1, 0)
	checkLeaf(read("/healthz"), leaf, key)
	checkRootMetrics(t, reader, oldRoot, 2, 1)

	stream := make(chan *httptest.ResponseRecorder, 1)
	go func() { stream <- read("/healthz?stream") }()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("stream did not start")
	}
	fresh, freshKey := newCA.Client(t, "business-gateway")
	serverCert.Store(&newServer)
	reload(both, fresh, freshKey)
	next := read("/healthz")
	close(finish)
	checkLeaf(next, fresh, freshKey)
	prior := <-stream
	waitClosed(checkLeaf(prior, leaf, key))
	if prior.Body.String() != "first-last" {
		t.Fatalf("incomplete stream: %s", prior.Body)
	}
	reload(newCA.PEM, fresh, freshKey)
	checkLeaf(read("/healthz"), fresh, freshKey)
	// Prime the write transport. On a reused connection net/http could
	// replay the next empty POST because it carries an idempotency key.
	prime := httptest.NewRecorder()
	srv.ServeHTTP(prime, httptest.NewRequest(http.MethodPost, "/open/v1/search", nil))
	primeSocket := checkLeaf(prime, fresh, freshKey)
	req := httptest.NewRequest(http.MethodPost, "/open/v1/search", nil)
	req.Header.Set("Idempotency-Key", "one")
	write := httptest.NewRecorder()
	srv.ServeHTTP(write, req)
	unavailable(write)
	if writes.Load() != 1 {
		t.Fatalf("mutation delivered %d times", writes.Load())
	}
	if keyedSocket.Load() == primeSocket {
		t.Fatal("keyed mutation reused the previous write connection")
	}
	// A fresh handshake cannot trust the retired root.
	serverCert.Store(&oldServer)
	tr.current.closeIdle()
	unavailable(read("/healthz"))
	serverCert.Store(&newServer)
	live := checkLeaf(read("/healthz"), fresh, freshKey)
	offset.Store(int64(2 * time.Hour))
	if state.Ready() {
		t.Fatal("expired identity still ready")
	}
	unavailable(read("/healthz"))
	if err := tr.loader.Reload(); err == nil {
		t.Fatal("expired reload succeeded")
	}
	waitClosed(live)
	offset.Store(0)
	if err := tr.loader.Reload(); err != nil || !state.Ready() {
		t.Fatalf("unchanged identity did not recover after clock correction: %v", err)
	}
	checkLeaf(read("/healthz"), fresh, freshKey)
}
