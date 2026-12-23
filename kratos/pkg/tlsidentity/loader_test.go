package tlsidentity

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log/slog"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

type material struct{ ca, cert, key []byte }

func issue(t *testing.T, change func(*x509.Certificate)) material {
	t.Helper()
	return issueWithRoots(t, change, 24*time.Hour)
}

func issueWithRoots(t *testing.T, change func(*x509.Certificate), lifetimes ...time.Duration) material {
	t.Helper()
	gen := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	caKey, leafKey := gen(), gen()
	now := time.Now()
	ca := &x509.Certificate{
		Subject:               pkix.Name{CommonName: "test CA"},
		NotBefore:             now.Add(-time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs: []*url.URL{{Scheme: "spiffe", Host: "aster.test", Path: "/ns/aster/sa/business-gateway"}},
	}
	if change != nil {
		change(leaf)
	}
	sign := func(template *x509.Certificate, key *ecdsa.PrivateKey) []byte {
		der, err := x509.CreateCertificate(rand.Reader, template, ca, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	key, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	// Renewal with the same CA key and subject yields multiple verified chains.
	var bundle []byte
	for i, lifetime := range lifetimes {
		ca.SerialNumber = big.NewInt(int64(i + 3))
		ca.NotAfter = now.Add(lifetime)
		bundle = append(bundle, sign(ca, caKey)...)
	}
	return material{bundle, sign(leaf, leafKey), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})}
}

func testConfig(t *testing.T) Config {
	dir := t.TempDir()
	return Config{CA: filepath.Join(dir, "ca"), Cert: filepath.Join(dir, "cert"), Key: filepath.Join(dir, "key")}
}

func (m material) write(t *testing.T, cfg Config) {
	t.Helper()
	for path, data := range map[string][]byte{cfg.CA: m.ca, cfg.Cert: m.cert, cfg.Key: m.key} {
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRejectedReloadPreservesClientIdentity(t *testing.T) {
	cfg := testConfig(t)
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	var changes []*Snapshot
	record := func(s *Snapshot) { changes = append(changes, s) }
	if _, _, err := New(cfg, logger, nil, record); err == nil || err.Error() != "read" || len(changes) != 0 {
		t.Fatalf("missing initial identity: %v", err)
	}
	a, b := issue(t, nil), issue(t, nil)
	a.write(t, cfg)
	l, stop, err := New(cfg, logger, nil, record)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	if err := l.Reload(); err != nil || len(changes) != 1 {
		t.Fatalf("unchanged bytes should not trigger a replacement: %v", err)
	}
	original := changes[0]
	client := original.ClientConfig()
	if client.MinVersion != tls.VersionTLS13 || client.ClientSessionCache != nil ||
		client.InsecureSkipVerify || client.RootCAs == nil || client.ServerName != "" {
		t.Fatal("unexpected TLS client settings")
	}
	check := func(name, reason string, replacement material) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			replacement.write(t, cfg)
			if reason == "read" {
				if err := os.Remove(cfg.Key); err != nil {
					t.Fatal(err)
				}
			}
			logs.Reset()
			if err := l.Reload(); err == nil || err.Error() != reason {
				t.Fatalf("reload error = %v, want %q", err, reason)
			}
			var fields map[string]any
			if err := json.Unmarshal(logs.Bytes(), &fields); err != nil ||
				len(fields) != 4 || fields["level"] != "WARN" || fields["reason"] != reason ||
				fields["msg"] != "TLS identity reload failed" {
				t.Fatalf("unexpected reload diagnostics: %s", logs.String())
			}
			if len(changes) != 1 || l.current.Load() != original || original.Check() != nil ||
				!original.ClientConfig().Certificates[0].Leaf.Equal(client.Certificates[0].Leaf) {
				t.Fatal("failed reload displaced a usable identity")
			}
		})
	}
	check("missing key", "read", a)
	check("empty CA", "parse", material{nil, a.cert, a.key})
	check("non-CA in bundle", "parse", material{slices.Concat(a.ca, a.cert), a.cert, a.key})
	check("partial CA", "parse", material{slices.Concat(b.ca[:50], []byte("\n"), a.ca), a.cert, a.key})
	check("invalid chain PEM", "parse", material{a.ca, slices.Concat(a.cert, []byte("torn")), a.key})
	check("invalid key PEM", "parse", material{a.ca, a.cert, []byte("torn")})
	check("wrong key", "mismatch", material{a.ca, a.cert, b.key})
	check("untrusted", "chain", material{b.ca, a.cert, a.key})
	check("future", "expired", issue(t, func(c *x509.Certificate) { c.NotBefore = time.Now().Add(time.Minute) }))
	check("expired", "expired", issue(t, func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Second) }))
	check("no EKU", "usage", issue(t, func(c *x509.Certificate) { c.ExtKeyUsage = nil }))
	check("server only", "usage", issue(t, func(c *x509.Certificate) { c.ExtKeyUsage[0] = x509.ExtKeyUsageServerAuth }))
	check("no signing", "usage", issue(t, func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageKeyEncipherment }))
	check("no URI", "san", issue(t, func(c *x509.Certificate) { c.URIs = nil }))
	check("two URIs", "san", issue(t, func(c *x509.Certificate) { c.URIs = append(c.URIs, c.URIs[0]) }))
	check("wrong scheme", "san", issue(t, func(c *x509.Certificate) { c.URIs[0].Scheme = "https" }))
	check("wrong path", "san", issue(t, func(c *x509.Certificate) { c.URIs[0].Path = "/invalid" }))
}

func TestPollingExpiryAndRecovery(t *testing.T) {
	cfg := testConfig(t)
	synctest.Test(t, func(t *testing.T) {
		first := issue(t, nil)
		first.write(t, cfg)
		changes := make(chan *Snapshot, 8)
		l, stop, err := New(cfg, slog.New(slog.DiscardHandler), nil, func(s *Snapshot) { changes <- s })
		if err != nil {
			t.Fatal(err)
		}
		defer stop()
		synctest.Wait()
		initial := <-changes
		second := issue(t, func(c *x509.Certificate) { c.NotAfter = time.Now().Add(45 * time.Second) })
		second.ca = slices.Concat(first.ca, second.ca)
		second.write(t, cfg)
		time.Sleep(30 * time.Second)
		synctest.Wait()
		if len(changes) != 1 {
			t.Fatal("expected one change after the first poll")
		}
		replacement := <-changes
		if replacement.LocalRoot() == initial.LocalRoot() || len(replacement.fingerprints) != 2 {
			t.Fatal("poll missed replacement leaf or dual roots")
		}
		time.Sleep(15 * time.Second)
		synctest.Wait()
		if len(changes) != 1 || <-changes != nil || replacement.Check() == nil {
			t.Fatal("expiration waited for the next poll")
		}
		if err := l.Reload(); err != errExpired || len(changes) != 0 {
			t.Fatalf("unchanged expired identity: %v", err)
		}
		first.write(t, cfg)
		time.Sleep(15 * time.Second)
		synctest.Wait()
		if len(changes) != 1 {
			t.Fatal("expected recovery at next poll")
		}
		if recovered := <-changes; recovered.Check() != nil || recovered.LocalRoot() != initial.LocalRoot() {
			t.Fatal("did not recover after expiration")
		}
	})
}

func TestRootExpiryBoundsIdentity(t *testing.T) {
	cfg := testConfig(t)
	synctest.Test(t, func(t *testing.T) {
		const lifetime = 20 * time.Second
		issueWithRoots(t, nil, 10*time.Second, lifetime).write(t, cfg)
		var logs bytes.Buffer
		changes := make(chan *Snapshot, 8)
		l, stop, err := New(cfg, slog.New(slog.NewJSONHandler(&logs, nil)), nil, func(s *Snapshot) {
			changes <- s
		})
		if err != nil {
			t.Fatal(err)
		}
		defer stop()
		s := l.current.Load()
		var entry struct {
			NotAfter time.Time `json:"not_after"`
		}
		if err := json.Unmarshal(logs.Bytes(), &entry); err != nil || !entry.NotAfter.Equal(time.Now().Add(lifetime)) {
			t.Fatalf("wrong chain expiry in log: %s", logs.String())
		}
		if s.LocalRoot() != s.fingerprints[1] {
			t.Fatal("local root does not match the longest-lived chain")
		}
		time.Sleep(lifetime - time.Second)
		synctest.Wait()
		if s.Check() != nil || len(changes) != 1 {
			t.Fatal("first root expired but the second chain is still valid")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if s.Check() != errExpired || len(changes) != 2 || <-changes != s || <-changes != nil {
			t.Fatal("last root expired before the leaf without revoking the identity")
		}
	})
}

func TestClockRollback(t *testing.T) {
	for _, tc := range []struct {
		name     string
		lifetime time.Duration
		rollback time.Duration
		revoke   bool
	}{
		{"timer fires early", 15 * time.Second, 5 * time.Second, false},
		{"before NotBefore", 2*pollInterval + 5*time.Second, 2 * time.Minute, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig(t)
			synctest.Test(t, func(t *testing.T) {
				var offset atomic.Int64
				cfg.Now = func() time.Time { return time.Now().Add(time.Duration(offset.Load())) }
				issueWithRoots(t, nil, tc.lifetime).write(t, cfg)
				changes := make(chan *Snapshot, 8)
				_, stop, err := New(cfg, slog.New(slog.DiscardHandler), nil, func(s *Snapshot) {
					changes <- s
				})
				if err != nil {
					t.Fatal(err)
				}
				defer stop()
				synctest.Wait()
				initial := <-changes
				offset.Store(-int64(tc.rollback))
				if tc.revoke {
					time.Sleep(pollInterval)
					synctest.Wait()
					if len(changes) != 1 || <-changes != nil || initial.Check() == nil {
						t.Fatal("rollback before NotBefore did not revoke identity")
					}
					offset.Store(0)
					time.Sleep(pollInterval)
					synctest.Wait()
					if len(changes) != 1 || (<-changes).Check() != nil {
						t.Fatal("next poll did not republish unchanged material")
					}
				} else {
					time.Sleep(tc.lifetime)
					synctest.Wait()
					if len(changes) != 0 || initial.Check() != nil {
						t.Fatal("early timer revoked a valid identity")
					}
				}
				time.Sleep(5*time.Second - time.Nanosecond)
				synctest.Wait()
				if len(changes) != 0 {
					t.Fatal("identity revoked before the adjusted expiry")
				}
				time.Sleep(time.Nanosecond)
				synctest.Wait()
				if len(changes) != 1 || <-changes != nil {
					t.Fatal("no revocation at the adjusted expiry before the next poll")
				}
			})
		})
	}
}

func TestIdentityMetrics(t *testing.T) {
	cfg := testConfig(t)
	now := time.Now().Truncate(time.Second)
	cfg.Now = func() time.Time { return now }
	reader := metric.NewManualReader()
	provider := metric.NewMeterProvider(metric.WithReader(reader))
	defer provider.Shutdown(t.Context())
	l := &Loader{cfg: cfg, logger: slog.New(slog.DiscardHandler), onChange: func(*Snapshot) {}}
	if err := l.registerMetrics(provider); err != nil {
		t.Fatal(err)
	}
	defer l.metrics.registration.Unregister()
	if err := l.Reload(); err == nil {
		t.Fatal("missing files should fail")
	}
	m := issueWithRoots(t, nil, 10*time.Minute)
	m.write(t, cfg)
	if err := l.Reload(); err != nil {
		t.Fatal(err)
	}
	defer l.expiry.Stop()
	var data metricdata.ResourceMetrics
	if err := reader.Collect(t.Context(), &data); err != nil {
		t.Fatal(err)
	}
	got := make(map[string]metricdata.Aggregation)
	for _, scope := range data.ScopeMetrics {
		for _, m := range scope.Metrics {
			got[m.Name] = m.Data
		}
	}
	roots := got["ones.tls.roots.loaded"].(metricdata.Gauge[int64]).DataPoints
	root, _ := pem.Decode(m.ca)
	want := fmt.Sprintf("%x", sha256.Sum256(root.Bytes))
	fp, _ := roots[0].Attributes.Value("root_fingerprint")
	if len(roots) != 1 || roots[0].Value != 1 || fp.AsString() != want || l.current.Load().LocalRoot() != want {
		t.Fatalf("root fingerprint = %v, want %s", roots, want)
	}
	lifetime := got["ones.tls.certificate.expires_in"].(metricdata.Gauge[float64]).DataPoints
	ca, err := x509.ParseCertificate(root.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if lifetime[0].Value != ca.NotAfter.Sub(now).Seconds() {
		t.Fatalf("unexpected remaining lifetime %v", lifetime)
	}
	counts := make(map[string]int64)
	for _, p := range got["ones.tls.reloads"].(metricdata.Sum[int64]).DataPoints {
		outcome, _ := p.Attributes.Value("outcome")
		reason, _ := p.Attributes.Value("reason")
		counts[outcome.AsString()+"/"+reason.AsString()] = p.Value
	}
	if counts["ok/"] != 1 || counts["failed/read"] != 1 {
		t.Fatalf("reload counters = %v", counts)
	}
}

func TestClockMovesForward(t *testing.T) {
	cfg := testConfig(t)
	synctest.Test(t, func(t *testing.T) {
		var offset atomic.Int64
		cfg.Now = func() time.Time { return time.Now().Add(time.Duration(offset.Load())) }
		const lifetime, jump = pollInterval + 20*time.Second, 15 * time.Second
		issueWithRoots(t, nil, lifetime).write(t, cfg)
		changes := make(chan *Snapshot, 8)
		_, stop, err := New(cfg, slog.New(slog.DiscardHandler), nil, func(s *Snapshot) { changes <- s })
		if err != nil {
			t.Fatal(err)
		}
		defer stop()
		<-changes
		offset.Store(int64(jump))
		// The next poll sees unchanged files and only shortens the timer.
		time.Sleep(lifetime - jump)
		synctest.Wait()
		if len(changes) != 1 || <-changes != nil {
			t.Fatal("open connections outlived the identity until the original timer")
		}
	})
}
