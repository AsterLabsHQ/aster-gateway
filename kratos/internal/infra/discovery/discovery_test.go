package discovery

import (
	"net/url"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/go-kratos/kratos/v2/registry"
	"github.com/nacos-group/nacos-sdk-go/v2/clients/naming_client"
	"github.com/nacos-group/nacos-sdk-go/v2/model"
	"github.com/nacos-group/nacos-sdk-go/v2/vo"

	"github.com/AsterLabsHQ/aster-gateway/kratos/internal/conf"
)

type fakeNaming struct {
	naming_client.INamingClient
	sub     *vo.SubscribeParam
	hosts   []model.Instance
	get     vo.GetServiceParam
	unsub   int
	offline bool
}

func (f *fakeNaming) ServerHealthy() bool                  { return !f.offline }
func (f *fakeNaming) Subscribe(v *vo.SubscribeParam) error { f.sub = v; return nil }
func (f *fakeNaming) Unsubscribe(v *vo.SubscribeParam) error {
	if v == f.sub {
		f.unsub++
	}
	return nil
}
func (f *fakeNaming) GetService(v vo.GetServiceParam) (model.Service, error) {
	f.get = v
	return model.Service{Hosts: f.hosts}, nil
}

func TestWatcherFiltersAndPublishesZero(t *testing.T) {
	f := &fakeNaming{}
	p := &provider{client: f, group: "G", cluster: "C"}
	l := lookup{p, "http"}
	w, err := l.Watch(t.Context(), "aster.project")
	if err != nil {
		t.Fatal(err)
	}
	if f.sub.ServiceName != "aster.project.http" || f.sub.GroupName != "G" || f.sub.Clusters[0] != "C" {
		t.Fatal("incorrect subscription")
	}
	valid := model.Instance{Ip: "10.0.0.2", Port: 8102, Healthy: true, Enable: true, Weight: 1, ClusterName: "C", Metadata: map[string]string{"kind": "http", "id": "1"}}
	f.hosts = []model.Instance{valid, valid, valid, valid, valid, valid, valid, valid}
	f.hosts[0].Healthy = false
	f.hosts[1].Enable = false
	f.hosts[2].Weight = 0
	f.hosts[3].Metadata = map[string]string{"kind": "grpcs", "id": "2"}
	f.hosts[4].ClusterName = "other"
	f.hosts[5].Ip = "0.0.0.0"
	f.hosts[6].Port = 65536
	check := func(n int) {
		t.Helper()
		items, err := w.Next()
		if err != nil || len(items) != n || f.get.ServiceName != f.sub.ServiceName || f.get.GroupName != "G" || f.get.Clusters[0] != "C" {
			t.Fatalf("instances: %v, %v", items, err)
		}
		if n == 1 && (items[0].Name != "aster.project" || items[0].Endpoints[0] != "http://10.0.0.2:8102") {
			t.Fatalf("bad instance: %+v", items[0])
		}
	}
	check(1)
	f.hosts = f.hosts[:7]
	f.sub.SubscribeCallback(f.hosts, nil)
	check(0)
	f.hosts = nil
	f.sub.SubscribeCallback(nil, nil)
	check(0)
	f.hosts = []model.Instance{valid}
	f.sub.SubscribeCallback(f.hosts, nil)
	check(1)
	f.offline = true
	f.sub.SubscribeCallback(f.hosts, nil)
	check(0)
	f.offline = false
	f.sub.SubscribeCallback(f.hosts, nil)
	check(1)
	_ = w.Stop()
	_ = w.Stop()
	if _, err := w.Next(); err == nil || f.unsub != 1 {
		t.Fatal("watcher did not stop once")
	}
}

func TestPoolRetiresAfterLastRelease(t *testing.T) {
	var opened, closed atomic.Int64
	p := &Pool[string]{open: func(u *url.URL) (string, func(), error) { opened.Add(1); return u.Host, func() { closed.Add(1) }, nil }}
	const name = "aster.project"
	a := &registry.ServiceInstance{Name: name, Endpoints: []string{"http://127.0.0.1:1", "grpcs://127.0.0.1:3"}}
	b := &registry.ServiceInstance{Name: name, Endpoints: []string{"http://127.0.0.1:2"}}
	p.update([]*registry.ServiceInstance{a, b, b}, name, "http")
	x, release, _ := p.Acquire()
	y, finish, _ := p.Acquire()
	if x == y || opened.Load() != 2 {
		t.Fatal("missing round robin or duplicate connection")
	}
	finish()
	p.update([]*registry.ServiceInstance{b}, name, "http")
	if closed.Load() != 0 {
		t.Fatal("interrupted streaming client")
	}
	release()
	if closed.Load() != 1 {
		t.Fatal("retired connection leaked")
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 500 {
				if _, done, ok := p.Acquire(); ok {
					done()
				}
			}
		})
	}
	for range 50 {
		p.update(nil, name, "http")
		if _, _, ok := p.Acquire(); ok {
			t.Fatal("stale endpoint")
		}
		p.update([]*registry.ServiceInstance{a, b}, name, "http")
	}
	wg.Wait()
	p.update(nil, name, "http")
	if opened.Load() != closed.Load() {
		t.Fatal("leaked connections")
	}
}

func TestDiscoveryScopeRequired(t *testing.T) {
	t.Setenv("ONES_DISCOVERY_ADDR", "localhost:8848")
	t.Setenv("ONES_DISCOVERY_USERNAME", "user")
	t.Setenv("ONES_DISCOVERY_PASSWORD", "not-logged")
	for _, ns := range []string{"", "public", "bad/namespace"} {
		t.Setenv("ONES_DISCOVERY_NAMESPACE", ns)
		if _, _, err := New(conf.Config{Discovery: conf.DiscoveryConfig{Mode: conf.DiscoveryDynamic}}); err == nil {
			t.Fatal("unsafe scope accepted")
		}
	}
	for _, mode := range []conf.DiscoveryMode{"", conf.DiscoveryStatic, conf.DiscoveryK8s} {
		// Gateways use fixed Service URLs in k8s mode and never read EndpointSlices.
		if d, stop, err := New(conf.Config{Discovery: conf.DiscoveryConfig{Mode: mode}}); err != nil || d.HTTP != nil {
			t.Fatalf("%q mode started a registry", mode)
		} else {
			stop()
		}
	}
}

func TestK8sModeSkipsNacos(t *testing.T) {
	// A complete, valid Nacos configuration must still be ignored.
	t.Setenv("ONES_DISCOVERY_ADDR", "localhost:8848")
	t.Setenv("ONES_DISCOVERY_NAMESPACE", "aster")
	t.Setenv("ONES_DISCOVERY_USERNAME", "user")
	t.Setenv("ONES_DISCOVERY_PASSWORD", "not-logged")
	d, stop, err := New(conf.Config{Discovery: conf.DiscoveryConfig{Mode: conf.DiscoveryK8s}})
	if err != nil || d.HTTP != nil {
		t.Fatalf("k8s mode started a registry: %v", err)
	}
	stop()
}
