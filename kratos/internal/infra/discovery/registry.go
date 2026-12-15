package discovery

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-kratos/kratos/v2/registry"
	"github.com/nacos-group/nacos-sdk-go/v2/clients/nacos_client"
	"github.com/nacos-group/nacos-sdk-go/v2/clients/naming_client"
	"github.com/nacos-group/nacos-sdk-go/v2/common/constant"
	"github.com/nacos-group/nacos-sdk-go/v2/common/http_agent"
	"github.com/nacos-group/nacos-sdk-go/v2/model"
	"github.com/nacos-group/nacos-sdk-go/v2/vo"

	"github.com/AsterLabsHQ/aster-gateway/kratos/internal/conf"
)

type provider struct {
	client         naming_client.INamingClient
	group, cluster string
}

type lookup struct {
	*provider
	scheme string
}

var label = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

// New owns one naming client per process. Nothing (including disk snapshots)
// is shared between environments. Never return raw SDK errors containing credentials.
func New(cfg conf.Config) (Discovery, func(), error) {
	if cfg.Discovery.Mode != conf.DiscoveryDynamic {
		return Discovery{}, func() {}, nil
	}
	host, rawPort, err := net.SplitHostPort(os.Getenv("ONES_DISCOVERY_ADDR"))
	port, parseErr := strconv.ParseUint(rawPort, 10, 16)
	if err != nil || parseErr != nil || port == 0 || port > 65535-constant.RpcPortOffset || !validHost(host) {
		return Discovery{}, nil, errors.New("invalid discovery address")
	}
	namespace := os.Getenv("ONES_DISCOVERY_NAMESPACE")
	group, cluster := os.Getenv("ONES_DISCOVERY_GROUP"), os.Getenv("ONES_DISCOVERY_CLUSTER")
	if group == "" {
		group = "ASTER"
	}
	if cluster == "" {
		cluster = "DEFAULT"
	}
	user, password := os.Getenv("ONES_DISCOVERY_USERNAME"), os.Getenv("ONES_DISCOVERY_PASSWORD")
	if !label.MatchString(namespace) || namespace == "public" || !label.MatchString(group) || !label.MatchString(cluster) || user == "" || password == "" {
		return Discovery{}, nil, errors.New("missing or invalid discovery scope or credentials")
	}
	dir, err := os.MkdirTemp("", "aster-discovery-")
	if err != nil {
		return Discovery{}, nil, err
	}
	client, err := newNamingClient(host, port, constant.ClientConfig{
		NamespaceId: namespace, Username: user, Password: password, TimeoutMs: 2500,
		NotLoadCacheAtStart: true, UpdateCacheWhenEmpty: true, AsyncUpdateService: true,
		LogLevel: "error", LogDir: dir, CacheDir: dir,
	})
	if err != nil {
		_ = os.RemoveAll(dir)
		return Discovery{}, nil, errors.New("discovery client initialization failed")
	}
	p := &provider{client: client, group: group, cluster: cluster}
	return Discovery{HTTP: lookup{p, "http"}}, sync.OnceFunc(func() {
		client.CloseClient()
		_ = os.RemoveAll(dir)
	}), nil
}

// Construct the naming client directly. The general SDK factory imports
// configuration-center clients and plugins even for a naming-only process.
func newNamingClient(host string, port uint64, cfg constant.ClientConfig) (*naming_client.NamingClient, error) {
	c := &nacos_client.NacosClient{}
	if err := c.SetClientConfig(cfg); err != nil {
		return nil, err
	}
	server := constant.NewServerConfig(host, port, constant.WithGrpcPort(port+constant.RpcPortOffset))
	if err := c.SetServerConfig([]constant.ServerConfig{*server}); err != nil {
		return nil, err
	}
	if err := c.SetHttpAgent(&http_agent.HttpAgent{}); err != nil {
		return nil, err
	}
	return naming_client.NewNamingClient(c)
}

func validHost(host string) bool {
	for _, part := range strings.Split(host, ".") {
		if !label.MatchString(part) {
			return false
		}
	}
	return true
}

func validIP(ip netip.Addr) bool {
	return ip.Zone() == "" && (ip.IsGlobalUnicast() || ip.IsLoopback())
}

// Match the Kratos convention on both sides. The stock watcher subscribes
// verbatim and passes through disabled and unhealthy hosts from GetService.
func key(name, scheme string) string { return name + "." + scheme }

func (l lookup) GetService(ctx context.Context, name string) ([]*registry.ServiceInstance, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s, err := l.client.GetService(vo.GetServiceParam{
		ServiceName: key(name, l.scheme), GroupName: l.group, Clusters: []string{l.cluster},
	})
	if err != nil {
		return nil, errors.New("discovery read failed")
	}
	items := make([]*registry.ServiceInstance, 0, len(s.Hosts))
	for _, h := range s.Hosts {
		ip, err := netip.ParseAddr(h.Ip)
		if err != nil || !validIP(ip) || h.Port == 0 || h.Port > 65535 || !h.Healthy || !h.Enable || h.Weight <= 0 ||
			h.ClusterName != l.cluster || h.Metadata["kind"] != l.scheme || h.Metadata["id"] == "" {
			continue
		}
		items = append(items, &registry.ServiceInstance{
			ID: h.Metadata["id"], Name: name,
			Endpoints: []string{l.scheme + "://" + netip.AddrPortFrom(ip, uint16(h.Port)).String()},
		})
	}
	return items, nil
}

type watcher struct {
	lookup
	name    string
	ctx     context.Context
	cancel  context.CancelFunc
	sub     *vo.SubscribeParam
	changed chan struct{}
	stop    func() error
}

func (l lookup) Watch(ctx context.Context, name string) (registry.Watcher, error) {
	ctx, cancel := context.WithCancel(ctx)
	w := &watcher{lookup: l, name: name, ctx: ctx, cancel: cancel, changed: make(chan struct{}, 1)}
	// A notification is only a wake-up. Reading the latest SDK snapshot
	// avoids losing a rapid transition to zero or applying an old callback.
	notify := func([]model.Instance, error) {
		select {
		case w.changed <- struct{}{}:
		default:
		}
	}
	w.sub = &vo.SubscribeParam{ServiceName: key(name, l.scheme), GroupName: l.group, Clusters: []string{l.cluster}, SubscribeCallback: notify}
	w.stop = sync.OnceValue(func() error {
		cancel()
		return l.client.Unsubscribe(w.sub)
	})
	if err := l.client.Subscribe(w.sub); err != nil {
		_ = w.Stop()
		return nil, errors.New("discovery subscription failed")
	}
	notify(nil, nil)
	return w, nil
}

func (w *watcher) Stop() error { return w.stop() }

func (w *watcher) Next() ([]*registry.ServiceInstance, error) {
	// Reconcile after reconnect even if no push was delivered. A failed
	// read publishes an empty snapshot and leaves the subscription running.
	select {
	case <-w.ctx.Done():
		return nil, w.ctx.Err()
	case <-w.changed:
	case <-time.After(3 * time.Second):
	}
	if !w.client.ServerHealthy() {
		return nil, w.ctx.Err()
	}
	items, err := w.GetService(w.ctx, w.name)
	if err != nil {
		return nil, w.ctx.Err()
	}
	return items, nil
}
