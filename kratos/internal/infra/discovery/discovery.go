// Package discovery adapts the process registry to Kratos. Clients select a
// logical service and transport, never a provider-specific registration key.
package discovery

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/go-kratos/kratos/v2/registry"
)

// Discovery is empty in static and k8s modes.
type Discovery struct {
	HTTP registry.Discovery
}

// Pool owns a single subscription and one reusable client per endpoint.
// Removing an endpoint immediately stops new calls. Its last caller closes it.
type Pool[T any] struct {
	mu   sync.Mutex
	next int
	live []*target[T]
	open func(*url.URL) (T, func(), error)
}

type target[T any] struct {
	addr    string
	client  T
	close   func()
	busy    int
	retired bool
}

// Watch never performs control-plane I/O on the request path. An empty update
// replaces the whole snapshot, including on a temporary disconnect.
func Watch[T any](d registry.Discovery, name, scheme string, open func(*url.URL) (T, func(), error)) (*Pool[T], func(), error) {
	if d == nil {
		return nil, nil, errors.New("missing discovery provider")
	}
	ctx, cancel := context.WithCancel(context.Background())
	w, err := d.Watch(ctx, name)
	if err != nil {
		cancel()
		return nil, nil, err
	}
	p := &Pool[T]{open: open}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer p.update(nil, name, scheme)
		for {
			items, err := w.Next()
			if err != nil || ctx.Err() != nil {
				return
			}
			p.update(items, name, scheme)
		}
	}()
	return p, sync.OnceFunc(func() {
		cancel()
		_ = w.Stop()
		<-done
	}), nil
}

func (p *Pool[T]) update(instances []*registry.ServiceInstance, name, scheme string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	old := make(map[string]*target[T], len(p.live))
	for _, t := range p.live {
		old[t.addr] = t
	}
	p.live = nil
	seen := make(map[string]bool)
	for _, instance := range instances {
		if instance == nil || instance.Name != name {
			continue
		}
		for _, endpoint := range instance.Endpoints {
			u, err := url.Parse(endpoint)
			if err != nil || u.Scheme != scheme || u.Hostname() == "" || u.Port() == "" ||
				u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || seen[u.Host] {
				continue
			}
			t := old[u.Host]
			if t == nil {
				client, closeClient, err := p.open(u)
				if err != nil {
					continue
				}
				t = &target[T]{addr: u.Host, client: client, close: closeClient}
			}
			delete(old, u.Host)
			seen[u.Host] = true
			p.live = append(p.live, t)
		}
	}
	slices.SortFunc(p.live, func(a, b *target[T]) int { return strings.Compare(a.addr, b.addr) })
	for _, t := range old {
		t.retired = true
		if t.busy == 0 {
			t.close()
		}
	}
}

// Acquire selects once. The caller must release after the entire response,
// including any streaming body. Never retry a failed request on another target.
func (p *Pool[T]) Acquire() (T, func(), bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.live) == 0 {
		var empty T
		return empty, nil, false
	}
	t := p.live[p.next%len(p.live)]
	p.next = (p.next + 1) % len(p.live)
	t.busy++
	return t.client, func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		t.busy--
		if t.retired && t.busy == 0 {
			t.close()
		}
	}, true
}
