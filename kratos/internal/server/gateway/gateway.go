// Package gateway serves the two projected HTTP contracts without application dependencies.
package gateway

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"

	config "github.com/go-kratos/gateway/api/gateway/config/v1"
	"github.com/go-kratos/gateway/client"
	"github.com/go-kratos/gateway/middleware"
	"github.com/go-kratos/gateway/proxy"
	"github.com/go-kratos/kratos/v2"
	kratoshttp "github.com/go-kratos/kratos/v2/transport/http"
	"github.com/google/wire"
	"google.golang.org/protobuf/types/known/durationpb"

	"github.com/AsterLabsHQ/aster-gateway/kratos/internal/conf"
	"github.com/AsterLabsHQ/aster-gateway/kratos/internal/infra/discovery"
	"github.com/AsterLabsHQ/aster-gateway/kratos/internal/server/httpbase"
	"github.com/AsterLabsHQ/aster-gateway/kratos/internal/server/lifecycle"
	"github.com/AsterLabsHQ/aster-gateway/kratos/internal/service/httperr"
	"github.com/AsterLabsHQ/aster-gateway/kratos/pkg/telemetry"
)

var ProviderSet = wire.NewSet(discovery.New, NewTransports, NewHTTPServer, NewApp)

type policy uint8

const (
	deny policy = iota
	business
	public
	installation
)

type route struct {
	method, path string
	owner        conf.Role
	policy       policy
}

// Routes is supplied by the specific binary's generated catalog provider.
type Routes struct {
	role    conf.Role
	entries []route
}

func NewApp(cfg conf.Config, srv *kratoshttp.Server, state *lifecycle.State, transports *Transports) *kratos.App {
	opts := state.Options(httpbase.GracefulStopTimeout(cfg.HTTP.Timeout), transports.check)
	return kratos.New(append(opts, kratos.Name("ones-"+string(cfg.Role)), state.Server(srv))...)
}

func NewHTTPServer(cfg conf.Config, logger *slog.Logger, routes Routes, d discovery.Discovery, transports *Transports) (*kratoshttp.Server, func(), error) {
	if !cfg.Role.Gateway() || cfg.Role != routes.role || len(routes.entries) == 0 {
		return nil, nil, errors.New("invalid gateway role")
	}
	srv := kratoshttp.NewServer(
		kratoshttp.Address(cfg.HTTP.Addr), kratoshttp.Timeout(cfg.HTTP.Timeout),
		kratoshttp.StrictSlash(false),
		kratoshttp.NotFoundHandler(http.NotFoundHandler()),
		kratoshttp.MethodNotAllowedHandler(http.NotFoundHandler()),
		kratoshttp.Filter(httpbase.Filter(logger.With("component", cfg.Role), nil), gatewayRequestFilter),
	)
	httpbase.ConfigureTimeouts(srv, cfg.HTTP.Timeout)
	backends := make(map[conf.Role]acquire)
	var stops []func()
	// Registry shutdown may coincide with a gateway shutdown. Independent
	// subscriptions must not stack their network timeouts serially.
	cleanup := sync.OnceFunc(func() {
		var wg sync.WaitGroup
		for _, stop := range stops {
			wg.Go(stop)
		}
		wg.Wait()
	})
	factory := func(_ *client.BuildContext, endpoint *config.Endpoint) (client.Client, error) {
		pick := backends[conf.Role(endpoint.Metadata["service"])]
		if pick == nil {
			return nil, errors.New("unknown upstream")
		}
		return &upstreamClient{pick}, nil
	}
	engine, err := proxy.New(factory, policyMiddleware)
	if err != nil {
		return nil, nil, err
	}
	table := &config.Gateway{Name: string(cfg.Role)}
	// The official mux also handles /metrics and OPTIONS. Only hand off exact
	// method/template matches, respecting earlier, restricted shadow routes.
	root := srv.Route("/", httpbase.CaptureRoute)
	for _, entry := range routes.entries {
		if entry.policy == deny {
			root.Handle(entry.method, entry.path, gatewayNotFound)
			continue
		}
		if backends[entry.owner] == nil {
			pick, stop, err := upstream(cfg, d, entry.owner, transports)
			if err != nil {
				cleanup()
				return nil, nil, err
			}
			backends[entry.owner] = pick
			stops = append(stops, stop)
		}
		name, ok := map[policy]string{business: "business", public: "public", installation: "installation"}[entry.policy]
		if !ok {
			cleanup()
			return nil, nil, errors.New("unrecognized credential policy")
		}
		table.Endpoints = append(table.Endpoints, &config.Endpoint{
			Protocol: config.Protocol_HTTP, Method: entry.method, Path: entry.path,
			Metadata: map[string]string{"service": string(entry.owner)}, Stream: true, Timeout: durationpb.New(cfg.HTTP.Timeout),
			Middlewares: []*config.Middleware{{Name: name, Required: true}},
		})
		root.Handle(entry.method, entry.path, gatewayHandler(cfg, engine, entry))
	}
	if err := engine.Update(&client.BuildContext{}, table); err != nil {
		cleanup()
		return nil, nil, err
	}
	return srv, cleanup, nil
}

type backend struct {
	origin        *url.URL
	reads, writes *http.Transport
}

type acquire func() (*backend, func(), bool)

func newBackend(origin *url.URL) (*backend, func(), error) {
	t := transportPair(origin, nil)
	return t, t.closeIdle, nil
}

func (t *backend) closeIdle() {
	t.reads.CloseIdleConnections()
	t.writes.CloseIdleConnections()
}

func transportPair(origin *url.URL, generation *generation) *backend {
	t := &backend{origin: origin, reads: httpbase.NewUpstreamTransport(), writes: httpbase.NewUpstreamTransport()}
	if generation != nil {
		generation.configure(t.reads)
		generation.configure(t.writes)
	}
	// net/http can replay even a POST carrying Idempotency-Key on a reused
	// connection. Start mutations on fresh connections and disable HTTP/2 retries.
	t.writes.DisableKeepAlives = true
	t.writes.Protocols = new(http.Protocols)
	t.writes.Protocols.SetHTTP1(true)
	// Transport.Clone itself initializes the default h2 settings. Restrict
	// ALPN too, so an HTTP/1-only writer never negotiates h2.
	if t.writes.TLSClientConfig == nil {
		t.writes.TLSClientConfig = &tls.Config{}
	}
	t.writes.TLSClientConfig.NextProtos = []string{"http/1.1"}
	return t
}

func upstream(cfg conf.Config, d discovery.Discovery, role conf.Role, transports *Transports) (acquire, func(), error) {
	if cfg.Discovery.Mode == conf.DiscoveryDynamic {
		pool, stop, err := discovery.Watch(d.HTTP, role.ServiceName(), "http", newBackend)
		if err != nil {
			return nil, nil, err
		}
		return pool.Acquire, stop, nil
	}
	origin := cfg.Upstreams[role]
	if origin == nil {
		return nil, nil, errors.New("missing gateway upstream for " + string(role))
	}
	if cfg.Discovery.Mode == conf.DiscoveryK8s {
		if transports == nil || origin.Scheme != "https" {
			return nil, nil, errors.New("missing HTTPS transport for " + string(role))
		}
		return func() (*backend, func(), bool) { return transports.acquire(role) }, func() {}, nil
	}
	t, stop, _ := newBackend(origin)
	return func() (*backend, func(), bool) { return t, func() {}, true }, stop, nil
}

func writeError(ctx kratoshttp.Context, status int, code, message string) error {
	if state := httpbase.Current(ctx); state != nil {
		state.ErrorCode = code
	}
	return ctx.JSON(status, httperr.ResponseBody{Code: code, Message: message, RequestID: ctx.Response().Header().Get("X-Request-ID")})
}

func gatewayNotFound(ctx kratoshttp.Context) error {
	http.NotFound(ctx.Response(), ctx.Request())
	return nil
}

// Reject ambiguous targets before mux can redirect a credential-bearing request.
func gatewayRequestFilter(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != path.Clean(r.URL.Path) || strings.Contains(r.URL.Path, "\\") ||
			strings.Contains(strings.ToLower(r.URL.EscapedPath()), "%2f") {
			http.NotFound(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

type requestKey struct{}
type incoming struct {
	request  *http.Request
	response http.Header
	route    route
	broken   bool // the upstream body failed after its headers were sent
}

// The proxy logs a failed body copy and returns normally. Without a
// Content-Length, the client would then see a truncated 200 as complete.
type upstreamBody struct {
	io.ReadCloser
	in *incoming
}

func (b upstreamBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil && err != io.EOF {
		b.in.broken = true
	}
	return n, err
}

// Keep an immutable view of the original headers. The upstream proxy appends
// XFF and strips hop-by-hop fields before invoking middleware.
func gatewayHandler(cfg conf.Config, engine *proxy.Proxy, entry route) kratoshttp.HandlerFunc {
	trusted := cfg.HTTP.TrustedAuthProxyCIDRs
	return func(ctx kratoshttp.Context) error {
		req := ctx.Request()
		fromProxy := httpbase.TrustedPeer(req, trusted)
		if fromProxy && !conf.MatchesForwardedHost(req.Host, req.Header.Values("X-Forwarded-Host")) {
			return gatewayNotFound(ctx)
		}
		for _, line := range req.Header.Values("Connection") {
			for field := range strings.SplitSeq(line, ",") {
				switch http.CanonicalHeaderKey(strings.TrimSpace(field)) {
				case "Authorization", "Cookie", "Origin", "X-Csrf-Token", "Idempotency-Key":
					ctx.Response().Header().Set("Cache-Control", "no-store")
					return writeError(ctx, http.StatusBadRequest, "invalid_request", "invalid connection header")
				}
			}
		}
		original := req.Clone(req.Context())
		if !fromProxy {
			original.Header.Del("X-Forwarded-For")
			original.Header.Del("X-Forwarded-Proto")
		} else if !slices.Equal(original.Header.Values("X-Forwarded-Proto"), []string{"https"}) {
			original.Header.Set("X-Forwarded-Proto", "http")
		}
		data := &incoming{request: original, response: ctx.Response().Header(), route: entry}
		engine.ServeHTTP(ctx.Response(), req.Clone(context.WithValue(req.Context(), requestKey{}, data)))
		if data.broken {
			panic(http.ErrAbortHandler)
		}
		return nil
	}
}

func failure(r *http.Request, status int, code, message string) *http.Response {
	state := httpbase.Current(r.Context())
	state.ErrorCode = code
	body, _ := json.Marshal(httperr.ResponseBody{Code: code, Message: message, RequestID: state.RequestID})
	body = append(body, '\n')
	headers := make(http.Header)
	headers.Set("Content-Type", "application/json")
	headers.Set("Content-Length", strconv.Itoa(len(body)))
	headers.Set("Cache-Control", "no-store")
	if status == 401 {
		headers.Set("WWW-Authenticate", "Bearer")
	}
	return &http.Response{StatusCode: status, Header: headers, Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body)), Request: r}
}

func policyMiddleware(m *config.Middleware) (middleware.MiddlewareV2, error) {
	mode, ok := map[string]policy{"business": business, "public": public, "installation": installation}[m.Name]
	if !ok {
		return nil, errors.New("unknown credential policy")
	}
	return middleware.Middleware(func(next http.RoundTripper) http.RoundTripper {
		return middleware.RoundTripperFunc(func(r *http.Request) (*http.Response, error) {
			data := r.Context().Value(requestKey{}).(*incoming)
			opts, _ := middleware.FromRequestContext(r.Context())
			ep := opts.Endpoint
			if ep.Method != data.route.method || ep.Path != data.route.path || ep.Metadata["service"] != string(data.route.owner) || mode != data.route.policy {
				return failure(r, 404, "not_found", "not found"), nil
			}
			values := data.request.Header.Values("Authorization")
			app := false
			if len(values) == 1 {
				scheme, token, _ := strings.Cut(values[0], " ")
				app = strings.EqualFold(scheme, "Bearer") && strings.HasPrefix(token, applicationTokenPrefix)
			}
			if mode == installation && !app || mode == business && (app || len(values) > 1) {
				return failure(r, 401, "unauthenticated", "a valid credential for this gateway is required"), nil
			}
			if mode != business {
				r.Header.Del("Cookie")
			}
			r.Header.Del("X-Real-IP")
			forwarded := httputil.ProxyRequest{In: data.request, Out: r}
			r.Header["X-Forwarded-For"] = data.request.Header.Values("X-Forwarded-For")
			forwarded.SetXForwarded()
			if proto := data.request.Header.Get("X-Forwarded-Proto"); proto != "" {
				r.Header.Set("X-Forwarded-Proto", proto)
			}
			httpbase.SetUpstreamContext(r.Context(), r.Header)
			resp, err := next.RoundTrip(r)
			if err != nil {
				httpbase.Current(r.Context()).ErrorAttrs = telemetry.ErrorLogAttrs(err)
				if errors.Is(err, context.DeadlineExceeded) || errors.Is(r.Context().Err(), context.DeadlineExceeded) {
					return failure(r, 504, "timeout", "the request timed out"), nil
				}
				if errors.Is(r.Context().Err(), context.Canceled) {
					return failure(r, 503, "cancelled", "the request was cancelled"), nil
				}
				return failure(r, 502, "upstream_unavailable", "the upstream service is unavailable"), nil
			}
			for _, name := range []string{"X-Request-ID", "X-Trace-ID"} {
				if resp.Header.Get(name) != "" {
					data.response.Del(name)
				}
			}
			return resp, nil
		})
	}), nil
}

// Pools are shared per backend, owned by the Wire cleanup for the server.
// A stream keeps its selected origin alive through the final body copy.
type upstreamClient struct{ pick acquire }

func (*upstreamClient) Close() error { return nil }
func (c *upstreamClient) RoundTrip(r *http.Request) (*http.Response, error) {
	target, release, ok := c.pick()
	if !ok {
		return nil, errors.New("no healthy upstream")
	}
	opts, _ := middleware.FromRequestContext(r.Context())
	stream, _ := middleware.GetMetaStreamContext(opts)
	stream.OnFinish = append(stream.OnFinish, func(*http.Request, *http.Response) { release() })
	in := r.Context().Value(requestKey{}).(*incoming)
	original := in.request
	r.URL.Scheme, r.URL.Host = target.origin.Scheme, target.origin.Host
	r.URL.RawQuery = original.URL.RawQuery
	r.Host = original.Host
	r.RequestURI = ""
	transport := target.writes
	if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
		transport = target.reads
	}
	resp, err := transport.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	resp.Body = upstreamBody{resp.Body, in}
	return resp, nil
}
