package httpbase

import (
	"context"
	"net/http"
	"net/netip"

	"go.opentelemetry.io/otel/propagation"
)

// Internal origins never use HTTP_PROXY. Keep payloads and content encoding
// intact, including partial downloads and streamed responses.
func NewUpstreamTransport() *http.Transport {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DisableCompression = true
	return transport
}

func SetUpstreamContext(ctx context.Context, headers http.Header) {
	if state := Current(ctx); state != nil {
		headers.Set("X-Request-ID", state.RequestID)
	}
	propagation.TraceContext{}.Inject(ctx, propagation.HeaderCarrier(headers))
}

func TrustedPeer(req *http.Request, prefixes []netip.Prefix) bool {
	peer, err := netip.ParseAddrPort(req.RemoteAddr)
	if err != nil {
		return false
	}
	for _, prefix := range prefixes {
		if prefix.Contains(peer.Addr().Unmap()) {
			return true
		}
	}
	return false
}
