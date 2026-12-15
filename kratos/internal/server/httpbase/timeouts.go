package httpbase

import (
	"time"

	kratoshttp "github.com/go-kratos/kratos/v2/transport/http"
)

const (
	defaultHTTPReadHeaderTimeout = 10 * time.Second
	defaultHTTPIdleTimeout       = 60 * time.Second
	minHTTPReadTimeout           = 15 * time.Second
	minGracefulStopTimeout       = 15 * time.Second
	maxGracefulStopTimeout       = 20 * time.Second
)

func ConfigureTimeouts(server *kratoshttp.Server, requestTimeout time.Duration) {
	if server == nil || server.Server == nil {
		return
	}
	readTimeout := requestTimeout + 5*time.Second
	if readTimeout < minHTTPReadTimeout {
		readTimeout = minHTTPReadTimeout
	}
	server.ReadHeaderTimeout = defaultHTTPReadHeaderTimeout
	server.ReadTimeout = readTimeout
	server.IdleTimeout = defaultHTTPIdleTimeout
}

// GracefulStopTimeout bounds the time available to finish in-flight requests.
func GracefulStopTimeout(requestTimeout time.Duration) time.Duration {
	timeout := requestTimeout + 5*time.Second
	if timeout < minGracefulStopTimeout {
		timeout = minGracefulStopTimeout
	}
	if timeout > maxGracefulStopTimeout {
		timeout = maxGracefulStopTimeout
	}
	return timeout
}
