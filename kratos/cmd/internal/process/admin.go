package process

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/AsterLabsHQ/aster-gateway/kratos/internal/server/lifecycle"
)

func adminAddress() (string, error) {
	raw := strings.TrimSpace(os.Getenv("ONES_ADMIN_ADDR"))
	if raw == "" {
		return "127.0.0.1:18080", nil
	}
	addr, err := netip.ParseAddrPort(raw)
	if err != nil || !addr.Addr().IsLoopback() || addr.Port() == 0 || addr.Addr().Zone() != "" {
		return "", errors.New("ONES_ADMIN_ADDR requires a loopback IP and port")
	}
	return addr.String(), nil
}

func drainWait() (time.Duration, error) {
	raw := strings.TrimSpace(os.Getenv("ONES_DRAIN_WAIT"))
	if raw == "" {
		return 10 * time.Second, nil
	}
	wait, err := time.ParseDuration(raw)
	if err != nil || wait < 0 {
		return 0, errors.New("ONES_DRAIN_WAIT requires a non-negative duration")
	}
	return wait, nil
}

func startAdmin(listener net.Listener, state *lifecycle.State) func(context.Context) error {
	mux := http.NewServeMux()
	probe := func(check func() bool) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			if !check() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusOK)
		}
	}
	mux.HandleFunc("GET /healthz/live", probe(func() bool { return true }))
	mux.HandleFunc("GET /healthz/startup", probe(state.Started))
	mux.HandleFunc("GET /healthz/ready", probe(state.Ready))
	closing := make(chan struct{})
	mux.HandleFunc("POST /drain", func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-state.Drain():
			w.WriteHeader(http.StatusOK)
		case <-closing:
			w.WriteHeader(http.StatusServiceUnavailable)
		case <-r.Context().Done():
		}
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 3 * time.Second, IdleTimeout: 5 * time.Second}
	done := make(chan error, 1)
	go func() {
		err := srv.Serve(listener)
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		done <- err
	}()
	return func(ctx context.Context) error {
		close(closing)
		err := srv.Shutdown(ctx)
		if err != nil {
			err = errors.Join(err, srv.Close())
		}
		// If initialization failed before Serve began, wait for Serve to
		// observe shutdown and close the listener before returning.
		return errors.Join(err, <-done)
	}
}

func adminCommand(ctx context.Context, address string, args []string) error {
	method, path, timeout := http.MethodGet, "", 3*time.Second
	switch {
	case len(args) == 2 && args[0] == "probe" && (args[1] == "startup" || args[1] == "live" || args[1] == "ready"):
		path = "/healthz/" + args[1]
	case len(args) == 1 && args[0] == "drain":
		wait, err := drainWait()
		if err != nil {
			return err
		}
		timeout += wait
		method, path = http.MethodPost, "/drain"
	default:
		return errors.New("expected serve, probe startup|live|ready or drain")
	}
	// Neither proxy settings nor redirects may take probes off loopback.
	client := http.Client{
		Timeout: timeout, Transport: &http.Transport{},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://"+address+path, nil)
	if err != nil {
		return err
	}
	req.Close = true
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New("management request failed")
	}
	return nil
}
