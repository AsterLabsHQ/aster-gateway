package tlsidentity

import (
	"context"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/AsterLabsHQ/aster-gateway/kratos/pkg/telemetry"
)

type instruments struct {
	reloads      metric.Int64Counter
	registration metric.Registration
}

func (l *Loader) registerMetrics(provider metric.MeterProvider) error {
	meter := provider.Meter("github.com/AsterLabsHQ/aster-gateway/kratos/pkg/tlsidentity")
	var err error
	l.metrics.reloads, err = meter.Int64Counter("ones.tls.reloads")
	if err != nil {
		return err
	}
	expiry, err := meter.Float64ObservableGauge("ones.tls.certificate.expires_in", metric.WithUnit("s"))
	if err != nil {
		return err
	}
	roots, err := meter.Int64ObservableGauge("ones.tls.roots.loaded")
	if err != nil {
		return err
	}
	l.metrics.registration, err = meter.RegisterCallback(func(_ context.Context, o metric.Observer) error {
		if s := l.current.Load(); s != nil {
			o.ObserveFloat64(expiry, s.pair.Leaf.NotAfter.Sub(l.cfg.Now()).Seconds())
			for _, fp := range s.fingerprints {
				o.ObserveInt64(roots, 1, metric.WithAttributes(attribute.String("root_fingerprint", fp)))
			}
		}
		return nil
	}, expiry, roots)
	return err
}

func (m instruments) reload(outcome, reason string) {
	m.reloads.Add(context.Background(), 1, metric.WithAttributes(
		attribute.String(telemetry.AttrOutcome, outcome), attribute.String(telemetry.AttrReason, reason)))
}
