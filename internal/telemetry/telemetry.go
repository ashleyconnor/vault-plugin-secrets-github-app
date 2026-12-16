// Package telemetry records the plugin's and the relay's metrics with the
// OpenTelemetry metrics API.
//
// An external Vault plugin runs in its own process, so it cannot report
// through Vault's telemetry stanza or sys/metrics. Instead the plugin keeps its
// own OpenTelemetry MeterProvider, which always feeds an in-process
// OpenMetrics (Prometheus text) exposition that the backend serves at
// <mount>/metrics, and also pushes OTLP when the standard OTEL_EXPORTER_OTLP_*
// environment variables are set.
//
// Instruments are created from the global MeterProvider, so they record
// nothing until Setup installs a real one; tests install their own.
package telemetry

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/common/expfmt"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	otelprom "go.opentelemetry.io/otel/exporters/prometheus"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"

	"github.com/ashleyconnor/vault-plugin-secrets-github-app/internal/version"
)

// ScopeName is the instrumentation scope of every instrument here.
const ScopeName = "github.com/ashleyconnor/vault-plugin-secrets-github-app"

// Attribute keys. Every series carries mount, so a scrape of one mount's
// metrics path can return only that mount's series.
const (
	AttrMount          = "mount"
	AttrRole           = "role"
	AttrReason         = "reason"
	AttrResult         = "result"
	AttrTrigger        = "trigger"
	AttrEndpoint       = "endpoint"
	AttrBucket         = "bucket"
	AttrInstallationID = "installation_id"
	AttrResource       = "resource"
	AttrEvent          = "event"
	AttrAttempt        = "attempt"
)

// Config is how a process sets telemetry up.
type Config struct {
	// ServiceName is the default service.name; OTEL_SERVICE_NAME overrides it.
	ServiceName string
	// Getenv reads the environment; nil means os.Getenv.
	Getenv func(string) string
}

// Provider is a process's telemetry: an OpenMetrics registry that can be
// written out, and the MeterProvider behind it.
type Provider struct {
	registry *prometheus.Registry
	mp       *sdkmetric.MeterProvider
	// Pushing reports whether OTLP export is on.
	Pushing bool
}

var (
	setupOnce sync.Once
	global    *Provider
	errSetup  error
)

// Setup builds the process's Provider once and installs it as the global
// MeterProvider. Later calls return the same Provider. With ServeMultiplex
// one plugin process serves every mount of the plugin, so the Provider is
// shared by all of them.
func Setup(ctx context.Context, cfg Config) (*Provider, error) {
	setupOnce.Do(func() {
		global, errSetup = New(ctx, cfg)
		if errSetup == nil {
			otel.SetMeterProvider(global.mp)
		}
	})
	return global, errSetup
}

// New builds a Provider without installing it globally.
func New(ctx context.Context, cfg Config) (*Provider, error) {
	getenv := cfg.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	reg := prometheus.NewRegistry()
	exp, err := otelprom.New(otelprom.WithRegisterer(reg), otelprom.WithoutScopeInfo())
	if err != nil {
		return nil, fmt.Errorf("prometheus exporter: %w", err)
	}
	opts := []sdkmetric.Option{sdkmetric.WithReader(exp), sdkmetric.WithResource(buildResource(ctx, cfg.ServiceName))}
	p := &Provider{registry: reg}
	if reader, err := otlpReader(ctx, getenv); err != nil {
		return nil, err
	} else if reader != nil {
		opts = append(opts, sdkmetric.WithReader(reader))
		p.Pushing = true
	}
	p.mp = sdkmetric.NewMeterProvider(opts...)
	return p, nil
}

func buildResource(ctx context.Context, serviceName string) *resource.Resource {
	attrs := []attribute.KeyValue{attribute.String("service.name", serviceName)}
	if version.Version != "" {
		attrs = append(attrs, attribute.String("service.version", version.Version))
	}
	// WithFromEnv applies OTEL_RESOURCE_ATTRIBUTES and OTEL_SERVICE_NAME on
	// top of the defaults.
	r, err := resource.New(ctx, resource.WithAttributes(attrs...), resource.WithFromEnv())
	if err != nil {
		return resource.NewSchemaless(attrs...)
	}
	return r
}

// otlpReader returns a periodic OTLP reader when the environment asks for
// one: an OTLP endpoint is set and OTEL_METRICS_EXPORTER is not "none". The
// exporters read the rest of the standard OTEL_EXPORTER_OTLP_* variables
// (headers, TLS, timeout) themselves. Nothing is pushed by default, so a
// plugin with no OTel settings never makes a network call of its own.
func otlpReader(ctx context.Context, getenv func(string) string) (sdkmetric.Reader, error) {
	if exp := strings.TrimSpace(getenv("OTEL_METRICS_EXPORTER")); exp == "none" {
		return nil, nil
	} else if exp != "" && exp != "otlp" {
		return nil, fmt.Errorf("OTEL_METRICS_EXPORTER=%q is not supported (use otlp or none)", exp)
	}
	if getenv("OTEL_EXPORTER_OTLP_ENDPOINT") == "" && getenv("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT") == "" {
		return nil, nil
	}
	proto := getenv("OTEL_EXPORTER_OTLP_METRICS_PROTOCOL")
	if proto == "" {
		proto = getenv("OTEL_EXPORTER_OTLP_PROTOCOL")
	}
	var exp sdkmetric.Exporter
	var err error
	switch proto {
	case "", "http/protobuf":
		exp, err = otlpmetrichttp.New(ctx)
	case "grpc":
		exp, err = otlpmetricgrpc.New(ctx)
	default:
		return nil, fmt.Errorf("OTLP protocol %q is not supported (use http/protobuf or grpc)", proto)
	}
	if err != nil {
		return nil, fmt.Errorf("OTLP exporter: %w", err)
	}
	// The reader honours OTEL_METRIC_EXPORT_INTERVAL and _TIMEOUT.
	return sdkmetric.NewPeriodicReader(exp), nil
}

// ForceFlush pushes any pending OTLP export. Short-lived processes (Lambda)
// call it before they freeze.
func (p *Provider) ForceFlush(ctx context.Context) error {
	if p == nil {
		return nil
	}
	return p.mp.ForceFlush(ctx)
}

// Shutdown flushes and stops the Provider.
func (p *Provider) Shutdown(ctx context.Context) error {
	if p == nil {
		return nil
	}
	return p.mp.Shutdown(ctx)
}

// ContentType is the media type WriteText produces.
var ContentType = string(expfmt.NewFormat(expfmt.TypeTextPlain))

// WriteText writes the metrics in the Prometheus text exposition format. With
// mount set, series labelled with another mount are left out; series with no
// mount label (target_info) are kept.
func (p *Provider) WriteText(w io.Writer, mount string) error {
	if p == nil {
		return errors.New("telemetry is not set up")
	}
	families, err := p.registry.Gather()
	if err != nil {
		return err
	}
	enc := expfmt.NewEncoder(w, expfmt.NewFormat(expfmt.TypeTextPlain))
	for _, mf := range families {
		if mount != "" {
			kept := mf.Metric[:0]
			for _, m := range mf.Metric {
				if v, ok := labelValue(m.GetLabel(), AttrMount); !ok || v == mount {
					kept = append(kept, m)
				}
			}
			if len(kept) == 0 {
				continue
			}
			mf.Metric = kept
		}
		if err := enc.Encode(mf); err != nil {
			return err
		}
	}
	return nil
}

// ServeHTTP serves every series in the text format, for processes (the
// relay) that expose their own /metrics.
func (p *Provider) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	var buf bytes.Buffer
	if err := p.WriteText(&buf, ""); err != nil {
		http.Error(w, "could not gather metrics", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", ContentType)
	_, _ = w.Write(buf.Bytes())
}

func labelValue[L interface {
	GetName() string
	GetValue() string
}](labels []L, name string) (string, bool) {
	for _, l := range labels {
		if l.GetName() == name {
			return l.GetValue(), true
		}
	}
	return "", false
}
