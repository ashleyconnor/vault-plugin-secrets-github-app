package backend

import (
	"bytes"
	"context"
	"net/http"
	"strings"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"

	"github.com/ashleyconnor/vault-plugin-secrets-github-app/internal/telemetry"
)

func (b *backend) pathMetrics() *framework.Path {
	return &framework.Path{
		Pattern: "metrics",
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ReadOperation: &framework.PathOperation{Callback: b.metricsRead},
		},
		HelpSynopsis: "This mount's metrics in the Prometheus text (OpenMetrics) format.",
		HelpDescription: `Returns the plugin's metrics for this mount as Prometheus text, for any
OpenMetrics scraper (Prometheus, the OpenTelemetry Collector's prometheus
receiver, Datadog, Grafana Alloy). It needs a Vault token with read on
<mount>/metrics, like sys/metrics does. Each Vault node runs its own plugin
process, so scrape every node. Set the standard OTEL_EXPORTER_OTLP_* variables
when registering the plugin to push the same metrics over OTLP as well.`,
	}
}

func (b *backend) metricsRead(_ context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	var buf bytes.Buffer
	if err := b.metrics.WriteText(&buf, strings.Trim(req.MountPoint, "/")); err != nil {
		return nil, err
	}
	return &logical.Response{Data: map[string]interface{}{
		logical.HTTPContentType: telemetry.ContentType,
		logical.HTTPRawBody:     buf.Bytes(),
		logical.HTTPStatusCode:  http.StatusOK,
	}}, nil
}
