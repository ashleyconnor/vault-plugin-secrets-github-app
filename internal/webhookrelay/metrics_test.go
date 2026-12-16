package webhookrelay

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/ashleyconnor/vault-plugin-secrets-github-app/internal/telemetry"
)

func TestRelayMetrics(t *testing.T) {
	p, err := telemetry.Setup(context.Background(), telemetry.Config{ServiceName: "test"})
	if err != nil {
		t.Fatal(err)
	}
	rev := &fakeRevoker{fails: 1}
	h := &Handler{Secret: []byte("s"), Revoker: rev, Mount: "relay-metrics", RetryBackoff: []time.Duration{1}, after: noWait}
	body := []byte(`{"action":"completed","workflow_run":{"id":9,"run_attempt":1}}`)
	deliver(h, "wrong", "workflow_run", body)
	deliver(h, "s", "push", []byte(`{}`))
	deliverID(h, "s", "workflow_run", "m-1", body)
	h.Wait()

	var buf bytes.Buffer
	if err := p.WriteText(&buf, "relay-metrics"); err != nil {
		t.Fatal(err)
	}
	text := buf.String()
	for _, want := range []string{
		`github_app_relay_deliveries_total{event="workflow_run",mount="relay-metrics",result="bad_signature"} 1`,
		`github_app_relay_deliveries_total{event="other",mount="relay-metrics",result="ignored"} 1`,
		`github_app_relay_deliveries_total{event="workflow_run",mount="relay-metrics",result="retrying"} 1`,
		`github_app_relay_revokes_total{attempt="first",mount="relay-metrics",result="failure"} 1`,
		`github_app_relay_revokes_total{attempt="retry",mount="relay-metrics",result="success"} 1`,
		`github_app_relay_retry_queue{mount="relay-metrics"} 0`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
}
