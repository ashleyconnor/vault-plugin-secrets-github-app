package backend

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/vault/sdk/logical"

	"github.com/ashleyconnor/vault-plugin-secrets-github-app/internal/telemetry"
)

// metricsText reads mount's metrics path.
func metricsText(t *testing.T, b *backend, s logical.Storage, mount string) string {
	t.Helper()
	resp, err := b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.ReadOperation, Path: "metrics", Storage: s, MountPoint: mount + "/"})
	if err != nil || resp == nil || resp.IsError() {
		t.Fatalf("metrics read failed: resp=%v err=%v", resp, err)
	}
	if ct := resp.Data[logical.HTTPContentType]; ct != telemetry.ContentType {
		t.Fatalf("content type = %v", ct)
	}
	return string(resp.Data[logical.HTTPRawBody].([]byte))
}

func callAt(b *backend, s logical.Storage, mount string, op logical.Operation, path string) (*logical.Response, error) {
	return b.HandleRequest(context.Background(), &logical.Request{Operation: op, Path: path, Storage: s, MountPoint: mount + "/"})
}

func TestMetricsPath(t *testing.T) {
	p, err := telemetry.Setup(context.Background(), telemetry.Config{ServiceName: "test"})
	if err != nil {
		t.Fatal(err)
	}
	b, s, _ := setup(t)
	b.metrics = p
	configure(t, b, s)
	must(t, b, s, logical.CreateOperation, "roles/metrics-ci", map[string]interface{}{
		"installation_id": 7, "repository_ids": "11", "permissions": "contents=read"})

	if resp, err := callAt(b, s, "metrics-a", logical.ReadOperation, "token/metrics-ci"); err != nil || resp.IsError() {
		t.Fatalf("mint failed: resp=%v err=%v", resp, err)
	}
	if resp, _ := callAt(b, s, "metrics-a", logical.ReadOperation, "token/no-such-role"); resp == nil || !resp.IsError() {
		t.Fatal("expected unknown role to fail")
	}
	if resp, _ := callAt(b, s, "metrics-b", logical.ReadOperation, "token/no-such-role"); resp == nil || !resp.IsError() {
		t.Fatal("expected unknown role to fail")
	}

	text := metricsText(t, b, s, "metrics-a")
	for _, want := range []string{
		`github_app_tokens_issued_total{mount="metrics-a",role="metrics-ci"} 1`,
		`github_app_tokens_denied_total{mount="metrics-a",reason="unknown_role",role=""} 1`,
		`target_info{`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("metrics missing %q:\n%s", want, text)
		}
	}
	// Another mount's series are left out, so scraping every mount doesn't
	// count anything twice.
	if strings.Contains(text, `mount="metrics-b"`) {
		t.Errorf("metrics-a's metrics include metrics-b's series:\n%s", text)
	}
	if !strings.Contains(metricsText(t, b, s, "metrics-b"), `github_app_tokens_denied_total{mount="metrics-b",reason="unknown_role",role=""} 1`) {
		t.Error("metrics-b's denial is missing from its own metrics")
	}
}
