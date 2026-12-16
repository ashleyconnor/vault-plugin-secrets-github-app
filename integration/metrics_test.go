//go:build integration

package integration

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// metricsAt reads a mount's metrics path through Vault's HTTP API.
func metricsAt(t *testing.T, m, token string) (int, string, string) {
	t.Helper()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, vc.Address()+"/v1/"+m+"/metrics", nil)
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header.Get("Content-Type"), string(body)
}

func TestMetricsEndpoint(t *testing.T) {
	m := mount(t)
	write(t, m+"/roles/ci", map[string]any{
		"installation_id": 7, "repository_ids": "11", "permissions": map[string]any{"contents": "read"},
	})
	s := read(t, vc, m+"/token/ci")
	if err := vc.Sys().RevokeWithContext(context.Background(), s.LeaseID); err != nil {
		t.Fatal(err)
	}
	eventually(t, 15*time.Second, "lease revoke", revoked(mintedToken(t, s).Value))
	if _, err := vc.Logical().ReadWithContext(context.Background(), m+"/token/nope"); err == nil {
		t.Fatal("expected unknown role to fail")
	}

	status, ctype, body := metricsAt(t, m, rootToken)
	if status != http.StatusOK || !strings.HasPrefix(ctype, "text/plain") {
		t.Fatalf("metrics: HTTP %d, %s\n%s", status, ctype, body)
	}
	for _, want := range []string{
		`github_app_tokens_issued_total{mount="` + m + `",role="ci"} 1`,
		`github_app_tokens_denied_total{mount="` + m + `",reason="unknown_role",role=""} 1`,
		`github_app_tokens_revoked_total{mount="` + m + `",result="success",trigger="lease"} 1`,
		// Two mints: the role write's repository check makes a listing token.
		`github_app_api_request_duration_seconds_count{endpoint="create_installation_token",http_response_status_code="201",mount="` + m + `"} 2`,
		`github_app_ratelimit_remaining{bucket="app",mount="` + m + `",resource="core"} 4999`,
		`github_app_ratelimit_remaining{bucket="installation",installation_id="7",mount="` + m + `",resource="core"} 4999`,
		`service_name="vault-plugin-secrets-github-app"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics missing %q:\n%s", want, body)
		}
	}

	// Like sys/metrics, the path needs a token allowed to read it.
	if status, _, _ := metricsAt(t, m, ""); status != http.StatusForbidden {
		t.Errorf("metrics without a token: HTTP %d, want 403", status)
	}
}
