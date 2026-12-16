package github

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ashleyconnor/vault-plugin-secrets-github-app/internal/telemetry"
)

func TestClientMetrics(t *testing.T) {
	p, err := telemetry.Setup(context.Background(), telemetry.Config{ServiceName: "test"})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-RateLimit-Limit", "5000")
		w.Header().Set("X-RateLimit-Remaining", "4321")
		w.Header().Set("X-RateLimit-Reset", "1900000000")
		w.Header().Set("X-RateLimit-Resource", "core")
		switch {
		case r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusInternalServerError)
		default:
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"token":"ghs_x","expires_at":"2030-01-01T00:00:00Z"}`))
		}
	}))
	defer srv.Close()

	ctx := telemetry.WithMount(context.Background(), "client-test")
	c := NewHTTPClient()
	app := App{ID: 1, PrivateKeyPEM: newKeyPEM(t), BaseURL: srv.URL}
	tok, err := c.MintToken(ctx, app, MintRequest{InstallationID: 5, AllRepositories: true, Permissions: map[string]string{"contents": "read"}})
	if err != nil || tok.InstallationID != 5 {
		t.Fatalf("mint: %v %+v", err, tok)
	}
	if err := c.RevokeToken(telemetry.WithInstallation(ctx, 5), srv.URL, "ghs_x"); err == nil {
		t.Fatal("expected the revoke to fail")
	}
	if _, err := c.MintToken(ctx, App{ID: 1, PrivateKeyPEM: "not a key", BaseURL: srv.URL}, MintRequest{InstallationID: 5, AllRepositories: true, Permissions: map[string]string{"contents": "read"}}); err == nil {
		t.Fatal("expected a bad key to fail")
	}

	var buf bytes.Buffer
	if err := p.WriteText(&buf, "client-test"); err != nil {
		t.Fatal(err)
	}
	text := buf.String()
	for _, want := range []string{
		`github_app_api_request_duration_seconds_count{endpoint="create_installation_token",http_response_status_code="201",mount="client-test"} 1`,
		`github_app_api_request_duration_seconds_count{endpoint="delete_installation_token",error_type="500",http_response_status_code="500",mount="client-test"} 1`,
		`github_app_ratelimit_remaining{bucket="app",mount="client-test",resource="core"} 4321`,
		`github_app_ratelimit_remaining{bucket="installation",installation_id="5",mount="client-test",resource="core"} 4321`,
		`github_app_ratelimit_limit{bucket="app",mount="client-test",resource="core"} 5000`,
		`github_app_ratelimit_reset_seconds{bucket="app",mount="client-test",resource="core"} 1.9e+09`,
		`github_app_jwt_sign_failures_total{mount="client-test"} 1`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
}
