//go:build integration

package integration

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	vault "github.com/hashicorp/vault/api"

	"github.com/ashleyconnor/vault-plugin-secrets-github-app/internal/github"
	"github.com/ashleyconnor/vault-plugin-secrets-github-app/internal/webhookrelay"
)

// These tests cover what only a real Vault can show: that the plugin sees the
// JWT-auth alias and its claim metadata through the entity, that it strips the
// auth mount prefix from DisplayName to get the run_id, and that the webhook
// relay can revoke a run with a revoke-only Vault token.

func jobLogin(t *testing.T, a *actions, runID string) *vault.Client {
	t.Helper()
	job, err := a.login(a.idToken(t, "fake-org/app", "refs/heads/main", runID))
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	return job
}

func TestCallerRepositoryRole(t *testing.T) {
	m := mount(t)
	a := setupActionsAuth(t, m)
	write(t, m+"/roles/self", map[string]any{
		"installation_id": 7, "caller_repository": true, "bound_repository_owner_ids": fakeOwnerID,
		"permissions": "contents=write",
	})
	job := jobLogin(t, a, "880001")
	tok := mintedToken(t, read(t, job, m+"/token/self"))
	if len(tok.RepositoryIDs) != 1 || tok.RepositoryIDs[0] != 2000 || len(tok.Repositories) != 0 {
		t.Fatalf("token should be limited to the caller's repository ID 2000: ids=%v names=%v", tok.RepositoryIDs, tok.Repositories)
	}

	// Rebind the role to another owner: the same caller is refused.
	write(t, m+"/roles/self", map[string]any{"bound_repository_owner_ids": "1"})
	_, err := job.Logical().Read(m + "/token/self")
	if err == nil || !strings.Contains(err.Error(), "repository_owner_id") {
		t.Fatalf("caller from another owner should be refused, got %v", err)
	}

	// Root has no GitHub identity, so a caller-bound role refuses it.
	if _, err := vc.Logical().Read(m + "/token/self"); err == nil {
		t.Fatal("caller-bound role should refuse a caller without a JWT identity")
	}
}

func TestRunIndexAndRunRevoke(t *testing.T) {
	m := mount(t)
	a := setupActionsAuth(t, m)
	write(t, m+"/roles/ci", map[string]any{"installation_id": 7, "repository_ids": "11", "permissions": "contents=read"})

	const runID = "880002"
	job := jobLogin(t, a, runID)
	s1 := read(t, job, m+"/token/ci")
	if s1.Data["run_id"] != runID {
		t.Fatalf("plugin saw run_id %v, want %s (the auth mount prefix must be stripped)", s1.Data["run_id"], runID)
	}
	t1 := mintedToken(t, s1)
	t2 := mintedToken(t, read(t, job, m+"/token/ci"))

	runs, err := vc.Logical().List(m + "/runs")
	if err != nil || runs == nil {
		t.Fatalf("list runs: %v", err)
	}
	if keys, _ := runs.Data["keys"].([]any); !slices.Contains(keys, any(runID)) {
		t.Fatalf("run %s not in index: %v", runID, keys)
	}
	if toks, _ := read(t, vc, m+"/runs/"+runID).Data["tokens"].([]any); len(toks) != 2 {
		t.Fatalf("run index has %d tokens, want 2", len(toks))
	}

	// The job died without revoking. An operator (or sidecar) revokes the run.
	res := write(t, m+"/runs/"+runID+"/revoke", nil)
	if fmt.Sprint(res.Data["revoked"]) != "2" {
		t.Fatalf("revoked = %v, want 2", res.Data["revoked"])
	}
	if tokenWorks(t, t1.Value) || tokenWorks(t, t2.Value) {
		t.Fatal("tokens still work after the run was revoked")
	}

	// The leases are still in Vault; revoking them now must succeed (GitHub
	// answers 401, which counts as already revoked).
	if err := job.Auth().Token().RevokeSelf(""); err != nil {
		t.Fatal(err)
	}
	if s, _ := vc.Logical().Read(m + "/runs/" + runID); s == nil || len(s.Data["tokens"].([]any)) != 0 || s.Data["closed_through_attempt"] != "all" {
		t.Fatalf("index should be empty and the run closed after run revoke: %v", s)
	}
}

func postWebhook(t *testing.T, url, secret, event string, body []byte) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(github.HeaderEvent, event)
	req.Header.Set(github.HeaderDelivery, "test-delivery")
	req.Header.Set(github.HeaderSignature, github.Sign([]byte(secret), body))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(resp.Body)
	return resp.StatusCode, buf.String()
}

// The relay runs in the test process with a Vault token that can only revoke
// runs, as it would in production.
func TestWorkflowRunWebhookRelayRevokesRun(t *testing.T) {
	m := mount(t)
	ctx := context.Background()
	a := setupActionsAuth(t, m)
	write(t, m+"/roles/ci", map[string]any{"installation_id": 7, "repository_ids": "11", "permissions": "contents=read"})

	policy := m + "-relay"
	if err := vc.Sys().PutPolicyWithContext(ctx, policy, fmt.Sprintf(`path "%s/runs/+/revoke" { capabilities = ["update"] }`, m)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = vc.Sys().DeletePolicyWithContext(context.Background(), policy) })
	relayTok, err := vc.Auth().Token().CreateWithContext(ctx, &vault.TokenCreateRequest{Policies: []string{policy}, NoDefaultPolicy: true, TTL: "10m"})
	if err != nil {
		t.Fatal(err)
	}
	relayClient, _ := vc.Clone()
	relayClient.SetToken(relayTok.Auth.ClientToken)
	relay := httptest.NewServer(&webhookrelay.Handler{
		Secret:  []byte("hook-secret"),
		Revoker: &webhookrelay.VaultRevoker{Mount: m, Client: relayClient},
		Timeout: 5 * time.Second,
	})
	defer relay.Close()

	const runID = "880003"
	tok := mintedToken(t, read(t, jobLogin(t, a, runID), m+"/token/ci"))
	body := []byte(fmt.Sprintf(`{"action":"completed","workflow_run":{"id":%s,"run_attempt":1,"status":"completed","conclusion":"cancelled"},"repository":{"id":2000,"full_name":"fake-org/app"}}`, runID))

	if code, out := postWebhook(t, relay.URL, "wrong-secret", "workflow_run", body); code != http.StatusForbidden {
		t.Fatalf("bad signature: HTTP %d %s, want 403", code, out)
	}
	if !tokenWorks(t, tok.Value) {
		t.Fatal("a forged webhook must not revoke anything")
	}
	code, out := postWebhook(t, relay.URL, "hook-secret", "workflow_run", body)
	if code != http.StatusOK || !strings.Contains(out, `"revoked":1`) {
		t.Fatalf("completed run: HTTP %d %s", code, out)
	}
	if tokenWorks(t, tok.Value) {
		t.Fatal("token still works after the run completed")
	}

	// The relay's token can revoke runs and nothing else.
	if _, err := relayClient.Logical().Read(m + "/token/ci"); err == nil {
		t.Error("the relay token must not be able to mint")
	}
}

func TestIssuerAllowlist(t *testing.T) {
	m := mount(t)
	a := setupActionsAuth(t, m)
	write(t, m+"/roles/ci", map[string]any{"installation_id": 7, "repository_ids": "11", "permissions": "contents=read"})
	job := jobLogin(t, a, "880004")

	write(t, m+"/config", map[string]any{"trusted_issuers": "https://token.actions.githubusercontent.com/some-enterprise"})
	if _, err := job.Logical().Read(m + "/token/ci"); err == nil || !strings.Contains(err.Error(), "trusted_issuers") {
		t.Fatalf("unlisted issuer should be refused, got %v", err)
	}

	write(t, m+"/config", map[string]any{"issuer_mode": "audit"})
	s := read(t, job, m+"/token/ci")
	if len(s.Warnings) == 0 || !strings.Contains(s.Warnings[0], "audit") {
		t.Fatalf("audit mode should allow with a warning, got warnings %v", s.Warnings)
	}

	write(t, m+"/config", map[string]any{"issuer_mode": "enforce", "trusted_issuers": actionsIssuer})
	if s := read(t, job, m+"/token/ci"); len(s.Warnings) != 0 {
		t.Fatalf("trusted issuer should pass cleanly: %v", s.Warnings)
	}
}

func TestRoleReport(t *testing.T) {
	m := mount(t)
	write(t, m+"/roles/used", map[string]any{"installation_id": 7, "repository_ids": "11", "permissions": "contents=read"})
	write(t, m+"/roles/idle", map[string]any{"installation_id": 7, "repository_ids": "11", "permissions": "contents=read"})
	read(t, vc, m+"/token/used")

	rep := read(t, vc, m+"/report/roles")
	stale, _ := rep.Data["stale"].([]any)
	if len(stale) != 1 || stale[0] != "idle" {
		t.Fatalf("stale = %v, want [idle]", stale)
	}
	if r := read(t, vc, m+"/roles/used"); fmt.Sprint(r.Data["issued_count"]) != "1" || r.Data["last_used"] == "" {
		t.Fatalf("role stats: %v", r.Data)
	}
}
