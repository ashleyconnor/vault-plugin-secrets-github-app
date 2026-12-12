//go:build integration

package integration

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	vault "github.com/hashicorp/vault/api"

	"github.com/ashleyconnor/vault-plugin-secrets-github-app/internal/webhookrelay"
)

// Fixes from the 2026-12 security review, checked in a real Vault.

// A second JWT mount that signs perfectly GitHub-shaped tokens (iss included)
// is not trusted unless its accessor is in trusted_auth_mounts.
func TestUntrustedAuthMountHasNoIdentity(t *testing.T) {
	m := mount(t)
	trusted := setupActionsAuth(t, m)
	rogue := newActionsAuth(t, m, "jwtrogue-")
	write(t, m+"/roles/self", map[string]any{
		"installation_id": 7, "caller_repository": true, "bound_repository_owner_ids": fakeOwnerID, "permissions": "contents=read",
	})
	write(t, m+"/config", map[string]any{"trusted_issuers": actionsIssuer})

	job, err := rogue.login(rogue.idToken(t, "fake-org/app", "refs/heads/main", "881001"))
	if err != nil {
		t.Fatalf("rogue login: %v", err)
	}
	_, err = job.Logical().Read(m + "/token/self")
	if err == nil || !strings.Contains(err.Error(), "not in trusted_auth_mounts") {
		t.Fatalf("a token from an untrusted mount should be refused, got %v", err)
	}

	ok := jobLogin(t, trusted, "881002")
	if _, err := ok.Logical().Read(m + "/token/self"); err != nil {
		t.Fatalf("the trusted mount should still work: %v", err)
	}
}

// After a run is revoked, the job's Vault token (still valid) cannot mint.
func TestRevokedRunCannotMintAgain(t *testing.T) {
	m := mount(t)
	a := setupActionsAuth(t, m)
	write(t, m+"/roles/ci", map[string]any{"installation_id": 7, "repository_ids": "11", "permissions": "contents=read"})

	const runID = "881003"
	job := jobLogin(t, a, runID)
	tok := mintedToken(t, read(t, job, m+"/token/ci"))
	write(t, m+"/runs/"+runID+"/revoke", map[string]any{"run_attempt": 1})
	if tokenWorks(t, tok.Value) {
		t.Fatal("token should be dead after the run revoke")
	}
	if _, err := job.Logical().Read(m + "/token/ci"); err == nil || !strings.Contains(err.Error(), "closed") {
		t.Fatalf("a revoked run's Vault token must not mint again, got %v", err)
	}

	// A re-run (attempt 2, same run_id) can log in and mint.
	rerun, err := a.login(a.idToken(t, "fake-org/app", "refs/heads/main", runID, map[string]any{"run_attempt": "2"}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rerun.Logical().Read(m + "/token/ci"); err != nil {
		t.Fatalf("attempt 2 should mint: %v", err)
	}
}

// bound_claims on the role refuse untrusted triggers even when the login
// role lets them in.
func TestRoleBoundClaimsRefusePullRequestTarget(t *testing.T) {
	m := mount(t)
	a := setupActionsAuth(t, m)
	write(t, m+"/roles/release", map[string]any{
		"installation_id": 7, "caller_repository": true, "bound_repository_owner_ids": fakeOwnerID, "permissions": "contents=write",
		"bound_claims": map[string]any{"event_name": []string{"push", "workflow_dispatch"}, "ref": "refs/heads/main"},
	})
	push := jobLogin(t, a, "881004")
	if _, err := push.Logical().Read(m + "/token/release"); err != nil {
		t.Fatalf("push to main should mint: %v", err)
	}
	prt, err := a.login(a.idToken(t, "fake-org/app", "refs/heads/main", "881005", map[string]any{"event_name": "pull_request_target"}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := prt.Logical().Read(m + "/token/release"); err == nil || !strings.Contains(err.Error(), "pull_request_target") {
		t.Fatalf("pull_request_target should be refused by bound_claims, got %v", err)
	}
}

func TestBaseURLNeedsHTTPSAndKey(t *testing.T) {
	m := mount(t)
	if _, err := vc.Logical().Write(m+"/config", map[string]any{"base_url": "https://evil.example.com"}); err == nil || !strings.Contains(err.Error(), "requires private_key") {
		t.Fatalf("moving base_url without the key should be refused, got %v", err)
	}
	if _, err := vc.Logical().Write(m+"/config", map[string]any{"allow_insecure_base_url": false}); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("an http base_url without the opt-in should be refused, got %v", err)
	}
}

// The relay passes run_attempt: a late "attempt 1 completed" leaves a
// re-run's token alone, and a redelivery is not acted on twice.
func TestRelayRevokesOnlyCompletedAttempt(t *testing.T) {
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

	const runID = "881006"
	t1 := mintedToken(t, read(t, jobLogin(t, a, runID), m+"/token/ci"))
	rerun, err := a.login(a.idToken(t, "fake-org/app", "refs/heads/main", runID, map[string]any{"run_attempt": "2"}))
	if err != nil {
		t.Fatal(err)
	}
	t2 := mintedToken(t, read(t, rerun, m+"/token/ci"))

	body := []byte(fmt.Sprintf(`{"action":"completed","workflow_run":{"id":%s,"run_attempt":1,"status":"completed"},"repository":{"id":2000,"full_name":"fake-org/app"}}`, runID))
	code, out := postWebhook(t, relay.URL, "hook-secret", "workflow_run", body)
	if code != http.StatusOK || !strings.Contains(out, `"revoked":1`) {
		t.Fatalf("attempt 1 completed: HTTP %d %s", code, out)
	}
	if tokenWorks(t, t1.Value) {
		t.Fatal("attempt 1's token should be dead")
	}
	if !tokenWorks(t, t2.Value) {
		t.Fatal("attempt 2's token must survive attempt 1's completion")
	}
	if code, out := postWebhook(t, relay.URL, "hook-secret", "workflow_run", body); code != http.StatusOK || !strings.Contains(out, "duplicate") {
		t.Fatalf("redelivery: HTTP %d %s", code, out)
	}
}
