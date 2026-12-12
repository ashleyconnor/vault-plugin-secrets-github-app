package backend

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/vault/sdk/logical"
)

// Tests for the fixes from the 2026-12 security review.

func callerRole(t *testing.T, b *backend, s logical.Storage) {
	t.Helper()
	must(t, b, s, logical.CreateOperation, "roles/self", map[string]interface{}{
		"installation_id": 7, "caller_repository": true, "bound_repository_owner_ids": "1000", "permissions": "contents=read"})
}

// Identity is read only from aliases on trusted auth mounts. Any jwt/oidc
// mount can put any value in alias metadata through claim_mappings.
func TestOnlyTrustedAuthMountsCarryIdentity(t *testing.T) {
	b, s, gh, sys := setupWithSystem(t)
	configure(t, b, s)
	callerRole(t, b, s)
	must(t, b, s, logical.CreateOperation, "roles/plain", map[string]interface{}{
		"installation_id": 7, "repository_ids": "13", "permissions": "contents=read"})

	// The same claims, but from a mount that is not trusted (e.g. a human
	// OIDC mount whose claim_mappings copy a profile field into repository_id).
	ent := "ent-x"
	sys.EntityVal = &logical.Entity{ID: ent, Aliases: []*logical.Alias{
		{MountType: "oidc", MountAccessor: "auth_oidc_humans", Name: "555", Metadata: actionsClaims()},
	}}
	resp, err := callAs(t, b, s, ent, "oidc-555", logical.ReadOperation, "token/self", nil)
	if !isErr(resp, err) || !strings.Contains(errText(resp, err), "auth_oidc_humans is not in trusted_auth_mounts") {
		t.Fatalf("untrusted mount should be refused and named, got %q", errText(resp, err))
	}
	if len(gh.minted) != 0 {
		t.Fatal("nothing may be minted for an untrusted identity")
	}
	// A role that binds nothing still works (policy is its gate), but the
	// token is not indexed under the untrusted alias's "run".
	must(t, b, s, logical.ReadOperation, "token/plain", nil)
	resp, _ = callAs(t, b, s, ent, "oidc-555", logical.ReadOperation, "token/plain", nil)
	if resp.Data["run_id"] != "" {
		t.Fatalf("an untrusted alias must not set run_id, got %v", resp.Data["run_id"])
	}

	// The issuer allowlist does not help: the untrusted mount maps a perfect iss.
	must(t, b, s, logical.UpdateOperation, "config", map[string]interface{}{"trusted_issuers": "https://token.actions.githubusercontent.com"})
	resp, err = callAs(t, b, s, ent, "oidc-555", logical.ReadOperation, "token/plain", nil)
	if !isErr(resp, err) || !strings.Contains(errText(resp, err), "not in trusted_auth_mounts") {
		t.Fatalf("issuer check must not trust iss from an untrusted mount, got %q", errText(resp, err))
	}

	// With trusted_auth_mounts empty, nobody has an identity, and the error
	// names the accessor to add.
	must(t, b, s, logical.UpdateOperation, "config", map[string]interface{}{"trusted_issuers": "", "trusted_auth_mounts": ""})
	e2, dn := asRun(sys, "777", actionsClaims())
	resp, err = callAs(t, b, s, e2, dn, logical.ReadOperation, "token/self", nil)
	if !isErr(resp, err) || !strings.Contains(errText(resp, err), "add its accessor "+testAuthAccessor) {
		t.Fatalf("empty trusted_auth_mounts should refuse and name the accessor, got %q", errText(resp, err))
	}
}

func TestConfigWarnsWithoutTrustedAuthMounts(t *testing.T) {
	b, s, _ := setup(t)
	resp := must(t, b, s, logical.UpdateOperation, "config", map[string]interface{}{"app_id": 1, "private_key": newKeyPEM(t)})
	if resp == nil || len(resp.Warnings) == 0 || !strings.Contains(resp.Warnings[0], "trusted_auth_mounts") {
		t.Fatalf("expected a warning about trusted_auth_mounts, got %v", resp)
	}
	if r, _ := call(t, b, s, logical.UpdateOperation, "config", map[string]interface{}{"trusted_auth_mounts": "auth/jwt"}); r == nil || !r.IsError() {
		t.Fatal("a mount path instead of an accessor should be refused")
	}
	cfg := must(t, b, s, logical.ReadOperation, "config", nil)
	if _, ok := cfg.Data["trusted_auth_mounts"].([]string); !ok {
		t.Fatalf("config read should list trusted_auth_mounts: %v", cfg.Data)
	}
}

// The alias name is the JWT role's user_claim. Anything but a run_id lets
// later logins rewrite the claims an older Vault token is judged on.
func TestAliasMustBeRunID(t *testing.T) {
	b, s, _, sys := setupWithSystem(t)
	configure(t, b, s)
	callerRole(t, b, s)

	ent := "ent-y"
	sys.EntityVal = &logical.Entity{ID: ent, Aliases: []*logical.Alias{
		{MountType: "jwt", MountAccessor: testAuthAccessor, Name: "acme/app", Metadata: actionsClaims()},
	}}
	resp, err := callAs(t, b, s, ent, "jwt-acme/app", logical.ReadOperation, "token/self", nil)
	if !isErr(resp, err) || !strings.Contains(errText(resp, err), "user_claim must be run_id") {
		t.Fatalf("non-numeric alias should be refused, got %q", errText(resp, err))
	}

	claims := actionsClaims()
	claims["run_id"] = "999"
	e2, dn := asRun(sys, "123", claims)
	resp, err = callAs(t, b, s, e2, dn, logical.ReadOperation, "token/self", nil)
	if !isErr(resp, err) || !strings.Contains(errText(resp, err), "does not match the alias name") {
		t.Fatalf("run_id claim that differs from the alias should be refused, got %q", errText(resp, err))
	}
	claims["run_id"] = "123"
	e3, dn := asRun(sys, "123", claims)
	if resp, err := callAs(t, b, s, e3, dn, logical.ReadOperation, "token/self", nil); isErr(resp, err) {
		t.Fatalf("matching run_id should pass: %s", errText(resp, err))
	}
}

func TestBoundClaims(t *testing.T) {
	b, s, gh, sys := setupWithSystem(t)
	configure(t, b, s)

	for name, bc := range map[string]interface{}{
		"empty value": map[string]interface{}{"event_name": ""},
		"empty list":  map[string]interface{}{"event_name": []interface{}{}},
		"not strings": map[string]interface{}{"event_name": []interface{}{1}},
	} {
		resp, err := call(t, b, s, logical.CreateOperation, "roles/bad", map[string]interface{}{
			"installation_id": 7, "repository_ids": "13", "permissions": "contents=read", "bound_claims": bc})
		if !isErr(resp, err) {
			t.Errorf("%s: expected a validation error", name)
		}
	}

	must(t, b, s, logical.CreateOperation, "roles/release", map[string]interface{}{
		"installation_id": 7, "caller_repository": true, "bound_repository_owner_ids": "1000", "permissions": "contents=write",
		"bound_claims": map[string]interface{}{
			"event_name": []interface{}{"push", "workflow_dispatch"},
			"ref":        "refs/heads/main,refs/tags/v*",
		}})
	read := must(t, b, s, logical.ReadOperation, "roles/release", nil)
	if bc := read.Data["bound_claims"].(map[string][]string); len(bc["ref"]) != 2 || bc["event_name"][1] != "workflow_dispatch" {
		t.Fatalf("bound_claims not stored: %v", read.Data["bound_claims"])
	}

	try := func(run string, extra map[string]string) (*logical.Response, error) {
		c := actionsClaims()
		for k, v := range extra {
			c[k] = v
		}
		ent, dn := asRun(sys, run, c)
		return callAs(t, b, s, ent, dn, logical.ReadOperation, "token/release", nil)
	}

	if resp, err := try("1", map[string]string{"event_name": "push", "ref": "refs/heads/main"}); isErr(resp, err) {
		t.Fatalf("push to main should pass: %s", errText(resp, err))
	}
	if resp, err := try("2", map[string]string{"event_name": "push", "ref": "refs/tags/v1.2.0"}); isErr(resp, err) {
		t.Fatalf("tag glob should pass: %s", errText(resp, err))
	}
	resp, err := try("3", map[string]string{"event_name": "pull_request_target", "ref": "refs/heads/main"})
	if !isErr(resp, err) || !strings.Contains(errText(resp, err), `event_name "pull_request_target"`) {
		t.Fatalf("pull_request_target should be refused, got %q", errText(resp, err))
	}
	resp, err = try("4", map[string]string{"event_name": "push", "ref": "refs/heads/feature"})
	if !isErr(resp, err) || !strings.Contains(errText(resp, err), "ref") {
		t.Fatalf("feature branch should be refused, got %q", errText(resp, err))
	}
	resp, err = try("5", map[string]string{"ref": "refs/heads/main"})
	if !isErr(resp, err) || !strings.Contains(errText(resp, err), "claim_mappings") {
		t.Fatalf("an unmapped claim should name claim_mappings, got %q", errText(resp, err))
	}
	if len(gh.minted) != 2 {
		t.Fatalf("minted %d tokens, want 2", len(gh.minted))
	}

	// bound_claims alone makes a role caller-bound: root is refused.
	if resp, err := call(t, b, s, logical.ReadOperation, "token/release", nil); !isErr(resp, err) {
		t.Fatal("a role with bound_claims must refuse a caller without a JWT identity")
	}
	// An empty map clears them.
	must(t, b, s, logical.UpdateOperation, "roles/release", map[string]interface{}{"bound_claims": map[string]interface{}{}})
	if bc := must(t, b, s, logical.ReadOperation, "roles/release", nil).Data["bound_claims"].(map[string][]string); len(bc) != 0 {
		t.Fatalf("bound_claims should be cleared: %v", bc)
	}
}

func mintAttempt(t *testing.T, b *backend, s logical.Storage, sys *logical.StaticSystemView, runID, attempt string) (*logical.Response, error) {
	t.Helper()
	c := actionsClaims()
	if attempt != "" {
		c["run_attempt"] = attempt
	}
	ent, dn := asRun(sys, runID, c)
	return callAs(t, b, s, ent, dn, logical.ReadOperation, "token/ci", nil)
}

// A revoked run is closed: its still-valid Vault token cannot mint more.
// Closure is per attempt, so re-runs keep working and a late webhook for an
// old attempt does not touch a newer one.
func TestRunRevokeClosesRunByAttempt(t *testing.T) {
	b, s, gh, sys := setupWithSystem(t)
	configure(t, b, s)
	must(t, b, s, logical.CreateOperation, "roles/ci", map[string]interface{}{
		"installation_id": 7, "repository_ids": "13", "permissions": "contents=read"})

	if resp, err := mintAttempt(t, b, s, sys, "500", "1"); isErr(resp, err) {
		t.Fatal(errText(resp, err))
	}
	resp := must(t, b, s, logical.UpdateOperation, "runs/500/revoke", map[string]interface{}{"run_attempt": 1})
	if resp.Data["revoked"] != 1 {
		t.Fatalf("revoked %v, want 1", resp.Data["revoked"])
	}

	// Attempt 1's Vault token is still valid in Vault, but the run is closed.
	r, err := mintAttempt(t, b, s, sys, "500", "1")
	if !isErr(r, err) || !strings.Contains(errText(r, err), "attempt 1 has been revoked") {
		t.Fatalf("a closed attempt must not mint, got %q", errText(r, err))
	}
	// A caller with no run_attempt claim is covered by any closure.
	r, err = mintAttempt(t, b, s, sys, "500", "")
	if !isErr(r, err) || !strings.Contains(errText(r, err), "run_attempt") {
		t.Fatalf("a caller with no attempt must be refused once the run is closed, got %q", errText(r, err))
	}

	// A re-run (attempt 2) works.
	if r, err := mintAttempt(t, b, s, sys, "500", "2"); isErr(r, err) {
		t.Fatalf("attempt 2 should mint: %s", errText(r, err))
	}
	// A replayed or late "attempt 1 completed" leaves attempt 2's token alone.
	before := len(gh.revoked)
	resp = must(t, b, s, logical.UpdateOperation, "runs/500/revoke", map[string]interface{}{"run_attempt": 1})
	if resp.Data["revoked"] != 0 || len(gh.revoked) != before {
		t.Fatalf("a revoke for attempt 1 must not touch attempt 2: revoked %v", resp.Data["revoked"])
	}
	run := must(t, b, s, logical.ReadOperation, "runs/500", nil)
	if run.Data["closed_through_attempt"] != "1" || len(run.Data["tokens"].([]map[string]interface{})) != 1 {
		t.Fatalf("run 500: %v", run.Data)
	}

	// A revoke with no attempt closes every attempt, for good, and never
	// lowers an existing closure.
	must(t, b, s, logical.UpdateOperation, "runs/500/revoke", nil)
	if r, err := mintAttempt(t, b, s, sys, "500", "3"); !isErr(r, err) || !strings.Contains(errText(r, err), "closed") {
		t.Fatalf("a fully closed run must refuse every attempt, got %q", errText(r, err))
	}
	must(t, b, s, logical.UpdateOperation, "runs/500/revoke", map[string]interface{}{"run_attempt": 1})
	if r, err := mintAttempt(t, b, s, sys, "500", "4"); !isErr(r, err) {
		t.Fatal("a later revoke for a lower attempt must not reopen the run")
	}

	// Other runs are unaffected.
	if r, err := mintAttempt(t, b, s, sys, "501", "1"); isErr(r, err) {
		t.Fatalf("another run should mint: %s", errText(r, err))
	}
}

// A token minted while its run is being revoked must not survive: the run
// revoke closes the run before listing, and the minter re-checks after
// indexing.
func TestMintRacingRunRevokeIsDeleted(t *testing.T) {
	b, s, gh, sys := setupWithSystem(t)
	configure(t, b, s)
	must(t, b, s, logical.CreateOperation, "roles/ci", map[string]interface{}{
		"installation_id": 7, "repository_ids": "13", "permissions": "contents=read"})

	// The revoke runs while GitHub is minting, after the pre-mint check passed.
	gh.onMint = func() {
		gh.onMint = nil
		if _, err := b.revokeRun(context.Background(), s, "600", allAttempts); err != nil {
			t.Error(err)
		}
	}
	r, err := mintAttempt(t, b, s, sys, "600", "1")
	if !isErr(r, err) || !strings.Contains(errText(r, err), "closed") {
		t.Fatalf("the racing mint should be refused, got %q", errText(r, err))
	}
	if len(gh.revoked) != 1 || gh.revoked[0] != "ghs_fake1" {
		t.Fatalf("the racing token should be deleted at GitHub, revoked=%v", gh.revoked)
	}
	run := must(t, b, s, logical.ReadOperation, "runs/600", nil)
	if n := len(run.Data["tokens"].([]map[string]interface{})); n != 0 {
		t.Fatalf("the racing token should not stay indexed, got %d entries", n)
	}
}

func TestPruneDropsOldClosures(t *testing.T) {
	b, s, _, _ := setupWithSystem(t)
	configure(t, b, s)
	must(t, b, s, logical.UpdateOperation, "runs/700/revoke", nil)
	if err := b.pruneRunIndex(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if cl, _ := getRunClosure(context.Background(), s, "700"); cl == nil {
		t.Fatal("a fresh closure must be kept")
	}
	b.now = func() time.Time { return time.Now().Add(closureRetention + time.Hour) }
	if err := b.pruneRunIndex(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if cl, _ := getRunClosure(context.Background(), s, "700"); cl != nil {
		t.Fatal("an old closure should be pruned")
	}
}

// A stored role with no repository scope (written by an older build, or
// edited in storage) must not mint for every repository.
func TestAuthorizeFailsClosedOnEmptyScope(t *testing.T) {
	b, s, gh := setup(t)
	configure(t, b, s)
	entry, _ := logical.StorageEntryJSON(storageRolePfx+"legacy", map[string]interface{}{
		"installation_id": 7, "repositories": []string{"app"}, "permissions": map[string]string{"contents": "write"}, "ttl": int64(time.Hour)})
	if err := s.Put(context.Background(), entry); err != nil {
		t.Fatal(err)
	}
	resp, err := call(t, b, s, logical.ReadOperation, "token/legacy", nil)
	if !isErr(resp, err) || !strings.Contains(errText(resp, err), "no repository scope") {
		t.Fatalf("a role with no scope must be refused, got %q", errText(resp, err))
	}
	if len(gh.minted) != 0 {
		t.Fatal("nothing may be minted for a role with no scope")
	}

	// allow_all_repositories is passed on explicitly.
	must(t, b, s, logical.CreateOperation, "roles/all", map[string]interface{}{
		"installation_id": 7, "allow_all_repositories": true, "permissions": "metadata=read"})
	must(t, b, s, logical.ReadOperation, "token/all", nil)
	if got := gh.minted[0]; !got.AllRepositories || len(got.RepositoryIDs) != 0 {
		t.Fatalf("allow_all role should mint with AllRepositories: %+v", got)
	}
}

// Whoever controls base_url receives the App JWT.
func TestBaseURLHardening(t *testing.T) {
	b, s, _ := setup(t)
	key := newKeyPEM(t)
	for _, u := range []string{"http://ghe.example.com/api/v3", "ftp://x", "https://", "https://u:p@ghe.example.com", "https://ghe.example.com/api/v3?x=1"} {
		if r, err := call(t, b, s, logical.UpdateOperation, "config", map[string]interface{}{"app_id": 1, "private_key": key, "base_url": u}); !isErr(r, err) {
			t.Errorf("base_url %q should be refused", u)
		}
	}
	must(t, b, s, logical.UpdateOperation, "config", map[string]interface{}{"app_id": 1, "private_key": key, "base_url": "https://ghe.example.com/api/v3/"})
	if got := must(t, b, s, logical.ReadOperation, "config", nil).Data["base_url"]; got != "https://ghe.example.com/api/v3" {
		t.Fatalf("base_url = %v", got)
	}

	// Moving base_url needs the key in the same write.
	r, err := call(t, b, s, logical.UpdateOperation, "config", map[string]interface{}{"base_url": "https://evil.example.com"})
	if !isErr(r, err) || !strings.Contains(errText(r, err), "requires private_key") {
		t.Fatalf("changing base_url without the key should be refused, got %q", errText(r, err))
	}
	// Re-writing the same base_url, or other fields, does not need it.
	must(t, b, s, logical.UpdateOperation, "config", map[string]interface{}{"base_url": "https://ghe.example.com/api/v3", "issuer_mode": "audit"})
	must(t, b, s, logical.UpdateOperation, "config", map[string]interface{}{"base_url": "https://ghe2.example.com", "private_key": key})

	// http only with the explicit opt-in.
	must(t, b, s, logical.UpdateOperation, "config", map[string]interface{}{"base_url": "http://127.0.0.1:9", "private_key": key, "allow_insecure_base_url": true})
	if r, err := call(t, b, s, logical.UpdateOperation, "config", map[string]interface{}{"allow_insecure_base_url": false}); !isErr(r, err) {
		t.Fatal("turning off allow_insecure_base_url while base_url is http should be refused")
	}
}
