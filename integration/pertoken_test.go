//go:build integration

package integration

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

// The tutorial's "one narrow token per step" use case: a run reads two
// narrow plugin roles instead of one broad one. go-deps can only read the
// dependency (repo 12), infra-commit can only write the target (repo 13),
// and only from main. Revoking the run deletes both tokens.

func setupPerStep(t *testing.T, m string, a *actions) {
	t.Helper()
	ctx := context.Background()
	write(t, m+"/roles/go-deps", map[string]any{
		"installation_id": 7, "repository_ids": "12", "bound_repository_owner_ids": fakeOwnerID,
		"permissions": map[string]any{"contents": "read"}, "ttl": "10m",
	})
	write(t, m+"/roles/infra-commit", map[string]any{
		"installation_id": 7, "repository_ids": "13", "bound_repository_owner_ids": fakeOwnerID,
		"bound_claims": map[string]any{"event_name": []string{"push", "workflow_dispatch"}, "ref": []string{"refs/heads/main"}},
		"permissions":  map[string]any{"contents": "write"}, "ttl": "10m",
	})
	for _, r := range []string{"go-deps", "infra-commit"} {
		name := m + "-" + r
		if err := vc.Sys().PutPolicyWithContext(ctx, name, fmt.Sprintf(`path "%s/token/%s" { capabilities = ["read"] }`, m, r)); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = vc.Sys().DeletePolicyWithContext(context.Background(), name) })
	}
	// A broad everyday login role carrying both policies, so the plugin
	// role's bound_claims are what keep a branch run from the write token.
	write(t, "auth/"+a.mount+"/role/actions", map[string]any{
		"role_type": "jwt", "user_claim": "run_id", "bound_audiences": []string{"vault"},
		"bound_claims":   map[string]any{"repository_owner_id": []string{fakeOwnerID}},
		"claim_mappings": trustClaimMappings,
		"token_policies": []string{m + "-go-deps", m + "-infra-commit"}, "token_ttl": "10m",
	})
}

func TestPerStepTokensOneLogin(t *testing.T) {
	m := mount(t)
	a := setupActionsAuth(t, m)
	setupPerStep(t, m, a)

	const runID = "883001"
	job, err := loginAs(a, "actions", a.idToken(t, "fake-org/app", "refs/heads/main", runID))
	if err != nil {
		t.Fatal(err)
	}
	deps := mintedToken(t, read(t, job, m+"/token/go-deps"))
	commit := mintedToken(t, read(t, job, m+"/token/infra-commit"))
	if fmt.Sprint(deps.RepositoryIDs) != "[12]" || deps.Permissions["contents"] != "read" {
		t.Fatalf("go-deps token: repos %v perms %v", deps.RepositoryIDs, deps.Permissions)
	}
	if fmt.Sprint(commit.RepositoryIDs) != "[13]" || commit.Permissions["contents"] != "write" {
		t.Fatalf("infra-commit token: repos %v perms %v", commit.RepositoryIDs, commit.Permissions)
	}
	t.Logf("go-deps: repository_ids %v permissions %v", deps.RepositoryIDs, deps.Permissions)
	t.Logf("infra-commit: repository_ids %v permissions %v", commit.RepositoryIDs, commit.Permissions)

	if toks, _ := read(t, vc, m+"/runs/"+runID).Data["tokens"].([]any); len(toks) != 2 {
		t.Fatalf("both tokens should be indexed under run %s, got %d", runID, len(toks))
	}
	res := write(t, m+"/runs/"+runID+"/revoke", nil)
	if fmt.Sprint(res.Data["revoked"]) != "2" || tokenWorks(t, deps.Value) || tokenWorks(t, commit.Value) {
		t.Fatalf("run revoke should delete both tokens: revoked=%v", res.Data["revoked"])
	}
	t.Logf("runs/%s/revoke: revoked %v, both tokens now refused by GitHub", runID, res.Data["revoked"])
}

func TestPerStepWriteTokenOnlyFromMain(t *testing.T) {
	m := mount(t)
	a := setupActionsAuth(t, m)
	setupPerStep(t, m, a)

	branch, err := loginAs(a, "actions", a.idToken(t, "fake-org/app", "refs/heads/feature", "883002"))
	if err != nil {
		t.Fatal(err)
	}
	read(t, branch, m+"/token/go-deps") // reading the dependency is fine anywhere
	_, err = branch.Logical().Read(m + "/token/infra-commit")
	if err == nil || !strings.Contains(err.Error(), `ref "refs/heads/feature"`) {
		t.Fatalf("a branch run must not get the write token, got %v", err)
	}
	t.Logf("feature-branch run, token/infra-commit: refused (%s)", lastLine(err))
}

// Two jobs of one run log in separately; the run index still groups them.
func TestPerStepTokensTwoJobsOneRun(t *testing.T) {
	m := mount(t)
	a := setupActionsAuth(t, m)
	setupPerStep(t, m, a)

	const runID = "883003"
	build, err := loginAs(a, "actions", a.idToken(t, "fake-org/app", "refs/heads/main", runID))
	if err != nil {
		t.Fatal(err)
	}
	push, err := loginAs(a, "actions", a.idToken(t, "fake-org/app", "refs/heads/main", runID))
	if err != nil {
		t.Fatal(err)
	}
	deps := mintedToken(t, read(t, build, m+"/token/go-deps"))
	commit := mintedToken(t, read(t, push, m+"/token/infra-commit"))
	res := write(t, m+"/runs/"+runID+"/revoke", nil)
	if fmt.Sprint(res.Data["revoked"]) != "2" || tokenWorks(t, deps.Value) || tokenWorks(t, commit.Value) {
		t.Fatalf("one run revoke should cover both jobs: revoked=%v", res.Data["revoked"])
	}
}
