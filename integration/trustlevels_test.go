//go:build integration

package integration

import (
	"context"
	"fmt"
	"strings"
	"testing"

	vault "github.com/hashicorp/vault/api"
)

// The tutorial's "one login role per trust level" setup (step 12), exactly as
// written there: three JWT login roles (actions-pr, actions-main,
// actions-deploy), each with a plain policy for one plugin role, and
// bound_claims on each plugin role as a second check.

var trustClaimMappings = map[string]any{
	"iss": "iss", "sub": "sub", "repository": "repository",
	"repository_id": "repository_id", "repository_owner_id": "repository_owner_id",
	"run_id": "run_id", "run_attempt": "run_attempt", "ref": "ref",
	"event_name": "event_name", "environment": "environment",
}

func loginAs(a *actions, role, jwtStr string) (*vault.Client, error) {
	c, err := vc.Clone()
	if err != nil {
		return nil, err
	}
	c.ClearToken()
	s, err := c.Logical().Write("auth/"+a.mount+"/login", map[string]any{"role": role, "jwt": jwtStr})
	if err != nil {
		return nil, err
	}
	c.SetToken(s.Auth.ClientToken)
	return c, nil
}

func setupTrustLevels(t *testing.T, m string, a *actions) {
	t.Helper()
	ctx := context.Background()
	owner := []string{fakeOwnerID}

	// Plugin roles: what each trust level's token may do.
	write(t, m+"/roles/pr", map[string]any{
		"installation_id": 7, "caller_repository": true, "bound_repository_owner_ids": fakeOwnerID,
		"permissions":  map[string]any{"contents": "read", "pull_requests": "read"},
		"bound_claims": map[string]any{"event_name": []string{"pull_request"}},
		"ttl":          "10m",
	})
	write(t, m+"/roles/release", map[string]any{
		"installation_id": 7, "caller_repository": true, "bound_repository_owner_ids": fakeOwnerID,
		"permissions":  map[string]any{"contents": "write"},
		"bound_claims": map[string]any{"event_name": []string{"push", "workflow_dispatch"}, "ref": []string{"refs/heads/main"}},
		"ttl":          "10m",
	})
	write(t, m+"/roles/deploy", map[string]any{
		"installation_id": 7, "caller_repository": true, "bound_repository_owner_ids": fakeOwnerID,
		"permissions":  map[string]any{"contents": "read", "deployments": "write"},
		"bound_claims": map[string]any{"environment": []string{"production"}, "ref": []string{"refs/heads/main"}},
		"ttl":          "10m",
	})

	// One plain policy per plugin role.
	for _, r := range []string{"pr", "release", "deploy"} {
		name := m + "-" + r
		if err := vc.Sys().PutPolicyWithContext(ctx, name, fmt.Sprintf(`path "%s/token/%s" { capabilities = ["read"] }`, m, r)); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = vc.Sys().DeletePolicyWithContext(context.Background(), name) })
	}

	// One login role per trust level.
	for role, bound := range map[string]map[string]any{
		"actions-pr":     {"repository_owner_id": owner, "event_name": []string{"pull_request"}},
		"actions-main":   {"repository_owner_id": owner, "ref": []string{"refs/heads/main"}, "event_name": []string{"push", "workflow_dispatch"}},
		"actions-deploy": {"repository_owner_id": owner, "ref": []string{"refs/heads/main"}, "environment": []string{"production"}},
	} {
		policy := m + "-" + map[string]string{"actions-pr": "pr", "actions-main": "release", "actions-deploy": "deploy"}[role]
		write(t, "auth/"+a.mount+"/role/"+role, map[string]any{
			"role_type": "jwt", "user_claim": "run_id", "bound_audiences": []string{"vault"},
			"bound_claims": bound, "claim_mappings": trustClaimMappings,
			"token_policies": []string{policy}, "token_ttl": "10m",
		})
	}
}

func TestTrustLevelLoginRoles(t *testing.T) {
	m := mount(t)
	a := setupActionsAuth(t, m)
	setupTrustLevels(t, m, a)

	prRun := a.idToken(t, "fake-org/app", "refs/pull/7/merge", "882001", map[string]any{"event_name": "pull_request"})
	mainRun := a.idToken(t, "fake-org/app", "refs/heads/main", "882002")
	branchRun := a.idToken(t, "fake-org/app", "refs/heads/feature", "882003")
	deployRun := a.idToken(t, "fake-org/app", "refs/heads/main", "882004", map[string]any{"environment": "production"})
	prtRun := a.idToken(t, "fake-org/app", "refs/heads/main", "882005", map[string]any{"event_name": "pull_request_target"})

	// Who can log in where.
	for _, c := range []struct {
		role, run, jwt string
		ok             bool
	}{
		{"actions-pr", "PR", prRun, true},
		{"actions-pr", "push to main", mainRun, false},
		{"actions-pr", "pull_request_target", prtRun, false},
		{"actions-main", "push to main", mainRun, true},
		{"actions-main", "PR", prRun, false},
		{"actions-main", "push to a branch", branchRun, false},
		{"actions-main", "pull_request_target", prtRun, false},
		{"actions-deploy", "production deploy", deployRun, true},
		{"actions-deploy", "push to main (no environment)", mainRun, false},
		{"actions-deploy", "PR", prRun, false},
	} {
		_, err := loginAs(a, c.role, c.jwt)
		if (err == nil) != c.ok {
			t.Errorf("login %s as %s: err=%v, want ok=%v", c.role, c.run, err, c.ok)
		}
	}

	// Each login reads exactly one plugin role.
	pr, _ := loginAs(a, "actions-pr", prRun)
	main, _ := loginAs(a, "actions-main", mainRun)
	deploy, _ := loginAs(a, "actions-deploy", deployRun)
	for _, c := range []struct {
		name   string
		client *vault.Client
		role   string
		ok     bool
	}{
		{"PR", pr, "pr", true}, {"PR", pr, "release", false}, {"PR", pr, "deploy", false},
		{"main", main, "release", true}, {"main", main, "pr", false}, {"main", main, "deploy", false},
		{"deploy", deploy, "deploy", true}, {"deploy", deploy, "release", false},
	} {
		s, err := c.client.Logical().Read(m + "/token/" + c.role)
		if (err == nil) != c.ok {
			t.Errorf("%s run reading token/%s: err=%v, want ok=%v", c.name, c.role, err, c.ok)
		}
		if c.ok && err == nil {
			tok := mintedToken(t, s)
			if len(tok.RepositoryIDs) != 1 || tok.RepositoryIDs[0] != 2000 {
				t.Errorf("%s token should reach only the caller's repo: %v", c.role, tok.RepositoryIDs)
			}
			t.Logf("%s run, token/%s: permissions %v, repository_ids %v", c.name, c.role, tok.Permissions, tok.RepositoryIDs)
		} else if err != nil {
			t.Logf("%s run, token/%s: refused (%s)", c.name, c.role, lastLine(err))
		}
	}
}

// The plugin role's bound_claims still hold when a policy is attached to the
// wrong login role by mistake.
func TestTrustLevelSecondCheck(t *testing.T) {
	m := mount(t)
	a := setupActionsAuth(t, m)
	setupTrustLevels(t, m, a)

	// Misconfiguration: the release policy attached to the PR login role.
	write(t, "auth/"+a.mount+"/role/actions-pr", map[string]any{"role_type": "jwt", "token_policies": []string{m + "-pr", m + "-release"}})
	pr, err := loginAs(a, "actions-pr", a.idToken(t, "fake-org/app", "refs/pull/7/merge", "882101", map[string]any{"event_name": "pull_request"}))
	if err != nil {
		t.Fatal(err)
	}
	_, err = pr.Logical().Read(m + "/token/release")
	if err == nil || !strings.Contains(err.Error(), `event_name "pull_request" is not allowed`) {
		t.Fatalf("the release role's bound_claims should refuse a PR run, got %v", err)
	}
	t.Logf("PR run with the release policy by mistake: refused (%s)", lastLine(err))
}

func lastLine(err error) string {
	lines := strings.Split(strings.TrimSpace(err.Error()), "\n")
	return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(lines[len(lines)-1]), "*"))
}

// Identity groups: groups_claim on the login role turns a claim (here
// repository_id) into external group membership, and the group carries a
// policy. Repos are added to or removed from "release-repos" without
// touching any policy or role.
func TestTrustLevelIdentityGroup(t *testing.T) {
	m := mount(t)
	a := setupActionsAuth(t, m)
	setupTrustLevels(t, m, a)
	ctx := context.Background()

	write(t, "auth/"+a.mount+"/role/actions-main", map[string]any{"role_type": "jwt", "groups_claim": "repository_id", "token_policies": []string{}})
	g := write(t, "identity/group", map[string]any{"name": m + "-release-repos", "type": "external", "policies": []string{m + "-release"}})
	gid := g.Data["id"].(string)
	t.Cleanup(func() { _, _ = vc.Logical().DeleteWithContext(context.Background(), "identity/group/id/"+gid) })
	alias := write(t, "identity/group-alias", map[string]any{"name": "2000", "mount_accessor": a.accessor, "canonical_id": gid})
	_ = alias

	main, err := loginAs(a, "actions-main", a.idToken(t, "fake-org/app", "refs/heads/main", "882201"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := main.Logical().ReadWithContext(ctx, m+"/token/release")
	if err != nil {
		t.Fatalf("a repo in release-repos should read token/release through the group: %v", err)
	}
	t.Logf("group member fake-org/app: token/release ok, permissions %v", mintedToken(t, s).Permissions)

	other, err := loginAs(a, "actions-main", a.idToken(t, "fake-org/other", "refs/heads/main", "882202"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Logical().ReadWithContext(ctx, m+"/token/release"); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("a repo outside release-repos should be denied, got %v", err)
	}
}
