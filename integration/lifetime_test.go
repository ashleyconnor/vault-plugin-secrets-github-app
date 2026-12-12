//go:build integration

package integration

import (
	"strings"
	"testing"
	"time"
)

// Questions the docs answer: a read-only role can cover every repository in
// the installation (allow_all_repositories), and a GitHub token is deleted
// when the run's Vault token expires, with no explicit revoke.

func TestOrgWideReadOnlyRole(t *testing.T) {
	m := mount(t)
	a := setupActionsAuth(t, m)
	write(t, m+"/roles/ci", map[string]any{
		"installation_id": 7, "allow_all_repositories": true, "bound_repository_owner_ids": fakeOwnerID,
		"permissions": map[string]any{"contents": "read"}, "ttl": "10m",
	})

	job, err := a.login(a.idToken(t, "fake-org/app", "refs/heads/main", "884001"))
	if err != nil {
		t.Fatal(err)
	}
	tok := mintedToken(t, read(t, job, m+"/token/ci"))
	if len(tok.RepositoryIDs) != 0 || len(tok.Repositories) != 0 {
		t.Fatalf("org-wide token should not be narrowed to repositories, got ids %v names %v", tok.RepositoryIDs, tok.Repositories)
	}
	if len(tok.Permissions) != 1 || tok.Permissions["contents"] != "read" {
		t.Fatalf("permissions = %v, want contents=read only", tok.Permissions)
	}

	// Another owner's run is still refused by the role.
	other, err := a.login(a.idToken(t, "fake-org/app", "refs/heads/main", "884002", map[string]any{"repository_owner_id": "9999"}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Logical().Read(m + "/token/ci"); err == nil || !strings.Contains(err.Error(), "owner") {
		t.Fatalf("other owner's run should be refused, got %v", err)
	}
}

func TestVaultTokenExpiryDeletesGitHubToken(t *testing.T) {
	m := mount(t)
	a := setupActionsAuth(t, m)
	write(t, m+"/roles/ci", map[string]any{
		"installation_id": 7, "repository_ids": "11", "permissions": "contents=read", "ttl": "10m"})
	// Same login role as the tutorial, but the Vault token lasts 3 seconds.
	write(t, "auth/"+a.mount+"/role/ci", map[string]any{"role_type": "jwt", "token_ttl": "3s"})

	job, err := a.login(a.idToken(t, "fake-org/app", "refs/heads/main", "884003"))
	if err != nil {
		t.Fatal(err)
	}
	s := read(t, job, m+"/token/ci")
	tok := mintedToken(t, s)
	if s.LeaseDuration < 60 {
		t.Fatalf("lease ttl = %d, want the role's 10m", s.LeaseDuration)
	}
	eventually(t, 30*time.Second, "Vault token expiry to revoke the lease and delete the token", revoked(tok.Value))
}
