//go:build integration

package integration

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/ashleyconnor/vault-plugin-secrets-github-app/internal/fakegithub"
)

// Checks prompted by problems reported against a similar plugin
// (martinbaillie/vault-plugin-secrets-github issues 145, 101, 162, 107, 165).

// Vault 1.12+ refuses a versioned registration when the binary does not
// report the same version, and versioned upgrades depend on it.
func TestPluginReportsVersion(t *testing.T) {
	m := mount(t)
	out, err := vc.Sys().GetMountWithContext(context.Background(), m)
	if err != nil {
		t.Fatal(err)
	}
	if out.RunningVersion != pluginVersion {
		t.Fatalf("running_plugin_version = %q, want %q", out.RunningVersion, pluginVersion)
	}
}

// A permission the installation has not granted is refused when the role is
// written, not later as a 422 when a job asks for a token.
func TestRoleWriteChecksInstallationGrants(t *testing.T) {
	m := mount(t)
	gh.SetInstallation(8, map[string]string{"contents": "read", "metadata": "read"})
	gh.SetInstallation(9, nil) // App not installed
	t.Cleanup(func() {
		gh.SetInstallation(8, fakegithub.DefaultGrants)
		gh.SetInstallation(9, fakegithub.DefaultGrants)
	})

	for _, c := range []struct {
		inst        int
		perms, want string
	}{
		{8, "contents=write", "contents=write (installation has read)"},
		{8, "repo_hooks=write", "repo_hooks=write (not granted to the installation)"},
		{9, "contents=read", "no such installation"},
	} {
		_, err := vc.Logical().Write(m+"/roles/r", map[string]any{"installation_id": c.inst, "repository_ids": "11", "permissions": c.perms})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("installation %d %s: want error containing %q, got %v", c.inst, c.perms, c.want, err)
		}
	}
	s := write(t, m+"/roles/ok", map[string]any{"installation_id": 8, "repository_ids": "11", "permissions": "contents=read"})
	if s != nil && len(s.Warnings) > 0 {
		t.Errorf("unexpected warnings: %v", s.Warnings)
	}
}

// token_sha256 must equal the hashed_token GitHub's audit log records, and
// every request to GitHub must carry the plugin's User-Agent.
func TestTokenSHA256AndUserAgent(t *testing.T) {
	m := mount(t)
	write(t, m+"/roles/ci", map[string]any{"installation_id": 7, "repository_ids": "11", "permissions": "contents=read"})
	s := read(t, vc, m+"/token/ci")
	tok, _ := s.Data["token"].(string)
	sum := sha256.Sum256([]byte(tok))
	if got, want := s.Data["token_sha256"], base64.StdEncoding.EncodeToString(sum[:]); got != want {
		t.Fatalf("token_sha256 = %v, want %v", got, want)
	}
	wantUA := "vault-plugin-secrets-github-app/" + strings.TrimPrefix(pluginVersion, "v")
	for ua := range gh.UserAgents() {
		if ua != wantUA && !strings.HasPrefix(ua, "Go-http-client") { // the test's own probes use Go's default
			t.Errorf("unexpected User-Agent %q", ua)
		}
	}
	if gh.UserAgents()[wantUA] == 0 {
		t.Errorf("no request carried User-Agent %q; saw %v", wantUA, gh.UserAgents())
	}
}

// Vault ACL templating gates which role a run may read, using the
// repository_id claim mapped into the JWT alias metadata. Templates name the
// auth mount by accessor, and repository_id is used rather than repository
// because "owner/name" contains a slash that role names cannot.
func TestPolicyTemplatingByRepositoryID(t *testing.T) {
	m := mount(t)
	write(t, m+"/roles/repo-2000", map[string]any{"installation_id": 7, "repository_ids": "11", "permissions": "contents=read"})
	write(t, m+"/roles/repo-2999", map[string]any{"installation_id": 7, "repository_ids": "13", "permissions": "contents=read"})
	a := setupActionsAuth(t, m)

	ctx := context.Background()
	auths, err := vc.Sys().ListAuthWithContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	accessor := auths[a.mount+"/"].Accessor
	// Replace the JWT role's policy (set up by setupActionsAuth) with a templated one.
	policy := a.mount + "-ci"
	if err := vc.Sys().PutPolicyWithContext(ctx, policy, fmt.Sprintf(`
path "%s/token/repo-{{identity.entity.aliases.%s.metadata.repository_id}}" { capabilities = ["read"] }`, m, accessor)); err != nil {
		t.Fatal(err)
	}

	job, err := a.login(a.idToken(t, "fake-org/app", "refs/heads/main", "777"))
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	if tok := mintedToken(t, read(t, job, m+"/token/repo-2000")); fmt.Sprint(tok.RepositoryIDs) != "[11]" {
		t.Fatalf("minted with wrong scope: %+v", tok)
	}
	if _, err := job.Logical().Read(m + "/token/repo-2999"); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Errorf("another repository's role should be denied by the templated policy, got %v", err)
	}
}

// Roles pin repositories by ID. Writing one checks the IDs against what the
// installation can reach, through a short-lived listing token that is deleted
// at once. Names are not accepted.
func TestRoleRepositoryIDsCheckedAgainstInstallation(t *testing.T) {
	m := mount(t)
	gh.SetRepositories(20, []fakegithub.Repository{{ID: 943714310, Name: "plexy"}, {ID: 1166020596, Name: "instaboxd"}})
	t.Cleanup(func() { gh.SetRepositories(20, fakegithub.DefaultRepositories) })
	before := len(gh.Tokens())

	s := write(t, m+"/roles/deps", map[string]any{"installation_id": 20, "repository_ids": "943714310,1166020596", "permissions": "contents=read"})
	if s != nil && len(s.Warnings) > 0 {
		t.Errorf("unexpected warnings: %v", s.Warnings)
	}
	toks := gh.Tokens()[before:]
	if len(toks) != 1 || !toks[0].Revoked || toks[0].Permissions["metadata"] != "read" || len(toks[0].Permissions) != 1 {
		t.Fatalf("want one metadata-only listing token, deleted straight away; got %+v", toks)
	}
	tok := mintedToken(t, read(t, vc, m+"/token/deps"))
	if fmt.Sprint(tok.RepositoryIDs) != "[943714310 1166020596]" || len(tok.Repositories) != 0 {
		t.Fatalf("token should be pinned to the IDs: ids=%v names=%v", tok.RepositoryIDs, tok.Repositories)
	}

	_, err := vc.Logical().Write(m+"/roles/bad", map[string]any{"installation_id": 20, "repository_ids": "943714310,42", "permissions": "contents=read"})
	if err == nil || !strings.Contains(err.Error(), "can't reach repository_ids 42") {
		t.Errorf("want unreachable ID refused, got %v", err)
	}

	// Names are not a role field: Vault ignores them, so a names-only role
	// pins nothing and is refused.
	_, err = vc.Logical().Write(m+"/roles/byname", map[string]any{"installation_id": 20, "repositories": "plexy", "permissions": "contents=read"})
	if err == nil || !strings.Contains(err.Error(), "set repository_ids") {
		t.Errorf("want a names-only role refused, got %v", err)
	}
}
