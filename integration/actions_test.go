//go:build integration

package integration

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	vault "github.com/hashicorp/vault/api"
)

// The GitHub Actions flow, end to end: a workflow presents its OIDC token to
// Vault's JWT auth, gets a Vault token scoped by policy, reads an installation
// token, and when the Vault token is revoked (job end) the installation token
// is deleted at GitHub.
//
// No OIDC issuer is needed: JWT auth is configured with jwt_validation_pubkeys,
// so the test signs its own "Actions" tokens with a local key.

const actionsIssuer = "https://token.actions.githubusercontent.com"

type actions struct {
	key      *rsa.PrivateKey
	mount    string // jwt auth mount
	accessor string
}

// setupActionsAuth enables a JWT auth mount for simulated Actions runs and
// lists it in the secrets mount's trusted_auth_mounts.
func setupActionsAuth(t *testing.T, secrets string) *actions {
	t.Helper()
	a := newActionsAuth(t, secrets, "jwt-")
	write(t, secrets+"/config", map[string]any{"trusted_auth_mounts": a.accessor})
	return a
}

// newActionsAuth enables a JWT auth mount (path prefix + test name) with
// GitHub-shaped login role "ci", without trusting it.
func newActionsAuth(t *testing.T, secrets, prefix string) *actions {
	t.Helper()
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	ctx := context.Background()
	authPath := strings.Replace(secrets, "github-app-", prefix, 1)
	if err := vc.Sys().EnableAuthWithOptionsWithContext(ctx, authPath, &vault.EnableAuthOptions{Type: "jwt"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = vc.Sys().DisableAuthWithContext(context.Background(), authPath) })
	auths, err := vc.Sys().ListAuthWithContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	accessor := auths[authPath+"/"].Accessor

	write(t, "auth/"+authPath+"/config", map[string]any{
		"jwt_validation_pubkeys": []string{pubPEM(&key.PublicKey)},
		"bound_issuer":           actionsIssuer,
	})
	policy := authPath + "-ci"
	if err := vc.Sys().PutPolicyWithContext(ctx, policy, fmt.Sprintf(`
path "%[1]s/token/ci" { capabilities = ["read"] }
path "%[1]s/token/self" { capabilities = ["read"] }
path "%[1]s/token/release" { capabilities = ["read"] }`, secrets)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = vc.Sys().DeletePolicyWithContext(context.Background(), policy) })
	write(t, "auth/"+authPath+"/role/ci", map[string]any{
		"role_type":       "jwt",
		"user_claim":      "run_id",
		"bound_audiences": []string{"vault"},
		"bound_claims":    map[string]any{"repository": "fake-org/app", "ref": "refs/heads/main"},
		"token_policies":  []string{policy},
		// The plugin reads these from the entity alias for caller-bound roles
		// and the issuer allowlist.
		"claim_mappings": map[string]any{
			"iss": "iss", "sub": "sub", "repository": "repository",
			"repository_id": "repository_id", "repository_owner_id": "repository_owner_id",
			"run_id": "run_id", "run_attempt": "run_attempt", "ref": "ref", "event_name": "event_name",
		},
		"token_ttl": "10m",
	})
	return &actions{key: key, mount: authPath, accessor: accessor}
}

// idToken signs a token shaped like the one GitHub Actions issues, for a
// push, attempt 1. extra overrides claims.
func (a *actions) idToken(t *testing.T, repo, ref, runID string, extra ...map[string]any) string {
	t.Helper()
	now := time.Now()
	claims := jwt.MapClaims{
		"iss": actionsIssuer, "aud": "vault", "sub": "repo:" + repo + ":ref:" + ref,
		"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		"repository": repo, "ref": ref, "run_id": runID, "run_attempt": "1",
		"repository_owner": strings.Split(repo, "/")[0], "workflow": "ci", "event_name": "push",
		"repository_id": fakeRepoID(repo), "repository_owner_id": fakeOwnerID,
	}
	for _, e := range extra {
		for k, v := range e {
			claims[k] = v
		}
	}
	s, err := jwt.NewWithClaims(jwt.SigningMethodRS256, claims).SignedString(a.key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

const fakeOwnerID = "1000"

// fakeRepoID gives each fake repository a stable numeric ID, as GitHub does.
func fakeRepoID(repo string) string {
	switch repo {
	case "fake-org/app":
		return "2000"
	case "fake-org/.github":
		return "2001"
	}
	return "2999"
}

// login exchanges an Actions token for a Vault client holding the resulting token.
func (a *actions) login(jwtStr string) (*vault.Client, error) {
	c, err := vc.Clone()
	if err != nil {
		return nil, err
	}
	c.ClearToken()
	s, err := c.Logical().Write("auth/"+a.mount+"/login", map[string]any{"role": "ci", "jwt": jwtStr})
	if err != nil {
		return nil, err
	}
	c.SetToken(s.Auth.ClientToken)
	return c, nil
}

func TestActionsJobLifecycle(t *testing.T) {
	m := mount(t)
	write(t, m+"/roles/ci", map[string]any{"installation_id": 7, "repository_ids": "11", "permissions": "contents=write"})
	write(t, m+"/roles/other", map[string]any{"installation_id": 7, "repository_ids": "11", "permissions": "contents=read"})
	a := setupActionsAuth(t, m)

	job, err := a.login(a.idToken(t, "fake-org/app", "refs/heads/main", "123456"))
	if err != nil {
		t.Fatalf("login: %v", err)
	}

	// Answers docs/DESIGN.md open question 1: what DisplayName the plugin sees.
	self, err := job.Auth().Token().LookupSelf()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("display_name for a JWT-auth token: %v", self.Data["display_name"])
	if dn, _ := self.Data["display_name"].(string); !strings.Contains(dn, "123456") {
		t.Errorf("display_name %q does not carry run_id", dn)
	}

	tok := mintedToken(t, read(t, job, m+"/token/ci"))
	if !tokenWorks(t, tok.Value) {
		t.Fatal("token should work during the job")
	}

	// Policy is the gate: the job cannot read a role it was not granted.
	if _, err := job.Logical().Read(m + "/token/other"); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Errorf("reading an ungranted role should be denied, got %v", err)
	}

	// Job ends: revoking the Vault token revokes its leases, which deletes the token at GitHub.
	if err := job.Auth().Token().RevokeSelf(""); err != nil {
		t.Fatal(err)
	}
	eventually(t, 15*time.Second, "GitHub token deleted when the job's Vault token is revoked", revoked(tok.Value))
}

func TestActionsLoginRejectsOtherRepoOrRef(t *testing.T) {
	m := mount(t)
	a := setupActionsAuth(t, m)
	for _, c := range []struct{ repo, ref string }{
		{"fake-org/evil", "refs/heads/main"},
		{"fake-org/app", "refs/heads/feature"},
	} {
		if _, err := a.login(a.idToken(t, c.repo, c.ref, "1")); err == nil {
			t.Errorf("login for %s@%s should be refused", c.repo, c.ref)
		}
	}

	// A token signed by some other issuer key must be refused too.
	stranger := &actions{mount: a.mount}
	stranger.key, _ = rsa.GenerateKey(rand.Reader, 2048)
	if _, err := stranger.login(stranger.idToken(t, "fake-org/app", "refs/heads/main", "1")); err == nil {
		t.Error("login with a token from an untrusted key should be refused")
	}
}
