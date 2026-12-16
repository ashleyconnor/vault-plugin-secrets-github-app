//go:build integration

package integration

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

// tokenWorks asks the fake whether an installation token is still accepted,
// the same check scripts/revocation runs against real GitHub.
func tokenWorks(t *testing.T, token string) bool {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, gh.URL+"/installation/repositories", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func TestMintUsesRoleScope(t *testing.T) {
	m := mount(t)
	write(t, m+"/roles/ci", map[string]any{
		"installation_id": 7,
		"repository_ids":  "11,12",
		"permissions":     map[string]any{"contents": "read", "pull_requests": "write"},
	})

	s := read(t, vc, m+"/token/ci")
	tok := mintedToken(t, s)
	if tok.InstallationID != 7 {
		t.Errorf("installation = %d, want 7", tok.InstallationID)
	}
	if fmt.Sprint(tok.RepositoryIDs) != "[11 12]" || len(tok.Repositories) != 0 {
		t.Errorf("repository_ids = %v, repositories = %v", tok.RepositoryIDs, tok.Repositories)
	}
	if tok.Permissions["contents"] != "read" || tok.Permissions["pull_requests"] != "write" || len(tok.Permissions) != 2 {
		t.Errorf("permissions = %v", tok.Permissions)
	}
	if s.LeaseID == "" || s.Renewable || s.LeaseDuration <= 0 || s.LeaseDuration > 3600 {
		t.Errorf("lease must exist, be non-renewable and <= 1h: id=%q renewable=%v ttl=%d", s.LeaseID, s.Renewable, s.LeaseDuration)
	}
	if !tokenWorks(t, tok.Value) {
		t.Error("fresh token should work")
	}
}

func TestLeaseRevokeDeletesToken(t *testing.T) {
	m := mount(t)
	write(t, m+"/roles/ci", map[string]any{"installation_id": 7, "repository_ids": "11", "permissions": "contents=read"})
	s := read(t, vc, m+"/token/ci")
	tok := mintedToken(t, s)

	if err := vc.Sys().RevokeWithContext(context.Background(), s.LeaseID); err != nil {
		t.Fatal(err)
	}
	eventually(t, 10*time.Second, "GitHub to see the revoke", revoked(tok.Value))
	if tokenWorks(t, tok.Value) {
		t.Error("token still works after the lease was revoked")
	}
}

func TestRevokePrefixDeletesEveryToken(t *testing.T) {
	m := mount(t)
	write(t, m+"/roles/ci", map[string]any{"installation_id": 7, "repository_ids": "11", "permissions": "contents=read"})
	a := mintedToken(t, read(t, vc, m+"/token/ci"))
	b := mintedToken(t, read(t, vc, m+"/token/ci"))

	if err := vc.Sys().RevokePrefixWithContext(context.Background(), m+"/token/ci"); err != nil {
		t.Fatal(err)
	}
	eventually(t, 10*time.Second, "both tokens revoked", func() bool { return revoked(a.Value)() && revoked(b.Value)() })
}

func TestLeaseExpiryDeletesToken(t *testing.T) {
	m := mount(t)
	write(t, m+"/roles/short", map[string]any{
		"installation_id": 7, "repository_ids": "11", "permissions": "contents=read", "ttl": "3s"})
	s := read(t, vc, m+"/token/short")
	if s.LeaseDuration > 3 {
		t.Fatalf("lease ttl = %d, want <= 3", s.LeaseDuration)
	}
	tok := mintedToken(t, s)
	eventually(t, 30*time.Second, "Vault to revoke the expired lease", revoked(tok.Value))
}

// A failed revoke must leave the lease in place so Vault keeps trying; the
// token must not be forgotten while it still works at GitHub.
func TestFailedRevokeKeepsLease(t *testing.T) {
	m := mount(t)
	write(t, m+"/roles/ci", map[string]any{"installation_id": 7, "repository_ids": "11", "permissions": "contents=read"})
	s := read(t, vc, m+"/token/ci")
	tok := mintedToken(t, s)

	gh.FailNextRevokes(1)
	if err := vc.Sys().RevokeWithContext(context.Background(), s.LeaseID); err == nil {
		t.Fatal("revoke should report GitHub's failure")
	}
	if !tokenWorks(t, tok.Value) {
		t.Fatal("token should still work after a failed revoke")
	}
	if _, err := vc.Sys().LookupWithContext(context.Background(), s.LeaseID); err != nil {
		t.Fatalf("lease was dropped after a failed revoke: %v", err)
	}

	if err := vc.Sys().RevokeWithContext(context.Background(), s.LeaseID); err != nil {
		t.Fatalf("second revoke: %v", err)
	}
	eventually(t, 10*time.Second, "revoke on retry", revoked(tok.Value))
}

func TestMintFailureSurfaces(t *testing.T) {
	m := mount(t)
	write(t, m+"/roles/ci", map[string]any{"installation_id": 7, "repository_ids": "11", "permissions": "contents=read"})
	before := len(gh.Tokens())
	gh.FailNextMints(1)
	if _, err := vc.Logical().ReadWithContext(context.Background(), m+"/token/ci"); err == nil {
		t.Fatal("a GitHub 500 on mint should fail the read")
	}
	if len(gh.Tokens()) != before {
		t.Fatal("no token should have been issued")
	}
}

func TestWrongKeyIsRejectedByGitHub(t *testing.T) {
	m := mount(t)
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	write(t, m+"/config", map[string]any{"private_key": keyPEM(other)})
	write(t, m+"/roles/ci", map[string]any{"installation_id": 7, "repository_ids": "11", "permissions": "contents=read"})
	_, err := vc.Logical().ReadWithContext(context.Background(), m+"/token/ci")
	if err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("mint with a key GitHub does not hold should fail with 401, got %v", err)
	}
}

func TestRotateVerifiesWithGitHub(t *testing.T) {
	m := mount(t)
	newKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	ctx := context.Background()

	// GitHub does not know the new key yet: rotation must refuse and keep the old key.
	before := read(t, vc, m+"/config").Data["private_key_fingerprint"]
	if s, err := vc.Logical().WriteWithContext(ctx, m+"/config/rotate", map[string]any{"private_key": keyPEM(newKey)}); err == nil {
		t.Fatalf("rotate to an unknown key should fail, got %v", s)
	}
	if after := read(t, vc, m+"/config").Data["private_key_fingerprint"]; after != before {
		t.Fatal("fingerprint changed after a refused rotation")
	}

	// Upload the key to the App, then rotate.
	gh.AddKey(&newKey.PublicKey)
	write(t, m+"/config/rotate", map[string]any{"private_key": keyPEM(newKey)})
	if after := read(t, vc, m+"/config").Data["private_key_fingerprint"]; after == before {
		t.Fatal("fingerprint did not change after rotation")
	}
	write(t, m+"/roles/ci", map[string]any{"installation_id": 7, "repository_ids": "11", "permissions": "contents=read"})
	mintedToken(t, read(t, vc, m+"/token/ci"))
}

// The primary key is one GitHub doesn't hold (as if deleted in the App
// settings first): mints fall back to the second key until it is promoted.
func TestMintFallsBackToSecondKey(t *testing.T) {
	m := mount(t)
	unknown, _ := rsa.GenerateKey(rand.Reader, 2048)
	write(t, m+"/config", map[string]any{"private_key": keyPEM(unknown)})
	write(t, m+"/config/keys", map[string]any{"private_key": keyPEM(appKey)})

	write(t, m+"/roles/ci", map[string]any{"installation_id": 7, "repository_ids": "11", "permissions": "contents=read"})
	mintedToken(t, read(t, vc, m+"/token/ci"))

	ids, err := vc.Logical().List(m + "/config/keys")
	if err != nil || ids == nil {
		t.Fatalf("list keys: %v", err)
	}
	keys := ids.Data["keys"].([]any)
	if len(keys) != 2 {
		t.Fatalf("keys = %v", keys)
	}
	write(t, m+"/config/keys/"+keys[1].(string)+"/promote", nil)
	if _, err := vc.Logical().Delete(m + "/config/keys/" + keys[0].(string)); err != nil {
		t.Fatalf("delete the unknown key: %v", err)
	}
	mintedToken(t, read(t, vc, m+"/token/ci"))
}

// installation_lookup finds the installation by account ID, and follows a
// reinstall, which gives the account a new installation ID.
func TestInstallationLookupFollowsReinstall(t *testing.T) {
	m := mount(t)
	gh.SetAccount(21, 5001)
	write(t, m+"/roles/org", map[string]any{
		"installation_lookup": true, "installation_owner_id": 5001, "repository_ids": "11", "permissions": "contents=read"})
	if got := mintedToken(t, read(t, vc, m+"/token/org")).InstallationID; got != 21 {
		t.Fatalf("minted from installation %d, want 21", got)
	}

	gh.SetInstallation(21, nil) // uninstalled
	gh.SetAccount(22, 5001)     // and installed again
	if got := mintedToken(t, read(t, vc, m+"/token/org")).InstallationID; got != 22 {
		t.Fatalf("after reinstall minted from installation %d, want 22", got)
	}

	// A pinned role fails closed on the same reinstall.
	write(t, m+"/roles/pinned", map[string]any{"installation_id": 22, "repository_ids": "11", "permissions": "contents=read"})
	gh.SetInstallation(22, nil)
	if _, err := vc.Logical().Read(m + "/token/pinned"); err == nil {
		t.Fatal("a pinned role must fail once its installation is gone")
	}
}
