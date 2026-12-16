package backend

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/vault/sdk/logical"

	"github.com/ashleyconnor/vault-plugin-secrets-github-app/internal/github"
)

type fakeGH struct {
	mu        sync.Mutex
	minted    []github.MintRequest
	revoked   []string
	verifyErr error
	mintErr   error
	revokeErr error
	n         int
	// grants overrides what an installation has granted the App; instErr
	// makes the lookup fail. Unlisted installations get defaultGrants.
	grants  map[int64]map[string]string
	instErr error
	// repos overrides which repositories an installation can reach; reposErr
	// makes the listing fail. Unlisted installations get defaultRepos.
	repos    map[int64][]github.Repository
	reposErr error
	// onMint runs inside MintToken, without the lock, before the token is
	// returned: tests use it to change state mid-request.
	onMint func()
	// accept, when set, lists the only App keys (PEM) GitHub accepts; others
	// get ErrAppJWTRejected. mintKeys records the key each mint was signed with.
	accept   map[string]bool
	mintKeys []string
	// accounts maps an account ID to its installation; lookups counts
	// InstallationForAccount calls. gone lists installations that answer 404.
	accounts map[int64]int64
	lookups  int
	gone     map[int64]bool
}

func (f *fakeGH) InstallationForAccount(_ context.Context, app github.App, account int64) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.rejects(app); err != nil {
		return 0, err
	}
	f.lookups++
	if id, ok := f.accounts[account]; ok {
		return id, nil
	}
	return 0, github.ErrInstallationNotFound
}

func (f *fakeGH) rejects(app github.App) error {
	if f.accept != nil && !f.accept[app.PrivateKeyPEM] {
		return fmt.Errorf("github mint failed: HTTP 401: A JSON web token could not be decoded: %w", github.ErrAppJWTRejected)
	}
	return nil
}

var defaultRepos = []github.Repository{
	{ID: 11, Name: "a", FullName: "fake-org/a"},
	{ID: 12, Name: "b", FullName: "fake-org/b"},
	{ID: 13, Name: "app", FullName: "fake-org/app"},
	{ID: 3000, Name: "deploy-target", FullName: "fake-org/deploy-target"},
}

func (f *fakeGH) InstallationRepositories(_ context.Context, app github.App, id int64) ([]github.Repository, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.rejects(app); err != nil {
		return nil, err
	}
	if f.reposErr != nil {
		return nil, f.reposErr
	}
	if r, ok := f.repos[id]; ok {
		return r, nil
	}
	return defaultRepos, nil
}

var defaultGrants = map[string]string{
	"contents": "write", "issues": "write", "pull_requests": "write",
	"deployments": "write", "metadata": "read",
}

func (f *fakeGH) InstallationPermissions(_ context.Context, app github.App, id int64) (map[string]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.rejects(app); err != nil {
		return nil, err
	}
	if f.instErr != nil {
		return nil, f.instErr
	}
	if g, ok := f.grants[id]; ok {
		return g, nil
	}
	return defaultGrants, nil
}

func (f *fakeGH) MintToken(_ context.Context, app github.App, r github.MintRequest) (*github.InstallationToken, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.mintErr != nil {
		return nil, f.mintErr
	}
	if err := f.rejects(app); err != nil {
		return nil, err
	}
	if f.gone[r.InstallationID] {
		return nil, fmt.Errorf("%w: github mint failed: HTTP 404: Not Found", github.ErrInstallationNotFound)
	}
	f.minted = append(f.minted, r)
	f.mintKeys = append(f.mintKeys, app.PrivateKeyPEM)
	f.n++
	tok := &github.InstallationToken{Token: fmt.Sprintf("ghs_fake%d", f.n), ExpiresAt: time.Now().Add(time.Hour), Permissions: r.Permissions}
	if hook := f.onMint; hook != nil {
		f.mu.Unlock()
		hook()
		f.mu.Lock()
	}
	return tok, nil
}
func (f *fakeGH) RevokeToken(_ context.Context, _, token string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.revokeErr != nil {
		return f.revokeErr
	}
	f.revoked = append(f.revoked, token)
	return nil
}
func (f *fakeGH) VerifyKey(_ context.Context, app github.App) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.verifyErr != nil {
		return f.verifyErr
	}
	return f.rejects(app)
}

func newKeyPEM(t *testing.T) string {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}))
}

func setup(t *testing.T) (*backend, logical.Storage, *fakeGH) {
	b, s, gh, _ := setupWithSystem(t)
	return b, s, gh
}

// setupWithSystem also returns the system view, so a test can set the
// entity the plugin will see for a caller.
func setupWithSystem(t *testing.T) (*backend, logical.Storage, *fakeGH, *logical.StaticSystemView) {
	t.Helper()
	gh := &fakeGH{}
	b := newBackend(gh)
	conf := logical.TestBackendConfig()
	sys := logical.TestSystemView()
	conf.System = sys
	conf.StorageView = &logical.InmemStorage{}
	if err := b.Setup(context.Background(), conf); err != nil {
		t.Fatal(err)
	}
	return b, conf.StorageView, gh, sys
}

func call(t *testing.T, b *backend, s logical.Storage, op logical.Operation, path string, data map[string]interface{}) (*logical.Response, error) {
	t.Helper()
	return b.HandleRequest(context.Background(), &logical.Request{Operation: op, Path: path, Data: data, Storage: s})
}

// must performs a request and fails the test on any error or error response.
func must(t *testing.T, b *backend, s logical.Storage, op logical.Operation, path string, data map[string]interface{}) *logical.Response {
	t.Helper()
	resp, err := call(t, b, s, op, path, data)
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("unexpected failure on %s: resp=%v err=%v", path, resp, err)
	}
	return resp
}

func configure(t *testing.T, b *backend, s logical.Storage) string {
	key := newKeyPEM(t)
	must(t, b, s, logical.UpdateOperation, "config", map[string]interface{}{"app_id": 42, "private_key": key, "trusted_auth_mounts": testAuthAccessor})
	return key
}

func TestConfigNeverReturnsKey(t *testing.T) {
	b, s, _ := setup(t)
	key := configure(t, b, s)
	resp := must(t, b, s, logical.ReadOperation, "config", nil)
	for k, v := range resp.Data {
		if str, ok := v.(string); ok && strings.Contains(str, "PRIVATE KEY") {
			t.Fatalf("field %s leaked the key", k)
		}
	}
	want, _ := github.KeyFingerprint(key)
	if resp.Data["private_key_fingerprint"] != want || want == "" {
		t.Fatalf("fingerprint = %v, want %v", resp.Data["private_key_fingerprint"], want)
	}
}

func TestConfigRejectsBadKey(t *testing.T) {
	b, s, _ := setup(t)
	resp, err := call(t, b, s, logical.UpdateOperation, "config", map[string]interface{}{"app_id": 1, "private_key": "nope"})
	if err != nil || resp == nil || !resp.IsError() {
		t.Fatalf("expected a validation error, got resp=%v err=%v", resp, err)
	}
}

func TestRoleValidation(t *testing.T) {
	b, s, _ := setup(t)
	cases := map[string]map[string]interface{}{
		"no permissions":      {"installation_id": 1, "repository_ids": "11"},
		"bad level":           {"installation_id": 1, "repository_ids": "11", "permissions": "contents=owner"},
		"no repos, no opt-in": {"installation_id": 1, "permissions": "contents=read"},
		"all + explicit":      {"installation_id": 1, "repository_ids": "11", "allow_all_repositories": true, "permissions": "contents=read"},
		"no installation":     {"repository_ids": "11", "permissions": "contents=read"},
	}
	for name, data := range cases {
		resp, err := call(t, b, s, logical.CreateOperation, "roles/r", data)
		if err != nil || resp == nil || !resp.IsError() {
			t.Errorf("%s: expected validation error, got resp=%v err=%v", name, resp, err)
		}
	}
	must(t, b, s, logical.CreateOperation, "roles/ok", map[string]interface{}{
		"installation_id": 1, "repository_ids": "11,12", "permissions": map[string]interface{}{"contents": "read", "issues": "write"}, "ttl": "2h"})
	resp := must(t, b, s, logical.ReadOperation, "roles/ok", nil)
	if resp.Data["ttl"] != int64(3600) {
		t.Errorf("ttl must clamp to 1h, got %v", resp.Data["ttl"])
	}
}

func TestTokenIssueAndRevoke(t *testing.T) {
	b, s, gh := setup(t)
	configure(t, b, s)
	must(t, b, s, logical.CreateOperation, "roles/ci", map[string]interface{}{
		"installation_id": 7, "repository_ids": "11,12", "permissions": "contents=read"})

	resp := must(t, b, s, logical.ReadOperation, "token/ci", nil)
	if got := gh.minted[0]; got.InstallationID != 7 || len(got.RepositoryIDs) != 2 || got.Permissions["contents"] != "read" {
		t.Fatalf("minted with wrong scope: %+v", got)
	}
	if resp.Secret == nil || resp.Secret.Renewable || resp.Secret.TTL > time.Hour {
		t.Fatalf("lease must be non-renewable and <= 1h: %+v", resp.Secret)
	}

	// Revoking the lease must delete the token at GitHub.
	rev := &logical.Request{Operation: logical.RevokeOperation, Storage: s, Secret: &logical.Secret{
		InternalData: map[string]interface{}{"secret_type": secretTypeToken, "token": resp.Secret.InternalData["token"]}}}
	if _, err := b.HandleRequest(context.Background(), rev); err != nil {
		t.Fatal(err)
	}
	if len(gh.revoked) != 1 || gh.revoked[0] != "ghs_fake1" {
		t.Fatalf("revoke not forwarded to GitHub: %v", gh.revoked)
	}
}

func TestTokenRenewIsRefused(t *testing.T) {
	b, s, _ := setup(t)
	configure(t, b, s)
	must(t, b, s, logical.CreateOperation, "roles/ci", map[string]interface{}{
		"installation_id": 7, "repository_ids": "11", "permissions": "contents=read"})
	resp := must(t, b, s, logical.ReadOperation, "token/ci", nil)
	ren := &logical.Request{Operation: logical.RenewOperation, Storage: s, Secret: &logical.Secret{
		InternalData: map[string]interface{}{"secret_type": secretTypeToken, "token": resp.Secret.InternalData["token"]}}}
	if r, err := b.HandleRequest(context.Background(), ren); err == nil && (r == nil || !r.IsError()) {
		t.Fatal("renewal must be refused: GitHub tokens cannot be extended")
	}
}

func TestTokenUnconfiguredAndUnknownRole(t *testing.T) {
	b, s, _ := setup(t)
	if _, err := call(t, b, s, logical.ReadOperation, "token/x", nil); err == nil {
		t.Fatal("expected an error when unconfigured")
	}
	configure(t, b, s)
	if resp, _ := call(t, b, s, logical.ReadOperation, "token/missing", nil); resp == nil || !resp.IsError() {
		t.Fatal("expected an error for an unknown role")
	}
}

func TestRotateVerifiesBeforePromoting(t *testing.T) {
	b, s, gh := setup(t)
	oldKey := configure(t, b, s)
	oldFP, _ := github.KeyFingerprint(oldKey)

	gh.verifyErr = errors.New("HTTP 401")
	resp, _ := call(t, b, s, logical.UpdateOperation, "config/rotate", map[string]interface{}{"private_key": newKeyPEM(t)})
	if resp == nil || !resp.IsError() {
		t.Fatal("rotation must fail when GitHub rejects the key")
	}
	cur := must(t, b, s, logical.ReadOperation, "config", nil)
	if cur.Data["private_key_fingerprint"] != oldFP {
		t.Fatal("a failed rotation must leave the old key in place")
	}

	gh.verifyErr = nil
	newKey := newKeyPEM(t)
	resp = must(t, b, s, logical.UpdateOperation, "config/rotate", map[string]interface{}{"private_key": newKey})
	newFP, _ := github.KeyFingerprint(newKey)
	if resp.Data["private_key_fingerprint"] != newFP || resp.Data["previous_private_key_fingerprint"] != oldFP || len(resp.Warnings) == 0 {
		t.Fatalf("unexpected rotate response: %+v", resp)
	}
}

func TestRoleWriteChecksInstallationGrants(t *testing.T) {
	b, s, gh := setup(t)
	base := map[string]interface{}{"installation_id": 7, "repository_ids": "11"}
	with := func(perms string) map[string]interface{} {
		d := map[string]interface{}{"permissions": perms}
		for k, v := range base {
			d[k] = v
		}
		return d
	}

	// Before config exists GitHub cannot be asked: saved, with a warning.
	resp := must(t, b, s, logical.CreateOperation, "roles/early", with("contents=read"))
	if resp == nil || len(resp.Warnings) == 0 {
		t.Fatalf("expected a not-checked warning, got %v", resp)
	}

	configure(t, b, s)
	gh.grants = map[int64]map[string]string{7: {"contents": "read", "metadata": "read"}}

	for perms, want := range map[string]string{
		"contents=write":   "contents=write (installation has read)",
		"repo_hooks=write": "repo_hooks=write (not granted to the installation)",
	} {
		resp, err := call(t, b, s, logical.CreateOperation, "roles/r", with(perms))
		if err != nil || resp == nil || !resp.IsError() || !strings.Contains(resp.Error().Error(), want) {
			t.Errorf("%s: want error containing %q, got resp=%v err=%v", perms, want, resp, err)
		}
	}
	if r, _ := getRole(context.Background(), s, "r"); r != nil {
		t.Fatal("a refused role must not be stored")
	}

	// Lower than granted is fine; no warning when the check ran.
	if resp := must(t, b, s, logical.CreateOperation, "roles/ok", with("contents=read")); resp != nil && len(resp.Warnings) > 0 {
		t.Errorf("unexpected warnings: %v", resp.Warnings)
	}

	// Unknown installation is refused.
	gh.instErr = fmt.Errorf("%w: installation 7", github.ErrInstallationNotFound)
	if resp, err := call(t, b, s, logical.CreateOperation, "roles/r", with("contents=read")); err != nil || resp == nil || !resp.IsError() {
		t.Fatalf("unknown installation should be refused, got resp=%v err=%v", resp, err)
	}
	// GitHub unreachable: saved with a warning.
	gh.instErr = errors.New("dial tcp: i/o timeout")
	resp = must(t, b, s, logical.CreateOperation, "roles/r", with("contents=read"))
	if resp == nil || len(resp.Warnings) == 0 {
		t.Fatalf("expected a not-checked warning, got %v", resp)
	}
}

func TestRoleWriteChecksInstallationRepositories(t *testing.T) {
	b, s, gh := setup(t)
	configure(t, b, s)
	gh.repos = map[int64][]github.Repository{7: {
		{ID: 943714310, Name: "plexy"}, {ID: 1166020596, Name: "instaboxd"},
	}}
	role := func(extra map[string]interface{}) map[string]interface{} {
		d := map[string]interface{}{"installation_id": 7, "permissions": "contents=read"}
		for k, v := range extra {
			d[k] = v
		}
		return d
	}

	// IDs the installation reaches: stored, no warning.
	resp := must(t, b, s, logical.CreateOperation, "roles/deps", role(map[string]interface{}{"repository_ids": "943714310,1166020596"}))
	if resp != nil && len(resp.Warnings) > 0 {
		t.Errorf("unexpected warnings: %v", resp.Warnings)
	}

	// IDs it can't reach are refused, and named in the error.
	for _, c := range []struct {
		data map[string]interface{}
		want string
	}{
		{map[string]interface{}{"repository_ids": "943714310,42"}, "repository_ids 42"},
		{map[string]interface{}{"repository_ids": "42"}, "repository_ids 42"},
	} {
		resp, err := call(t, b, s, logical.CreateOperation, "roles/bad", role(c.data))
		if err != nil || resp == nil || !resp.IsError() || !strings.Contains(resp.Error().Error(), c.want) {
			t.Errorf("%v: want error containing %q, got resp=%v err=%v", c.data, c.want, resp, err)
		}
	}
	if r, _ := getRole(context.Background(), s, "bad"); r != nil {
		t.Fatal("a refused role must not be stored")
	}

	// Names are not accepted: Vault ignores the unknown field, so a role
	// with only names has no repositories and is refused.
	resp, _ = call(t, b, s, logical.CreateOperation, "roles/byname", role(map[string]interface{}{"repositories": "plexy"}))
	if resp == nil || !resp.IsError() || !strings.Contains(resp.Error().Error(), "set repository_ids") {
		t.Fatalf("a names-only role should be refused, got %v", resp)
	}

	// caller_repository roles pin nothing, so nothing is listed.
	gh.reposErr = errors.New("should not be called")
	must(t, b, s, logical.CreateOperation, "roles/caller", role(map[string]interface{}{
		"caller_repository": true, "bound_repository_owner_ids": "1"}))

	// GitHub unreachable: saved, with a warning.
	resp = must(t, b, s, logical.CreateOperation, "roles/later", role(map[string]interface{}{"repository_ids": "943714310"}))
	if resp == nil || len(resp.Warnings) == 0 || !strings.Contains(resp.Warnings[0], "not checked") {
		t.Fatalf("expected a not-checked warning, got %v", resp)
	}
}

func TestTokenSHA256MatchesGitHubAuditFormat(t *testing.T) {
	b, s, _ := setup(t)
	configure(t, b, s)
	must(t, b, s, logical.CreateOperation, "roles/ci", map[string]interface{}{
		"installation_id": 7, "repository_ids": "11", "permissions": "contents=read"})
	resp := must(t, b, s, logical.ReadOperation, "token/ci", nil)
	// echo -n ghs_fake1 | openssl dgst -sha256 -binary | base64
	if got, want := resp.Data["token_sha256"], "QKCE68tF0qscnYPYbItKa9ZLpEB6cdpmaacWVW87NdI="; got != want {
		t.Fatalf("token_sha256 = %v, want %v", got, want)
	}
}
