package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/vault/sdk/logical"
)

type fakeGH struct {
	minted    []MintRequest
	revoked   []string
	verifyErr error
	mintErr   error
}

func (f *fakeGH) MintToken(_ context.Context, _ App, r MintRequest) (*InstallationToken, error) {
	if f.mintErr != nil {
		return nil, f.mintErr
	}
	f.minted = append(f.minted, r)
	return &InstallationToken{Token: "ghs_fake", ExpiresAt: time.Now().Add(time.Hour), Permissions: r.Permissions}, nil
}
func (f *fakeGH) RevokeToken(_ context.Context, _, token string) error {
	f.revoked = append(f.revoked, token)
	return nil
}
func (f *fakeGH) VerifyKey(context.Context, App) error { return f.verifyErr }

func newKeyPEM(t *testing.T) string {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}))
}

func setup(t *testing.T) (*backend, logical.Storage, *fakeGH) {
	t.Helper()
	gh := &fakeGH{}
	b := newBackend(gh)
	conf := logical.TestBackendConfig()
	conf.StorageView = &logical.InmemStorage{}
	if err := b.Setup(context.Background(), conf); err != nil {
		t.Fatal(err)
	}
	return b, conf.StorageView, gh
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
	must(t, b, s, logical.UpdateOperation, "config", map[string]interface{}{"app_id": 42, "private_key": key})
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
	want, _ := keyFingerprint(key)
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
		"no permissions":      {"installation_id": 1, "repositories": "a"},
		"bad level":           {"installation_id": 1, "repositories": "a", "permissions": "contents=owner"},
		"no repos, no opt-in": {"installation_id": 1, "permissions": "contents=read"},
		"all + explicit":      {"installation_id": 1, "repositories": "a", "allow_all_repositories": true, "permissions": "contents=read"},
		"no installation":     {"repositories": "a", "permissions": "contents=read"},
	}
	for name, data := range cases {
		resp, err := call(t, b, s, logical.CreateOperation, "roles/r", data)
		if err != nil || resp == nil || !resp.IsError() {
			t.Errorf("%s: expected validation error, got resp=%v err=%v", name, resp, err)
		}
	}
	must(t, b, s, logical.CreateOperation, "roles/ok", map[string]interface{}{
		"installation_id": 1, "repositories": "a,b", "permissions": map[string]interface{}{"contents": "read", "issues": "write"}, "ttl": "2h"})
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
	if len(gh.revoked) != 1 || gh.revoked[0] != "ghs_fake" {
		t.Fatalf("revoke not forwarded to GitHub: %v", gh.revoked)
	}
}

func TestTokenRenewIsRefused(t *testing.T) {
	b, s, _ := setup(t)
	configure(t, b, s)
	must(t, b, s, logical.CreateOperation, "roles/ci", map[string]interface{}{
		"installation_id": 7, "repositories": "a", "permissions": "contents=read"})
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
	oldFP, _ := keyFingerprint(oldKey)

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
	newFP, _ := keyFingerprint(newKey)
	if resp.Data["private_key_fingerprint"] != newFP || resp.Data["previous_private_key_fingerprint"] != oldFP || len(resp.Warnings) == 0 {
		t.Fatalf("unexpected rotate response: %+v", resp)
	}
}
