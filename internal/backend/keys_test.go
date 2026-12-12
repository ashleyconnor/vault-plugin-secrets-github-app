package backend

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/hashicorp/vault/sdk/logical"

	"github.com/ashleyconnor/vault-plugin-secrets-github-app/internal/github"
)

func keyID(t *testing.T, pemKey string) string {
	t.Helper()
	id, err := github.KeyID(pemKey)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func listedKeys(t *testing.T, b *backend, s logical.Storage) []string {
	t.Helper()
	resp := must(t, b, s, logical.ListOperation, "config/keys/", nil)
	keys, _ := resp.Data["keys"].([]string)
	return keys
}

func TestKeysAddPromoteRemove(t *testing.T) {
	b, s, gh := setup(t)
	k1 := configure(t, b, s)
	k2, k3 := newKeyPEM(t), newKeyPEM(t)
	id1, id2, id3 := keyID(t, k1), keyID(t, k2), keyID(t, k3)
	gh.accept = map[string]bool{k1: true, k2: true}

	// A key GitHub doesn't hold is refused.
	if resp, _ := call(t, b, s, logical.UpdateOperation, "config/keys", map[string]interface{}{"private_key": k3}); resp == nil || !resp.IsError() {
		t.Fatalf("adding a key GitHub rejects must fail: %v", resp)
	}
	must(t, b, s, logical.UpdateOperation, "config/keys", map[string]interface{}{"private_key": k2})
	if resp, _ := call(t, b, s, logical.UpdateOperation, "config/keys", map[string]interface{}{"private_key": k2}); resp == nil || !resp.IsError() {
		t.Fatal("adding the same key twice must fail")
	}
	if got := strings.Join(listedKeys(t, b, s), ","); got != id1+","+id2 {
		t.Fatalf("keys = %s, want %s,%s", got, id1, id2)
	}

	gh.accept[k3] = true
	must(t, b, s, logical.UpdateOperation, "config/keys", map[string]interface{}{"private_key": k3, "primary": true})
	must(t, b, s, logical.UpdateOperation, "config/keys/"+id2+"/promote", nil)
	if got := strings.Join(listedKeys(t, b, s), ","); got != id2+","+id3+","+id1 {
		t.Fatalf("after promote keys = %s", got)
	}

	// Reads show IDs and fingerprints, never key material.
	resp := must(t, b, s, logical.ReadOperation, "config/keys", nil)
	if strings.Contains(fmt.Sprint(resp.Data), "PRIVATE KEY") {
		t.Fatal("config/keys leaked a private key")
	}
	one := must(t, b, s, logical.ReadOperation, "config/keys/"+id2, nil)
	fp2, _ := github.KeyFingerprint(k2)
	if one.Data["fingerprint"] != fp2 || one.Data["primary"] != true {
		t.Fatalf("key read = %v", one.Data)
	}
	cfg := must(t, b, s, logical.ReadOperation, "config", nil)
	if cfg.Data["private_key_fingerprint"] != fp2 {
		t.Fatal("config's fingerprint must be the primary's")
	}

	must(t, b, s, logical.DeleteOperation, "config/keys/"+id2, nil)
	must(t, b, s, logical.DeleteOperation, "config/keys/"+id1, nil)
	if got := strings.Join(listedKeys(t, b, s), ","); got != id3 {
		t.Fatalf("after removals keys = %s", got)
	}
	if resp, _ := call(t, b, s, logical.DeleteOperation, "config/keys/"+id3, nil); resp == nil || !resp.IsError() {
		t.Fatal("removing the last key must fail")
	}
}

func TestMintFallsBackToAnotherKey(t *testing.T) {
	b, s, gh := setup(t)
	configure(t, b, s) // its key is not in gh.accept, as if deleted at GitHub
	good := newKeyPEM(t)
	gh.accept = map[string]bool{good: true}
	must(t, b, s, logical.UpdateOperation, "config/keys", map[string]interface{}{"private_key": good})

	// The primary was deleted at GitHub: role checks and mints use the next key.
	must(t, b, s, logical.CreateOperation, "roles/ci", map[string]interface{}{
		"installation_id": 7, "repository_ids": "11", "permissions": "contents=read"})
	must(t, b, s, logical.ReadOperation, "token/ci", nil)
	if len(gh.mintKeys) != 1 || gh.mintKeys[0] != good {
		t.Fatal("mint was not signed with the key GitHub accepts")
	}

	// With no key accepted, the 401 is returned.
	delete(gh.accept, good)
	gh.accept[newKeyPEM(t)] = true
	if _, err := call(t, b, s, logical.ReadOperation, "token/ci", nil); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected the 401 when every key is rejected, got %v", err)
	}
}

func TestConfigKeyReplacesAllKeys(t *testing.T) {
	b, s, _ := setup(t)
	configure(t, b, s)
	must(t, b, s, logical.UpdateOperation, "config/keys", map[string]interface{}{"private_key": newKeyPEM(t)})
	k := newKeyPEM(t)
	must(t, b, s, logical.UpdateOperation, "config", map[string]interface{}{"private_key": k})
	if got := listedKeys(t, b, s); len(got) != 1 || got[0] != keyID(t, k) {
		t.Fatalf("config private_key must replace every key, got %v", got)
	}
}

func TestRotateKeepsOldKey(t *testing.T) {
	b, s, _ := setup(t)
	oldKey := configure(t, b, s)
	newKey := newKeyPEM(t)
	resp := must(t, b, s, logical.UpdateOperation, "config/rotate", map[string]interface{}{"private_key": newKey})
	if resp.Data["key_id"] != keyID(t, newKey) || resp.Data["previous_key_id"] != keyID(t, oldKey) {
		t.Fatalf("rotate response = %v", resp.Data)
	}
	if got := strings.Join(listedKeys(t, b, s), ","); got != keyID(t, newKey)+","+keyID(t, oldKey) {
		t.Fatalf("after rotate keys = %s", got)
	}
}

// A config written by an older build has only private_key.
func TestOldConfigHasOneKey(t *testing.T) {
	b, s, _ := setup(t)
	k := newKeyPEM(t)
	entry, _ := logical.StorageEntryJSON(storageConfig, map[string]interface{}{"app_id": 42, "private_key": k})
	if err := s.Put(context.Background(), entry); err != nil {
		t.Fatal(err)
	}
	if got := listedKeys(t, b, s); len(got) != 1 || got[0] != keyID(t, k) {
		t.Fatalf("keys = %v", got)
	}
}
