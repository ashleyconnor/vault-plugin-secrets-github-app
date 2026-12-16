package backend

import (
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/vault/sdk/logical"
)

func TestInstallationLookupValidation(t *testing.T) {
	b, s, _ := setup(t)
	cases := map[string]map[string]interface{}{
		"both":                   {"installation_id": 7, "installation_lookup": true, "installation_owner_id": 1000, "repository_ids": "11"},
		"lookup without owner":   {"installation_lookup": true, "repository_ids": "11"},
		"owner without lookup":   {"installation_id": 7, "installation_owner_id": 1000, "repository_ids": "11"},
		"caller role with owner": {"installation_lookup": true, "installation_owner_id": 1000, "caller_repository": true, "bound_repository_owner_ids": "1000"},
		"neither":                {"repository_ids": "11"},
	}
	for name, data := range cases {
		data["permissions"] = "contents=read"
		if resp, err := call(t, b, s, logical.CreateOperation, "roles/r", data); !isErr(resp, err) {
			t.Errorf("%s: expected a validation error", name)
		}
	}
}

func TestInstallationLookupFixedRepos(t *testing.T) {
	b, s, gh := setup(t)
	configure(t, b, s)
	gh.accounts = map[int64]int64{1000: 7}
	role := map[string]interface{}{"installation_lookup": true, "installation_owner_id": 1000, "repository_ids": "11", "permissions": "contents=read"}

	// Checked against the looked-up installation when written.
	must(t, b, s, logical.CreateOperation, "roles/ci", role)
	role["installation_owner_id"] = 9999
	if resp, err := call(t, b, s, logical.CreateOperation, "roles/other", role); !strings.Contains(errText(resp, err), "not installed on account 9999") {
		t.Fatalf("unknown account: %v", errText(resp, err))
	}

	lookups := gh.lookups
	must(t, b, s, logical.ReadOperation, "token/ci", nil)
	must(t, b, s, logical.ReadOperation, "token/ci", nil)
	if gh.minted[0].InstallationID != 7 || gh.minted[1].InstallationID != 7 {
		t.Fatalf("minted from %+v", gh.minted)
	}
	if gh.lookups != lookups {
		t.Fatalf("mints should reuse the lookup from the role write, got %d more lookups", gh.lookups-lookups)
	}

	// Reinstalled: the cached installation answers 404, so it is looked up again once.
	gh.gone = map[int64]bool{7: true}
	gh.accounts[1000] = 8
	must(t, b, s, logical.ReadOperation, "token/ci", nil)
	if last := gh.minted[len(gh.minted)-1]; last.InstallationID != 8 || gh.lookups != lookups+1 {
		t.Fatalf("after reinstall minted from %d with %d lookups", last.InstallationID, gh.lookups)
	}

	// Uninstalled: refused with the account named.
	delete(gh.accounts, 1000)
	gh.gone[8] = true
	if _, err := call(t, b, s, logical.ReadOperation, "token/ci", nil); err == nil || !strings.Contains(err.Error(), "not installed on account 1000") {
		t.Fatalf("uninstalled: %v", err)
	}
}

func TestInstallationLookupCallerOwner(t *testing.T) {
	b, s, gh, sys := setupWithSystem(t)
	configure(t, b, s)
	gh.accounts = map[int64]int64{testOwnerID: 42}
	resp := must(t, b, s, logical.CreateOperation, "roles/ci", map[string]interface{}{
		"installation_lookup": true, "caller_repository": true, "bound_repository_owner_ids": testOwnerID, "permissions": "contents=read"})
	if len(resp.Warnings) == 0 {
		t.Fatal("a caller lookup role can't be checked when written; expected a warning")
	}
	ent, dn := asRun(sys, "555", actionsClaims())
	if resp, err := callAs(t, b, s, ent, dn, logical.ReadOperation, "token/ci", nil); isErr(resp, err) {
		t.Fatal(errText(resp, err))
	}
	if got := gh.minted[0]; got.InstallationID != 42 || len(got.RepositoryIDs) != 1 || got.RepositoryIDs[0] != testRepoID {
		t.Fatalf("minted %+v", got)
	}

	// Another owner is stopped by bound_repository_owner_ids before any lookup.
	other := actionsClaims()
	other["repository_owner_id"] = "1001"
	ent, dn = asRun(sys, "556", other)
	if resp, err := callAs(t, b, s, ent, dn, logical.ReadOperation, "token/ci", nil); !isErr(resp, err) || gh.lookups != 1 {
		t.Fatalf("other owner: %v, lookups %d", errText(resp, err), gh.lookups)
	}
}

func TestTTLDefaultsToMount(t *testing.T) {
	b, s, _, sys := setupWithSystem(t)
	configure(t, b, s)
	sys.DefaultLeaseTTLVal = 20 * time.Minute
	must(t, b, s, logical.CreateOperation, "roles/ci", map[string]interface{}{
		"installation_id": 7, "repository_ids": "11", "permissions": "contents=read"})
	if got := must(t, b, s, logical.ReadOperation, "roles/ci", nil).Data["ttl"]; got != int64(0) {
		t.Fatalf("unset ttl stored as %v, want 0", got)
	}
	if ttl := must(t, b, s, logical.ReadOperation, "token/ci", nil).Secret.TTL; ttl != 20*time.Minute {
		t.Fatalf("lease ttl %v, want the mount default", ttl)
	}
	sys.DefaultLeaseTTLVal = 24 * time.Hour
	if ttl := must(t, b, s, logical.ReadOperation, "token/ci", nil).Secret.TTL; ttl > time.Hour {
		t.Fatalf("lease ttl %v must stay within GitHub's hour", ttl)
	}
	must(t, b, s, logical.UpdateOperation, "roles/ci", map[string]interface{}{"ttl": "5m"})
	if ttl := must(t, b, s, logical.ReadOperation, "token/ci", nil).Secret.TTL; ttl != 5*time.Minute {
		t.Fatalf("explicit role ttl: %v", ttl)
	}
}
