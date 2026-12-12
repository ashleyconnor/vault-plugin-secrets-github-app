package backend

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/vault/sdk/logical"
)

const (
	testOwnerID = 1000
	testRepoID  = 2000
	// testAuthAccessor is the JWT auth mount the tests' callers log in through.
	testAuthAccessor = "auth_jwt_1"
)

// actionsClaims is the alias metadata JWT auth would set from claim_mappings.
func actionsClaims() map[string]string {
	return map[string]string{
		"iss":                 "https://token.actions.githubusercontent.com",
		"sub":                 "repo:acme/app:ref:refs/heads/main",
		"repository":          "acme/app",
		"repository_id":       "2000",
		"repository_owner_id": "1000",
	}
}

// asRun makes the system view report an Actions caller for run runID, and
// returns a request template carrying that caller's identity.
func asRun(sys *logical.StaticSystemView, runID string, claims map[string]string) (entityID, displayName string) {
	entityID = "ent-" + runID
	sys.EntityVal = &logical.Entity{ID: entityID, Aliases: []*logical.Alias{
		{MountType: "userpass", Name: "someone"},
		{MountType: "jwt", MountAccessor: testAuthAccessor, Name: runID, Metadata: claims},
	}}
	// Vault prefixes the alias name with the auth mount path.
	return entityID, "jwt-github-actions-" + runID
}

func callAs(t *testing.T, b *backend, s logical.Storage, entityID, dn string, op logical.Operation, path string, data map[string]interface{}) (*logical.Response, error) {
	t.Helper()
	return b.HandleRequest(context.Background(), &logical.Request{
		Operation: op, Path: path, Data: data, Storage: s, EntityID: entityID, DisplayName: dn,
	})
}

func isErr(resp *logical.Response, err error) bool {
	return err != nil || (resp != nil && resp.IsError())
}

func errText(resp *logical.Response, err error) string {
	if err != nil {
		return err.Error()
	}
	if resp != nil && resp.IsError() {
		return resp.Error().Error()
	}
	return ""
}

func TestResolveCallerStripsMountPrefix(t *testing.T) {
	b, _, _, sys := setupWithSystem(t)
	ent, dn := asRun(sys, "987654", actionsClaims())
	c := b.resolveCaller(context.Background(), &logical.Request{EntityID: ent, DisplayName: dn}, []string{testAuthAccessor})
	if c.RunID != "987654" {
		t.Fatalf("run_id = %q, want 987654 (display name %q)", c.RunID, dn)
	}
	if c.claim("repository_id") != "2000" {
		t.Fatalf("claims not read from the alias: %v", c.Claims)
	}

	// No entity, or no JWT alias: no run and no claims. The display name is
	// never parsed, so other auth methods cannot be mistaken for a run.
	sys.EntityVal = nil
	c = b.resolveCaller(context.Background(), &logical.Request{EntityID: "x", DisplayName: "userpass-bob-123"}, []string{testAuthAccessor})
	if c.RunID != "" || c.hasJWTIdentity() {
		t.Fatalf("non-JWT caller got run %q claims %v", c.RunID, c.Claims)
	}
}

func TestCallerRepositoryRoleValidation(t *testing.T) {
	b, s, _ := setup(t)
	bad := map[string]map[string]interface{}{
		"no owner bound": {"installation_id": 1, "caller_repository": true, "permissions": "contents=read"},
		"with repos": {"installation_id": 1, "caller_repository": true, "bound_repository_owner_ids": "1",
			"repository_ids": "11", "permissions": "contents=read"},
		"with all": {"installation_id": 1, "caller_repository": true, "bound_repository_owner_ids": "1",
			"allow_all_repositories": true, "permissions": "contents=read"},
	}
	for name, data := range bad {
		if resp, err := call(t, b, s, logical.CreateOperation, "roles/r", data); !isErr(resp, err) {
			t.Errorf("%s: expected a validation error", name)
		}
	}
	must(t, b, s, logical.CreateOperation, "roles/self", map[string]interface{}{
		"installation_id": 1, "caller_repository": true, "bound_repository_owner_ids": "1000", "permissions": "contents=read"})
	r := must(t, b, s, logical.ReadOperation, "roles/self", nil)
	if r.Data["caller_repository"] != true {
		t.Fatalf("role read: %v", r.Data)
	}
}

func TestCallerRepositoryMintsForCallerRepoOnly(t *testing.T) {
	b, s, gh, sys := setupWithSystem(t)
	configure(t, b, s)
	must(t, b, s, logical.CreateOperation, "roles/self", map[string]interface{}{
		"installation_id": 7, "caller_repository": true, "bound_repository_owner_ids": "1000", "permissions": "contents=write"})

	ent, dn := asRun(sys, "55", actionsClaims())
	resp, err := callAs(t, b, s, ent, dn, logical.ReadOperation, "token/self", nil)
	if isErr(resp, err) {
		t.Fatalf("mint: %s", errText(resp, err))
	}
	got := gh.minted[len(gh.minted)-1]
	if len(got.RepositoryIDs) != 1 || got.RepositoryIDs[0] != testRepoID {
		t.Fatalf("token not limited to the caller's repo: %+v", got)
	}

	// Other owner: refused.
	other := actionsClaims()
	other["repository_owner_id"] = "1"
	ent, dn = asRun(sys, "56", other)
	resp, err = callAs(t, b, s, ent, dn, logical.ReadOperation, "token/self", nil)
	if !isErr(resp, err) || !strings.Contains(errText(resp, err), "repository_owner_id") {
		t.Fatalf("other owner should be refused, got %q", errText(resp, err))
	}

	// Dot-prefixed repository: refused.
	dot := actionsClaims()
	dot["repository"] = "acme/.github"
	ent, dn = asRun(sys, "57", dot)
	resp, err = callAs(t, b, s, ent, dn, logical.ReadOperation, "token/self", nil)
	if !isErr(resp, err) || !strings.Contains(errText(resp, err), "dot-prefixed") {
		t.Fatalf("dot repo should be refused, got %q", errText(resp, err))
	}

	// Missing claim mapping: refused, and the error says what to map.
	missing := actionsClaims()
	delete(missing, "repository_id")
	ent, dn = asRun(sys, "58", missing)
	resp, err = callAs(t, b, s, ent, dn, logical.ReadOperation, "token/self", nil)
	if !isErr(resp, err) || !strings.Contains(errText(resp, err), "claim_mappings") {
		t.Fatalf("missing claim should be refused with a hint, got %q", errText(resp, err))
	}

	// A caller with no JWT identity (e.g. root): refused.
	sys.EntityVal = nil
	if resp, err := call(t, b, s, logical.ReadOperation, "token/self", nil); !isErr(resp, err) {
		t.Fatal("caller-bound role must refuse a caller without a GitHub identity")
	}
}

func TestBoundRepositoryIDs(t *testing.T) {
	b, s, _, sys := setupWithSystem(t)
	configure(t, b, s)
	must(t, b, s, logical.CreateOperation, "roles/deploy", map[string]interface{}{
		"installation_id": 7, "repository_ids": "3000", "bound_repository_ids": "2000", "permissions": "deployments=write"})
	ent, dn := asRun(sys, "1", actionsClaims())
	if resp, err := callAs(t, b, s, ent, dn, logical.ReadOperation, "token/deploy", nil); isErr(resp, err) {
		t.Fatalf("bound repo should be allowed: %s", errText(resp, err))
	}
	// Same name, different ID: a recreated or transferred repo does not inherit.
	renamed := actionsClaims()
	renamed["repository_id"] = "2001"
	ent, dn = asRun(sys, "2", renamed)
	if resp, err := callAs(t, b, s, ent, dn, logical.ReadOperation, "token/deploy", nil); !isErr(resp, err) {
		t.Fatal("a repo with the same name but another ID must be refused")
	}
}

func TestBoundSubjectsFormatMismatch(t *testing.T) {
	cases := []struct {
		sub, pattern, want string
	}{
		{"repo:acme@1000/app@2000:ref:refs/heads/main", "repo:acme/app:*", "immutable"},
		{"repo:acme/app:ref:refs/heads/main", "repo:acme@1000/app@2000:*", "not opted in"},
		{"repo:acme/other:ref:refs/heads/main", "repo:acme/app:*", "does not match"},
	}
	for _, c := range cases {
		err := matchSubject(c.sub, []string{c.pattern})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("sub %q vs %q: got %v, want error containing %q", c.sub, c.pattern, err, c.want)
		}
	}
	if err := matchSubject("repo:acme@1000/app@2000:ref:refs/heads/main", []string{"repo:acme@1000/app@2000:ref:refs/heads/*"}); err != nil {
		t.Errorf("immutable pattern should match: %v", err)
	}
}

func TestIssuerAllowlist(t *testing.T) {
	b, s, _, sys := setupWithSystem(t)
	configure(t, b, s)
	must(t, b, s, logical.CreateOperation, "roles/ci", map[string]interface{}{
		"installation_id": 7, "repository_ids": "13", "permissions": "contents=read"})
	must(t, b, s, logical.UpdateOperation, "config", map[string]interface{}{
		"trusted_issuers": "https://token.actions.githubusercontent.com/acme"})

	ent, dn := asRun(sys, "1", actionsClaims())
	resp, err := callAs(t, b, s, ent, dn, logical.ReadOperation, "token/ci", nil)
	if !isErr(resp, err) || !strings.Contains(errText(resp, err), "trusted_issuers") {
		t.Fatalf("unlisted issuer should be refused, got %q", errText(resp, err))
	}
	// The check runs before the role is read: an unknown role gives the same answer.
	resp, err = callAs(t, b, s, ent, dn, logical.ReadOperation, "token/nope", nil)
	if !strings.Contains(errText(resp, err), "trusted_issuers") {
		t.Fatalf("issuer check must come before role lookup, got %q", errText(resp, err))
	}
	// No JWT identity: refused in enforce mode.
	sys.EntityVal = nil
	if resp, err := call(t, b, s, logical.ReadOperation, "token/ci", nil); !isErr(resp, err) {
		t.Fatal("enforce mode must refuse a caller with no issuer")
	}

	// Audit mode: allowed with a warning.
	must(t, b, s, logical.UpdateOperation, "config", map[string]interface{}{"issuer_mode": "audit"})
	ent, dn = asRun(sys, "2", actionsClaims())
	resp, err = callAs(t, b, s, ent, dn, logical.ReadOperation, "token/ci", nil)
	if isErr(resp, err) || len(resp.Warnings) == 0 || !strings.Contains(resp.Warnings[0], "audit") {
		t.Fatalf("audit mode should allow with a warning: %v %v", resp, err)
	}

	// Listed issuer: allowed silently.
	must(t, b, s, logical.UpdateOperation, "config", map[string]interface{}{
		"issuer_mode": "enforce", "trusted_issuers": "https://token.actions.githubusercontent.com"})
	resp, err = callAs(t, b, s, ent, dn, logical.ReadOperation, "token/ci", nil)
	if isErr(resp, err) || len(resp.Warnings) != 0 {
		t.Fatalf("trusted issuer should pass cleanly: %v %v", resp, err)
	}

	if resp, err := call(t, b, s, logical.UpdateOperation, "config", map[string]interface{}{"issuer_mode": "lax"}); !isErr(resp, err) {
		t.Fatal("bad issuer_mode should be refused")
	}
	cfg := must(t, b, s, logical.ReadOperation, "config", nil)
	if cfg.Data["issuer_mode"] != "enforce" {
		t.Fatalf("config read: %v", cfg.Data)
	}
}

func mintForRun(t *testing.T, b *backend, s logical.Storage, sys *logical.StaticSystemView, runID string) *logical.Response {
	t.Helper()
	ent, dn := asRun(sys, runID, actionsClaims())
	resp, err := callAs(t, b, s, ent, dn, logical.ReadOperation, "token/ci", nil)
	if isErr(resp, err) {
		t.Fatalf("mint for run %s: %s", runID, errText(resp, err))
	}
	return resp
}

func TestRunIndexAndRevoke(t *testing.T) {
	b, s, gh, sys := setupWithSystem(t)
	configure(t, b, s)
	must(t, b, s, logical.CreateOperation, "roles/ci", map[string]interface{}{
		"installation_id": 7, "repository_ids": "13", "permissions": "contents=read"})

	r1 := mintForRun(t, b, s, sys, "100")
	mintForRun(t, b, s, sys, "100")
	mintForRun(t, b, s, sys, "200")
	if r1.Data["run_id"] != "100" || r1.Secret.InternalData["run_id"] != "100" {
		t.Fatalf("run_id not recorded: %v", r1.Data)
	}

	list := must(t, b, s, logical.ListOperation, "runs/", nil)
	if keys := list.Data["keys"].([]string); strings.Join(keys, ",") != "100,200" {
		t.Fatalf("runs = %v", keys)
	}
	run := must(t, b, s, logical.ReadOperation, "runs/100", nil)
	if n := len(run.Data["tokens"].([]map[string]interface{})); n != 2 {
		t.Fatalf("run 100 has %d tokens, want 2", n)
	}
	for _, tk := range run.Data["tokens"].([]map[string]interface{}) {
		for _, v := range tk {
			if str, _ := v.(string); strings.HasPrefix(str, "ghs_") {
				t.Fatal("runs/<id> must not reveal token values")
			}
		}
	}

	// A failed GitHub call keeps the entries so the revoke can be retried.
	gh.revokeErr = errors.New("HTTP 500")
	if _, err := call(t, b, s, logical.UpdateOperation, "runs/100/revoke", nil); err == nil {
		t.Fatal("run revoke should report GitHub's failure")
	}
	if run := must(t, b, s, logical.ReadOperation, "runs/100", nil); len(run.Data["tokens"].([]map[string]interface{})) != 2 {
		t.Fatal("entries must survive a failed revoke")
	}
	gh.revokeErr = nil

	resp := must(t, b, s, logical.UpdateOperation, "runs/100/revoke", nil)
	if resp.Data["revoked"] != 2 || len(gh.revoked) != 2 {
		t.Fatalf("revoked %v, github saw %v", resp.Data["revoked"], gh.revoked)
	}
	run = must(t, b, s, logical.ReadOperation, "runs/100", nil)
	if n := len(run.Data["tokens"].([]map[string]interface{})); n != 0 || run.Data["closed_through_attempt"] != "all" {
		t.Fatalf("run 100 should have no tokens left and be closed: %v", run.Data)
	}

	// Lease revoke removes the index entry for its token.
	r3 := mintForRun(t, b, s, sys, "300")
	rev := &logical.Request{Operation: logical.RevokeOperation, Storage: s, Secret: &logical.Secret{InternalData: r3.Secret.InternalData}}
	rev.Secret.InternalData["secret_type"] = secretTypeToken
	if _, err := b.HandleRequest(context.Background(), rev); err != nil {
		t.Fatal(err)
	}
	if run, _ := call(t, b, s, logical.ReadOperation, "runs/300", nil); run != nil {
		t.Fatal("lease revoke should remove the run index entry")
	}
}

func TestRootCallerIsNotIndexed(t *testing.T) {
	b, s, _ := setup(t)
	configure(t, b, s)
	must(t, b, s, logical.CreateOperation, "roles/ci", map[string]interface{}{
		"installation_id": 7, "repository_ids": "13", "permissions": "contents=read"})
	must(t, b, s, logical.ReadOperation, "token/ci", nil)
	if list := must(t, b, s, logical.ListOperation, "runs/", nil); len(list.Data) != 0 {
		t.Fatalf("a non-Actions caller should not be indexed: %v", list.Data)
	}
}

func TestPruneDropsExpiredEntries(t *testing.T) {
	b, s, _, sys := setupWithSystem(t)
	configure(t, b, s)
	must(t, b, s, logical.CreateOperation, "roles/ci", map[string]interface{}{
		"installation_id": 7, "repository_ids": "13", "permissions": "contents=read"})
	mintForRun(t, b, s, sys, "1")
	b.now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	if err := b.pruneRunIndex(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if run, _ := call(t, b, s, logical.ReadOperation, "runs/1", nil); run != nil {
		t.Fatal("expired entry should be pruned")
	}
}

func TestRoleReport(t *testing.T) {
	b, s, gh, _ := setupWithSystem(t)
	configure(t, b, s)
	for _, n := range []string{"used", "unused", "broken"} {
		must(t, b, s, logical.CreateOperation, "roles/"+n, map[string]interface{}{
			"installation_id": 7, "repository_ids": "13", "permissions": "contents=read"})
	}
	must(t, b, s, logical.ReadOperation, "token/used", nil)
	gh.mintErr = errors.New("github mint failed: HTTP 422")
	_, _ = call(t, b, s, logical.ReadOperation, "token/broken", nil)
	gh.mintErr = nil

	rep := must(t, b, s, logical.ReadOperation, "report/roles", nil)
	if got := strings.Join(rep.Data["stale"].([]string), ","); got != "broken,unused" {
		t.Errorf("stale = %s", got)
	}
	if got := strings.Join(rep.Data["failing"].([]string), ","); got != "broken" {
		t.Errorf("failing = %s", got)
	}
	used := must(t, b, s, logical.ReadOperation, "roles/used", nil)
	if used.Data["issued_count"] != int64(1) || used.Data["last_used"] == "" {
		t.Errorf("role stats: %v", used.Data)
	}

	// After a short stale_after, the used role goes stale too.
	b.now = func() time.Time { return time.Now().Add(48 * time.Hour) }
	rep = must(t, b, s, logical.ReadOperation, "report/roles", map[string]interface{}{"stale_after": "24h"})
	if got := strings.Join(rep.Data["stale"].([]string), ","); got != "broken,unused,used" {
		t.Errorf("stale after 24h = %s", got)
	}
}

func TestRoleUpdateKeepsTTL(t *testing.T) {
	b, s, _ := setup(t)
	must(t, b, s, logical.CreateOperation, "roles/r", map[string]interface{}{
		"installation_id": 1, "repository_ids": "11", "permissions": "contents=read", "ttl": "10m"})
	must(t, b, s, logical.UpdateOperation, "roles/r", map[string]interface{}{"repository_ids": "11,12"})
	if r := must(t, b, s, logical.ReadOperation, "roles/r", nil); r.Data["ttl"] != int64(600) {
		t.Fatalf("an update without ttl reset it: %v", r.Data["ttl"])
	}
}
