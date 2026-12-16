package backend

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"

	"github.com/ashleyconnor/vault-plugin-secrets-github-app/internal/github"
)

func (b *backend) pathsRole() []*framework.Path {
	return []*framework.Path{
		{
			Pattern: "roles/?$",
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.ListOperation: &framework.PathOperation{Callback: b.roleList},
			},
			HelpSynopsis: "List roles.",
		},
		{
			Pattern: "roles/" + framework.GenericNameRegex("name"),
			Fields: map[string]*framework.FieldSchema{
				"name":            {Type: framework.TypeLowerCaseString, Description: "Role name."},
				"installation_id": {Type: framework.TypeInt, Description: "GitHub App installation ID. Pinned: a reinstall gets a new ID, and the role then fails until updated."},
				"installation_lookup": {Type: framework.TypeBool,
					Description: "Instead of installation_id, find the installation at mint time on the account with installation_owner_id, or on the caller's repository owner for a caller_repository role. Follows a reinstall."},
				"installation_owner_id": {Type: framework.TypeInt,
					Description: "Numeric ID of the user or organization whose installation installation_lookup uses. Not for caller_repository roles."},
				"repository_ids": {Type: framework.TypeCommaIntSlice, Description: "Repository IDs the token may access."},
				"allow_all_repositories": {Type: framework.TypeBool,
					Description: "Explicitly allow every repository in the installation."},
				"caller_repository": {Type: framework.TypeBool,
					Description: "Limit each token to the caller's own repository (its repository_id claim). Requires bound_repository_owner_ids."},
				"bound_repository_owner_ids": {Type: framework.TypeCommaIntSlice,
					Description: "Caller's repository_owner_id claim must be one of these."},
				"bound_repository_ids": {Type: framework.TypeCommaIntSlice,
					Description: "Caller's repository_id claim must be one of these."},
				"bound_subjects": {Type: framework.TypeCommaStringSlice,
					Description: "Glob patterns ('*' matches anything) for the caller's sub claim."},
				"bound_claims": {Type: framework.TypeMap,
					Description: "Claim name to allowed values (a list, or a comma-separated string; '*' in a value is a glob), e.g. {\"event_name\": [\"push\", \"workflow_dispatch\"], \"ref\": \"refs/heads/main\"}. Each claim must be in the JWT auth role's claim_mappings."},
				"permissions": {Type: framework.TypeKVPairs, Description: "Permission name to read|write|admin. Required."},
				"ttl": {Type: framework.TypeDurationSecond,
					Description: "Lease TTL. Unset or 0 uses the mount's default lease TTL. Capped at 1h: GitHub tokens cannot live longer."},
			},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.CreateOperation: &framework.PathOperation{Callback: b.roleWrite},
				logical.UpdateOperation: &framework.PathOperation{Callback: b.roleWrite},
				logical.ReadOperation:   &framework.PathOperation{Callback: b.roleRead},
				logical.DeleteOperation: &framework.PathOperation{Callback: b.roleDelete},
			},
			ExistenceCheck: func(ctx context.Context, req *logical.Request, d *framework.FieldData) (bool, error) {
				r, err := getRole(ctx, req.Storage, d.Get("name").(string))
				return r != nil, err
			},
			HelpSynopsis: "Manage token roles.",
		},
	}
}

func getRole(ctx context.Context, s logical.Storage, name string) (*role, error) {
	entry, err := s.Get(ctx, storageRolePfx+name)
	if err != nil || entry == nil {
		return nil, err
	}
	r := &role{}
	if err := entry.DecodeJSON(r); err != nil {
		return nil, err
	}
	return r, nil
}

func (b *backend) roleList(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	names, err := req.Storage.List(ctx, storageRolePfx)
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	return logical.ListResponse(names), nil
}

func toInt64s(v []int) []int64 {
	out := make([]int64, 0, len(v))
	for _, n := range v {
		out = append(out, int64(n))
	}
	return out
}

func (b *backend) roleWrite(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	name := d.Get("name").(string)
	r, err := getRole(ctx, req.Storage, name)
	if err != nil {
		return nil, err
	}
	if r == nil {
		r = &role{}
	}
	if v, ok := d.GetOk("installation_id"); ok {
		r.InstallationID = int64(v.(int))
	}
	if v, ok := d.GetOk("installation_lookup"); ok {
		r.InstallationLookup = v.(bool)
	}
	if v, ok := d.GetOk("installation_owner_id"); ok {
		r.InstallationOwnerID = int64(v.(int))
	}
	if v, ok := d.GetOk("repository_ids"); ok {
		r.RepositoryIDs = toInt64s(v.([]int))
	}
	if v, ok := d.GetOk("allow_all_repositories"); ok {
		r.AllowAllRepositories = v.(bool)
	}
	if v, ok := d.GetOk("caller_repository"); ok {
		r.CallerRepository = v.(bool)
	}
	if v, ok := d.GetOk("bound_repository_owner_ids"); ok {
		r.BoundRepositoryOwnerIDs = toInt64s(v.([]int))
	}
	if v, ok := d.GetOk("bound_repository_ids"); ok {
		r.BoundRepositoryIDs = toInt64s(v.([]int))
	}
	if v, ok := d.GetOk("bound_subjects"); ok {
		r.BoundSubjects = v.([]string)
	}
	if v, ok := d.GetOk("bound_claims"); ok {
		bc, err := parseBoundClaims(v.(map[string]interface{}))
		if err != nil {
			return logical.ErrorResponse(err.Error()), nil
		}
		r.BoundClaims = bc
	}
	if v, ok := d.GetOk("permissions"); ok {
		r.Permissions = v.(map[string]string)
	}
	if v, ok := d.GetOk("ttl"); ok {
		r.TTL = time.Duration(v.(int)) * time.Second
	}
	r.TTL = min(max(r.TTL, 0), github.MaxTokenTTL)

	if err := r.validate(); err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}
	resp, err := b.checkInstallationGrants(ctx, req.Storage, r)
	if err != nil || (resp != nil && resp.IsError()) {
		return resp, err
	}
	entry, err := logical.StorageEntryJSON(storageRolePfx+name, r)
	if err != nil {
		return nil, err
	}
	return resp, req.Storage.Put(ctx, entry)
}

// checkInstallationGrants compares the role's permissions with what the
// installation has granted the App, so a typo or an ungranted permission is
// caught when the role is written rather than as a 422 at the first token
// request. A wrong installation or a missing grant refuses the write. If
// GitHub cannot be asked (no config yet, network trouble) the role is saved
// with a warning, so role management does not depend on GitHub being up.
func (b *backend) checkInstallationGrants(ctx context.Context, s logical.Storage, r *role) (*logical.Response, error) {
	resp := &logical.Response{}
	cfg, err := getConfig(ctx, s)
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		resp.AddWarning("the mount is not configured yet, so permissions were not checked against the installation")
		return resp, nil
	}
	inst := r.InstallationID
	if r.InstallationLookup {
		if r.CallerRepository {
			resp.AddWarning("installation_lookup with caller_repository: each caller's owner is looked up when it asks for a token, so permissions were not checked now")
			return resp, nil
		}
		id, _, err := b.lookupInstallation(ctx, cfg, r.InstallationOwnerID, true)
		if err != nil {
			return logical.ErrorResponse("installation_owner_id %d: %v", r.InstallationOwnerID, err), nil
		}
		inst = id
	}
	var granted map[string]string
	err = b.withApp(cfg, func(app github.App) (err error) {
		granted, err = b.gh.InstallationPermissions(ctx, app, inst)
		return err
	})
	switch {
	case errors.Is(err, github.ErrInstallationNotFound):
		return logical.ErrorResponse("installation_id %d: the GitHub App has no such installation", inst), nil
	case err != nil:
		b.Logger().Warn("could not check role permissions against the installation", "installation_id", inst, "error", err)
		resp.AddWarning(fmt.Sprintf("permissions were not checked against installation %d: %v", inst, err))
		return resp, nil
	}
	if missing := github.MissingPermissions(r.Permissions, granted); len(missing) > 0 {
		return logical.ErrorResponse("installation %d does not grant the App: %s", inst, strings.Join(missing, ", ")), nil
	}
	return b.checkInstallationRepos(ctx, cfg, r, inst)
}

// checkInstallationRepos refuses a role whose repository_ids the installation
// can't reach, so a typo, a repo the App was removed from, or a deleted or
// transferred repo shows up when the role is written. Like the permission
// check, it only warns if GitHub can't be asked.
func (b *backend) checkInstallationRepos(ctx context.Context, cfg *config, r *role, inst int64) (*logical.Response, error) {
	if len(r.RepositoryIDs) == 0 {
		return nil, nil
	}
	var repos []github.Repository
	err := b.withApp(cfg, func(app github.App) (err error) {
		repos, err = b.gh.InstallationRepositories(ctx, app, inst)
		return err
	})
	if err != nil {
		b.Logger().Warn("could not check role repositories against the installation", "installation_id", inst, "error", err)
		resp := &logical.Response{}
		resp.AddWarning(fmt.Sprintf("repositories were not checked against installation %d: %v", inst, err))
		return resp, nil
	}
	if bad := github.UnknownRepositoryIDs(repos, r.RepositoryIDs); len(bad) > 0 {
		ids := make([]string, len(bad))
		for i, id := range bad {
			ids[i] = fmt.Sprint(id)
		}
		return logical.ErrorResponse("installation %d can't reach repository_ids %s: install the App on them, or check they weren't deleted or transferred",
			inst, strings.Join(ids, ", ")), nil
	}
	return nil, nil
}

func emptyIfNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func (b *backend) roleRead(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	name := d.Get("name").(string)
	r, err := getRole(ctx, req.Storage, name)
	if err != nil || r == nil {
		return nil, err
	}
	st, err := getRoleStats(ctx, req.Storage, name)
	if err != nil {
		return nil, err
	}
	data := map[string]interface{}{
		"installation_id":            r.InstallationID,
		"installation_lookup":        r.InstallationLookup,
		"installation_owner_id":      r.InstallationOwnerID,
		"repository_ids":             emptyIfNil(r.RepositoryIDs),
		"allow_all_repositories":     r.AllowAllRepositories,
		"caller_repository":          r.CallerRepository,
		"bound_repository_owner_ids": emptyIfNil(r.BoundRepositoryOwnerIDs),
		"bound_repository_ids":       emptyIfNil(r.BoundRepositoryIDs),
		"bound_subjects":             emptyIfNil(r.BoundSubjects),
		"bound_claims":               boundClaimsOrEmpty(r.BoundClaims),
		"permissions":                r.Permissions,
		"ttl":                        int64(r.TTL.Seconds()),
	}
	for k, v := range st.fields() {
		data[k] = v
	}
	return &logical.Response{Data: data}, nil
}

func (b *backend) roleDelete(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	name := d.Get("name").(string)
	if err := req.Storage.Delete(ctx, storageRolePfx+name); err != nil {
		return nil, err
	}
	return nil, req.Storage.Delete(ctx, storageStatsPfx+name)
}

// parseBoundClaims accepts each value as a list or a comma-separated string.
// An empty map clears the bindings.
func parseBoundClaims(in map[string]interface{}) (map[string][]string, error) {
	if len(in) == 0 {
		return nil, nil
	}
	out := make(map[string][]string, len(in))
	for name, raw := range in {
		var vals []string
		switch v := raw.(type) {
		case string:
			for _, p := range strings.Split(v, ",") {
				vals = append(vals, strings.TrimSpace(p))
			}
		case []interface{}:
			for _, item := range v {
				str, ok := item.(string)
				if !ok {
					return nil, fmt.Errorf("bound_claims %q: values must be strings", name)
				}
				vals = append(vals, strings.TrimSpace(str))
			}
		case []string:
			vals = v
		default:
			return nil, fmt.Errorf("bound_claims %q: want a string or a list of strings", name)
		}
		out[name] = vals
	}
	return out, nil
}

func boundClaimsOrEmpty(m map[string][]string) map[string][]string {
	if m == nil {
		return map[string][]string{}
	}
	return m
}
