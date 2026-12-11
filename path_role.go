package main

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
)

type role struct {
	InstallationID       int64             `json:"installation_id"`
	Repositories         []string          `json:"repositories"`
	RepositoryIDs        []int64           `json:"repository_ids"`
	AllowAllRepositories bool              `json:"allow_all_repositories"`
	Permissions          map[string]string `json:"permissions"`
	TTL                  time.Duration     `json:"ttl"`
}

var validAccess = map[string]bool{"read": true, "write": true, "admin": true}

func (r *role) validate() error {
	if r.InstallationID <= 0 {
		return fmt.Errorf("installation_id is required")
	}
	if len(r.Permissions) == 0 {
		return fmt.Errorf("permissions is required: a role must never inherit all of the installation's permissions")
	}
	for name, level := range r.Permissions {
		if !validAccess[level] {
			return fmt.Errorf("permission %q has invalid level %q (want read, write or admin)", name, level)
		}
	}
	if len(r.Repositories) == 0 && len(r.RepositoryIDs) == 0 && !r.AllowAllRepositories {
		return fmt.Errorf("set repositories or repository_ids, or explicitly set allow_all_repositories=true")
	}
	if r.AllowAllRepositories && (len(r.Repositories) > 0 || len(r.RepositoryIDs) > 0) {
		return fmt.Errorf("allow_all_repositories cannot be combined with repositories or repository_ids")
	}
	if len(r.Repositories)+len(r.RepositoryIDs) > 500 {
		return fmt.Errorf("GitHub allows at most 500 repositories per token")
	}
	return nil
}

func (b *backend) pathRoleList() *framework.Path {
	return &framework.Path{
		Pattern: "roles/?$",
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ListOperation: &framework.PathOperation{Callback: func(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
				names, err := req.Storage.List(ctx, "role/")
				if err != nil {
					return nil, err
				}
				sort.Strings(names)
				return logical.ListResponse(names), nil
			}},
		},
		HelpSynopsis: "List roles.",
	}
}

func (b *backend) pathRole() *framework.Path {
	return &framework.Path{
		Pattern: "roles/" + framework.GenericNameRegex("name"),
		Fields: map[string]*framework.FieldSchema{
			"name":            {Type: framework.TypeLowerCaseString, Description: "Role name."},
			"installation_id": {Type: framework.TypeInt, Description: "GitHub App installation ID."},
			"repositories":    {Type: framework.TypeCommaStringSlice, Description: "Repository names the token may access."},
			"repository_ids":  {Type: framework.TypeCommaIntSlice, Description: "Repository IDs the token may access."},
			"allow_all_repositories": {Type: framework.TypeBool,
				Description: "Explicitly allow every repository in the installation."},
			"permissions": {Type: framework.TypeKVPairs, Description: "Permission name to read|write|admin. Required."},
			"ttl": {Type: framework.TypeDurationSecond, Default: int(maxTokenTTL.Seconds()),
				Description: "Lease TTL. Capped at 1h: GitHub tokens cannot live longer."},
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
	}
}

func getRole(ctx context.Context, s logical.Storage, name string) (*role, error) {
	entry, err := s.Get(ctx, "role/"+name)
	if err != nil || entry == nil {
		return nil, err
	}
	r := &role{}
	if err := entry.DecodeJSON(r); err != nil {
		return nil, err
	}
	return r, nil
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
	if v, ok := d.GetOk("repositories"); ok {
		r.Repositories = v.([]string)
	}
	if v, ok := d.GetOk("repository_ids"); ok {
		ids := make([]int64, 0, len(v.([]int)))
		for _, id := range v.([]int) {
			ids = append(ids, int64(id))
		}
		r.RepositoryIDs = ids
	}
	if v, ok := d.GetOk("allow_all_repositories"); ok {
		r.AllowAllRepositories = v.(bool)
	}
	if v, ok := d.GetOk("permissions"); ok {
		r.Permissions = v.(map[string]string)
	}
	ttl := time.Duration(d.Get("ttl").(int)) * time.Second
	if ttl <= 0 || ttl > maxTokenTTL {
		ttl = maxTokenTTL
	}
	r.TTL = ttl

	if err := r.validate(); err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}
	entry, err := logical.StorageEntryJSON("role/"+name, r)
	if err != nil {
		return nil, err
	}
	return nil, req.Storage.Put(ctx, entry)
}

func (b *backend) roleRead(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	r, err := getRole(ctx, req.Storage, d.Get("name").(string))
	if err != nil || r == nil {
		return nil, err
	}
	return &logical.Response{Data: map[string]interface{}{
		"installation_id":        r.InstallationID,
		"repositories":           r.Repositories,
		"repository_ids":         r.RepositoryIDs,
		"allow_all_repositories": r.AllowAllRepositories,
		"permissions":            r.Permissions,
		"ttl":                    int64(r.TTL.Seconds()),
	}}, nil
}

func (b *backend) roleDelete(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	return nil, req.Storage.Delete(ctx, "role/"+d.Get("name").(string))
}
