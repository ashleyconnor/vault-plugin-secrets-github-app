package main

import (
	"context"
	"time"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
)

func (b *backend) pathToken() *framework.Path {
	return &framework.Path{
		Pattern: "token/" + framework.GenericNameRegex("role"),
		Fields: map[string]*framework.FieldSchema{
			"role": {Type: framework.TypeLowerCaseString, Description: "Role to mint a token for."},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ReadOperation: &framework.PathOperation{Callback: b.tokenRead},
		},
		HelpSynopsis: "Mint a GitHub installation token from a role.",
	}
}

func (b *backend) tokenSecret() *framework.Secret {
	return &framework.Secret{
		Type: secretTypeToken,
		Fields: map[string]*framework.FieldSchema{
			"token": {Type: framework.TypeString, Description: "GitHub installation token."},
		},
		Revoke: b.tokenRevoke,
		// Renew is deliberately nil: GitHub tokens cannot be extended.
	}
}

func (b *backend) tokenRead(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	cfg, err := getConfig(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		return nil, errNotConfigured
	}
	roleName := d.Get("role").(string)
	r, err := getRole(ctx, req.Storage, roleName)
	if err != nil {
		return nil, err
	}
	if r == nil {
		return logical.ErrorResponse("unknown role %q", roleName), nil
	}

	tok, err := b.gh.MintToken(ctx, cfg.app(), MintRequest{
		InstallationID: r.InstallationID,
		Repositories:   r.Repositories,
		RepositoryIDs:  r.RepositoryIDs,
		Permissions:    r.Permissions,
	})
	if err != nil {
		return nil, err
	}

	ttl := r.TTL
	if remaining := time.Until(tok.ExpiresAt); !tok.ExpiresAt.IsZero() && remaining < ttl {
		ttl = remaining
	}

	// InternalData is stored with the lease and is what revocation uses later.
	// caller/entity_id are the seam for the run_id -> lease index (see docs/DESIGN.md).
	resp := b.Secret(secretTypeToken).Response(map[string]interface{}{
		"token":       tok.Token,
		"expires_at":  tok.ExpiresAt.UTC().Format(time.RFC3339),
		"permissions": tok.Permissions,
	}, map[string]interface{}{
		"token":     tok.Token,
		"base_url":  cfg.BaseURL,
		"role":      roleName,
		"caller":    req.DisplayName,
		"entity_id": req.EntityID,
	})
	resp.Secret.TTL = ttl
	resp.Secret.MaxTTL = ttl
	resp.Secret.Renewable = false
	return resp, nil
}

// tokenRevoke deletes the installation token at GitHub. A failure is returned
// so Vault keeps retrying the revocation rather than forgetting the lease.
func (b *backend) tokenRevoke(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	token, _ := req.Secret.InternalData["token"].(string)
	baseURL, _ := req.Secret.InternalData["base_url"].(string)
	if token == "" {
		return nil, nil // nothing to revoke
	}
	return nil, b.gh.RevokeToken(ctx, baseURL, token)
}
