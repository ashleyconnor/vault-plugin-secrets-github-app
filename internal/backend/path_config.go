package backend

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"

	"github.com/ashleyconnor/vault-plugin-secrets-github-app/internal/github"
)

// Issuer allowlist modes.
const (
	issuerModeEnforce = "enforce"
	issuerModeAudit   = "audit"
)

type config struct {
	AppID int64 `json:"app_id"`
	// PrivateKeyPEM is the primary key, which signs App JWTs. AdditionalKeys
	// are tried in order when GitHub rejects it (see withApp). Older builds
	// read only private_key, so a downgrade keeps working on the primary.
	PrivateKeyPEM  string   `json:"private_key"`
	AdditionalKeys []string `json:"additional_private_keys,omitempty"`
	BaseURL        string   `json:"base_url"`
	// TrustedIssuers is the mount-level allowlist of OIDC issuers. Empty means
	// no check. It is applied to every token request before any role is read.
	TrustedIssuers []string `json:"trusted_issuers,omitempty"`
	// IssuerMode is enforce (refuse unlisted issuers) or audit (log and allow).
	IssuerMode string `json:"issuer_mode,omitempty"`
	// TrustedAuthMounts lists the accessors of the JWT auth mounts whose
	// aliases the plugin reads a GitHub identity from. Empty means none: every
	// caller is treated as having no GitHub identity, so caller-bound roles
	// refuse everyone. This, not the iss claim, is the trust anchor.
	TrustedAuthMounts []string `json:"trusted_auth_mounts,omitempty"`
	// AllowInsecureBaseURL permits an http:// base_url (tests, local fakes).
	AllowInsecureBaseURL bool `json:"allow_insecure_base_url,omitempty"`
}

func (c *config) app() github.App {
	return github.App{ID: c.AppID, PrivateKeyPEM: c.PrivateKeyPEM, BaseURL: c.BaseURL}
}

var errNotConfigured = errors.New("backend is not configured")

func getConfig(ctx context.Context, s logical.Storage) (*config, error) {
	entry, err := s.Get(ctx, storageConfig)
	if err != nil || entry == nil {
		return nil, err
	}
	c := &config{}
	if err := entry.DecodeJSON(c); err != nil {
		return nil, err
	}
	return c, nil
}

func putConfig(ctx context.Context, s logical.Storage, c *config) error {
	entry, err := logical.StorageEntryJSON(storageConfig, c)
	if err != nil {
		return err
	}
	return s.Put(ctx, entry)
}

func (b *backend) pathsConfig() []*framework.Path {
	return []*framework.Path{
		{
			Pattern: "config",
			Fields: map[string]*framework.FieldSchema{
				"app_id": {Type: framework.TypeInt, Description: "GitHub App ID."},
				"private_key": {
					Type:         framework.TypeString,
					Description:  "App private key, PEM (PKCS#1 or PKCS#8). Write-only. Replaces every configured key; use config/keys to add one.",
					DisplayAttrs: &framework.DisplayAttributes{Sensitive: true},
				},
				"base_url": {Type: framework.TypeString, Description: "GitHub API base URL (GHES), https only. Defaults to https://api.github.com. Changing it requires private_key in the same write."},
				"allow_insecure_base_url": {Type: framework.TypeBool,
					Description: "Allow an http:// base_url. Only for tests and local fakes: the App JWT and tokens would cross the network in clear text."},
				"trusted_auth_mounts": {
					Type:        framework.TypeCommaStringSlice,
					Description: "Accessors of the JWT auth mounts (e.g. auth_jwt_1a2b3c) whose logins carry a trusted GitHub identity. Empty trusts none, so caller-bound roles refuse every caller.",
				},
				"trusted_issuers": {
					Type:        framework.TypeCommaStringSlice,
					Description: "OIDC issuers allowed to obtain tokens (the caller's iss claim). Empty disables the check.",
				},
				"issuer_mode": {
					Type:        framework.TypeString,
					Description: "enforce (default): refuse callers whose issuer is not trusted. audit: allow them, but log and warn.",
				},
			},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.UpdateOperation: &framework.PathOperation{Callback: b.configWrite},
				logical.CreateOperation: &framework.PathOperation{Callback: b.configWrite},
				logical.ReadOperation:   &framework.PathOperation{Callback: b.configRead},
				logical.DeleteOperation: &framework.PathOperation{Callback: b.configDelete},
			},
			ExistenceCheck: func(ctx context.Context, req *logical.Request, _ *framework.FieldData) (bool, error) {
				c, err := getConfig(ctx, req.Storage)
				return c != nil, err
			},
			HelpSynopsis: "Configure the GitHub App credentials and issuer allowlist.",
		},
		{
			// GitHub has no API to create or delete App keys: the operator
			// generates the new key in the App settings, rotates here, then
			// deletes the old key in both places.
			Pattern: "config/rotate",
			Fields: map[string]*framework.FieldSchema{
				"private_key": {Type: framework.TypeString, Description: "New App private key, PEM.", Required: true,
					DisplayAttrs: &framework.DisplayAttributes{Sensitive: true}},
			},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.UpdateOperation: &framework.PathOperation{Callback: b.configRotate},
			},
			HelpSynopsis: "Verify a new App private key with GitHub and make it primary, keeping the old key as a fallback.",
		},
	}
}

func (b *backend) configWrite(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	c, err := getConfig(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	if c == nil {
		c = &config{}
	}
	if v, ok := d.GetOk("app_id"); ok {
		c.AppID = int64(v.(int))
	}
	_, keyGiven := d.GetOk("private_key")
	if v, ok := d.GetOk("private_key"); ok {
		c.setKeys([]string{v.(string)})
	}
	if v, ok := d.GetOk("allow_insecure_base_url"); ok {
		c.AllowInsecureBaseURL = v.(bool)
	}
	if v, ok := d.GetOk("base_url"); ok {
		newURL := strings.TrimRight(strings.TrimSpace(v.(string)), "/")
		// Whoever sets base_url receives the App JWT, which mints tokens for
		// every installation. So moving it needs the key too: write access to
		// config alone must not be a way to get the key's power.
		if c.AppID != 0 && newURL != c.BaseURL && !keyGiven {
			return logical.ErrorResponse("changing base_url requires private_key in the same write"), nil
		}
		c.BaseURL = newURL
	}
	if v, ok := d.GetOk("trusted_auth_mounts"); ok {
		c.TrustedAuthMounts = v.([]string)
	}
	if v, ok := d.GetOk("trusted_issuers"); ok {
		c.TrustedIssuers = v.([]string)
	}
	if v, ok := d.GetOk("issuer_mode"); ok {
		c.IssuerMode = v.(string)
	}
	if c.IssuerMode == "" {
		c.IssuerMode = issuerModeEnforce
	}

	if c.AppID <= 0 {
		return logical.ErrorResponse("app_id is required"), nil
	}
	if _, err := github.KeyFingerprint(c.PrivateKeyPEM); err != nil {
		return logical.ErrorResponse("private_key is not a valid RSA PEM key: %v", err), nil
	}
	if err := github.ValidateBaseURL(c.BaseURL, c.AllowInsecureBaseURL); err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}
	for _, a := range c.TrustedAuthMounts {
		if strings.TrimSpace(a) == "" || strings.Contains(a, "/") {
			return logical.ErrorResponse("trusted_auth_mounts takes auth mount accessors (e.g. auth_jwt_1a2b3c), not paths: %q", a), nil
		}
	}
	if c.IssuerMode != issuerModeEnforce && c.IssuerMode != issuerModeAudit {
		return logical.ErrorResponse("issuer_mode must be %q or %q", issuerModeEnforce, issuerModeAudit), nil
	}
	if err := putConfig(ctx, req.Storage, c); err != nil {
		return nil, err
	}
	if len(c.TrustedAuthMounts) == 0 {
		resp := &logical.Response{}
		resp.AddWarning("trusted_auth_mounts is empty: no login carries a GitHub identity, so caller-bound roles refuse every caller and no token is indexed by run")
		return resp, nil
	}
	return nil, nil
}

// configRead never returns the key. The fingerprint matches the one GitHub
// shows in the App settings, so operators can confirm which key is loaded.
func (b *backend) configRead(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	c, err := getConfig(ctx, req.Storage)
	if err != nil || c == nil {
		return nil, err
	}
	fp, _ := github.KeyFingerprint(c.PrivateKeyPEM)
	return &logical.Response{Data: map[string]interface{}{
		"app_id":                  c.AppID,
		"base_url":                c.BaseURL,
		"allow_insecure_base_url": c.AllowInsecureBaseURL,
		"private_key_fingerprint": fp,
		"key_ids":                 keyIDs(c),
		"trusted_issuers":         emptyIfNil(c.TrustedIssuers),
		"issuer_mode":             c.IssuerMode,
		"trusted_auth_mounts":     emptyIfNil(c.TrustedAuthMounts),
	}}, nil
}

func keyIDs(c *config) []string {
	var ids []string
	for _, k := range c.keys() {
		id, _ := github.KeyID(k)
		ids = append(ids, id)
	}
	return ids
}

func (b *backend) configDelete(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	return nil, req.Storage.Delete(ctx, storageConfig)
}

// configRotate adds a new key as primary and keeps the old ones, so tokens
// keep minting whichever order the keys are swapped in at GitHub.
func (b *backend) configRotate(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	c, resp, err := b.configuredOrError(ctx, req.Storage)
	if c == nil {
		return resp, err
	}
	newKey, _ := d.Get("private_key").(string)
	oldID, _ := github.KeyID(c.PrivateKeyPEM)
	oldFP, _ := github.KeyFingerprint(c.PrivateKeyPEM)
	if resp, err := b.addKey(ctx, c, newKey, true); resp != nil || err != nil {
		return resp, err
	}
	if err := putConfig(ctx, req.Storage, c); err != nil {
		return nil, err
	}
	newID, _ := github.KeyID(newKey)
	newFP, _ := github.KeyFingerprint(newKey)
	resp = &logical.Response{Data: map[string]interface{}{
		"key_id":                           newID,
		"private_key_fingerprint":          newFP,
		"previous_key_id":                  oldID,
		"previous_private_key_fingerprint": oldFP,
	}}
	resp.AddWarning(fmt.Sprintf("Promoted. The old key %s is kept as a fallback: delete it in the GitHub App settings (fingerprint %s), then vault delete <mount>/config/keys/%s.", oldID, oldFP, oldID))
	return resp, nil
}
